const { ObjectId } = require("mongodb");

function setupHospitalSocketHandlers(io, db, sendPushNotification) {
  const hospitalConversationsCol = db.collection("hospitalConversationsCollection");
  const hospitalMessagesCol = db.collection("hospitalMessagesCollection");

  io.on("connection", (socket) => {
    // 1. User joins their conversation room
    socket.on("hospital:join_session", ({ conversationId, userId }) => {
      if (conversationId) {
        const room = `hospital_room_${conversationId}`;
        socket.join(room);
      }
    });

    // 2. Admin joins the general hospital desk monitoring room
    socket.on("hospital:admin_join_desk", () => {
      socket.join("hospital_admin_desk");
    });

    // 3. Admin joins specific conversation room to chat
    socket.on("hospital:admin_join_session", ({ conversationId }) => {
      if (conversationId) {
        socket.join(`hospital_room_${conversationId}`);
      }
    });

    // 3b. Hospital Management Portal joins their dedicated hospital room
    socket.on("hospital:join_portal", ({ hospitalId }) => {
      if (hospitalId) {
        const roomName = `hospital_portal_${hospitalId}`;
        socket.join(roomName);
        console.log(`🏥 [Hospital Socket] Portal joined room: ${roomName}`);
      }
    });

    socket.on("hospital:leave_portal", ({ hospitalId }) => {
      if (hospitalId) {
        socket.leave(`hospital_portal_${hospitalId}`);
      }
    });

    // 4. Real-time message sending over Socket
    socket.on("hospital:send_message", async (data, callback) => {
      try {
        const { conversationId, senderId, senderName, senderRole, text, messageType = "text", metadata = null } = data;

        if (!conversationId || !text) {
          if (callback) callback({ success: false, message: "Invalid payload" });
          return;
        }

        let convObjId;
        try {
          convObjId = new ObjectId(conversationId);
        } catch (_) {
          if (callback) callback({ success: false, message: "Invalid conversationId" });
          return;
        }

        let validSenderId = null;
        try {
          if (senderId && ObjectId.isValid(senderId)) {
            validSenderId = new ObjectId(senderId);
          }
        } catch (_) { }

        const msgObj = {
          conversationId: convObjId,
          senderId: validSenderId,
          senderName: senderName || (senderRole === "admin" ? "Hospital Desk" : "User"),
          senderRole: senderRole || "user",
          messageType,
          text,
          metadata,
          isRead: false,
          createdAt: new Date(),
        };

        const result = await hospitalMessagesCol.insertOne(msgObj);
        msgObj._id = result.insertedId;

        // Proper MongoDB Update ($set and $inc separate)
        const updateDoc = {
          $set: {
            lastMessageText: text,
            lastMessageAt: new Date(),
            updatedAt: new Date(),
          },
          $inc: senderRole === "admin" ? { unreadUserCount: 1 } : { unreadAdminCount: 1 },
        };

        if (senderRole === "admin") {
          updateDoc.$set.status = "active";
        }

        await hospitalConversationsCol.updateOne({ _id: convObjId }, updateDoc);

        // Emit to room and desk
        io.to(`hospital_room_${conversationId}`).emit("hospital:new_message", msgObj);
        io.to("hospital_admin_desk").emit("hospital:desk_message_update", {
          conversationId: convObjId,
          message: msgObj,
        });

        // 🔔 Push notification: Admin → User only
        if (senderRole === "admin" && sendPushNotification) {
          try {
            const conversation = await hospitalConversationsCol.findOne({ _id: convObjId });
            if (conversation && conversation.userId) {
              sendPushNotification(
                conversation.userId.toString(),
                "🏥 Hospital Support Desk",
                text.length > 100 ? text.substring(0, 97) + "..." : text,
                {
                  type: "hospital_message",
                  conversationId: conversationId.toString(),
                  screen: "SocialResponse",
                  hospitalTab: "consultation",
                }
              ).catch((err) => console.error("[MyHospital] Push (message) error:", err));
            }
          } catch (e) {
            console.error("[MyHospital] Failed to send message push:", e.message);
          }
        }

        if (callback) callback({ success: true, message: msgObj });
      } catch (err) {
        console.error("[MyHospital Socket] send_message error:", err);
        if (callback) callback({ success: false, error: err.message });
      }
    });

    // 5. Admin sends a structured Hospital / Doctor Suggestion Card into chat
    socket.on("hospital:suggest_doctor", async (data, callback) => {
      try {
        const { conversationId, adminId, doctor, hospital, customNote } = data;
        let convObjId;
        try {
          convObjId = new ObjectId(conversationId);
        } catch (_) {
          return;
        }

        let validAdminId = null;
        try {
          if (adminId && ObjectId.isValid(adminId)) {
            validAdminId = new ObjectId(adminId);
          }
        } catch (_) { }

        const suggestionMessage = {
          conversationId: convObjId,
          senderId: validAdminId,
          senderName: "Hospital Admin",
          senderRole: "admin",
          messageType: "hospital_suggestion",
          text: `Suggested Doctor: ${doctor.name} at ${hospital.name}`,
          metadata: {
            hospitalId: hospital._id,
            hospitalName: hospital.name,
            hospitalAddress: hospital.address,
            doctorId: doctor._id,
            doctorName: doctor.name,
            doctorSpecialty: doctor.specialty,
            doctorDegrees: doctor.degrees,
            consultationFee: doctor.consultationFee,
            discountPercent: hospital.defaultDiscountPercent || 15,
            availableDays: doctor.availableDays,
            availableTime: doctor.availableTime,
            customNote,
          },
          isRead: false,
          createdAt: new Date(),
        };

        await hospitalMessagesCol.insertOne(suggestionMessage);

        const updateDoc = {
          $set: {
            status: "suggested",
            lastMessageText: `🏥 Doctor Suggestion: ${doctor.name}`,
            lastMessageAt: new Date(),
            updatedAt: new Date(),
          },
        };

        try {
          if (hospital._id && ObjectId.isValid(hospital._id)) {
            updateDoc.$set.selectedHospitalId = new ObjectId(hospital._id);
          }
          if (doctor._id && ObjectId.isValid(doctor._id)) {
            updateDoc.$set.selectedDoctorId = new ObjectId(doctor._id);
          }
        } catch (_) { }

        await hospitalConversationsCol.updateOne({ _id: convObjId }, updateDoc);

        io.to(`hospital_room_${conversationId}`).emit("hospital:new_message", suggestionMessage);
        io.to("hospital_admin_desk").emit("hospital:desk_message_update", {
          conversationId: convObjId,
          message: suggestionMessage,
        });

        // 🔔 Push notification: Doctor Suggestion to User
        if (sendPushNotification) {
          try {
            const conversation = await hospitalConversationsCol.findOne({ _id: convObjId });
            if (conversation && conversation.userId) {
              sendPushNotification(
                conversation.userId.toString(),
                "🩺 Doctor Recommendation Ready!",
                `${doctor.name} at ${hospital.name} — ${hospital.defaultDiscountPercent || 15}% FlyBook Discount`,
                {
                  type: "hospital_suggestion",
                  conversationId: conversationId.toString(),
                  screen: "SocialResponse",
                  hospitalTab: "consultation",
                  doctorName: doctor.name,
                  hospitalName: hospital.name,
                }
              ).catch((err) => console.error("[MyHospital] Push (suggestion) error:", err));
            }
          } catch (e) {
            console.error("[MyHospital] Failed to send suggestion push:", e.message);
          }
        }

        if (callback) callback({ success: true, message: suggestionMessage });
      } catch (err) {
        console.error("[MyHospital Socket] suggest_doctor error:", err);
        if (callback) callback({ success: false, error: err.message });
      }
    });

    // 6. Typing indicators
    socket.on("hospital:typing", ({ conversationId, userName, role }) => {
      socket.to(`hospital_room_${conversationId}`).emit("hospital:typing", {
        userName,
        role,
      });
    });

    socket.on("hospital:stop_typing", ({ conversationId, role }) => {
      socket.to(`hospital_room_${conversationId}`).emit("hospital:stop_typing", {
        role,
      });
    });
  });
}

module.exports = {
  setupHospitalSocketHandlers,
};
