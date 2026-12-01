const express = require("express");
const { ObjectId } = require("mongodb");
const path = require("path");
const { generateHospitalTicketPDF } = require("./pdfTicketGenerator");

function createHospitalRoutes(db, io, sendPushNotification, verifyTokenEarly) {
  const router = express.Router();

  const hospitalsCol = db.collection("hospitalsCollection");
  const hospitalDoctorsCol = db.collection("hospitalDoctorsCollection");
  const hospitalConversationsCol = db.collection("hospitalConversationsCollection");
  const hospitalMessagesCol = db.collection("hospitalMessagesCollection");
  const hospitalTicketsCol = db.collection("hospitalTicketsCollection");
  const usersCol = db.collection("usersCollections");

  const uploadDir = path.join(__dirname, "../../public/hospital-tickets");

  // --- Seed Initial Hospital and Doctor Data if empty ---
  async function seedDefaultData() {
    try {
      const count = await hospitalsCol.countDocuments();
      if (count === 0) {
        const defaultHospitals = [
          {
            name: "Evercare Hospital Dhaka",
            code: "EVERCARE-DHK",
            address: "Plot 81, Block E, Bashundhara R/A, Dhaka",
            city: "Dhaka",
            phone: "+880 2 8431661-5",
            email: "info@evercarebd.com",
            departments: ["Cardiology", "Neurology", "Orthopedics", "Pediatrics", "Emergency"],
            defaultDiscountPercent: 15,
            isActive: true,
            createdAt: new Date(),
          },
          {
            name: "Square Hospital Ltd.",
            code: "SQUARE-DHK",
            address: "18/F, Bir Uttam Qazi Nuruzzaman Sarak, West Panthapath, Dhaka",
            city: "Dhaka",
            phone: "+880 2 8159457",
            email: "info@squarehospital.com",
            departments: ["General Medicine", "Cardiology", "Gastroenterology", "Surgery"],
            defaultDiscountPercent: 20,
            isActive: true,
            createdAt: new Date(),
          },
          {
            name: "Popular Diagnostic Centre & Hospital",
            code: "POPULAR-DHN",
            address: "House 16, Road 2, Dhanmondi R/A, Dhaka",
            city: "Dhaka",
            phone: "+880 9613 787801",
            email: "dhanmondi@popular.com.bd",
            departments: ["Diagnostic Lab", "Cardiology", "Gynecology", "ENT", "Eye"],
            defaultDiscountPercent: 25,
            isActive: true,
            createdAt: new Date(),
          },
          {
            name: "United Hospital Limited",
            code: "UNITED-GUL",
            address: "Plot 15, Road 71, Gulshan-2, Dhaka",
            city: "Dhaka",
            phone: "+880 2 8836000",
            email: "info@uhlbd.com",
            departments: ["Cardiac Care", "Oncology", "Nephrology", "Urology"],
            defaultDiscountPercent: 15,
            isActive: true,
            createdAt: new Date(),
          },
        ];

        const insertRes = await hospitalsCol.insertMany(defaultHospitals);
        const hospitalIds = Object.values(insertRes.insertedIds);

        const defaultDoctors = [
          {
            hospitalId: hospitalIds[0],
            hospitalName: "Evercare Hospital Dhaka",
            name: "Prof. Dr. Shams Munir",
            specialty: "Cardiology & Interventional Cardiologist",
            degrees: "MBBS, FCPS (Med), MD (Cardiology), FACC (USA)",
            roomNo: "Room 402, Level 4",
            consultationFee: 2000,
            availableDays: "Sat, Mon, Wed",
            availableTime: "05:00 PM - 09:00 PM",
            isAvailable: true,
          },
          {
            hospitalId: hospitalIds[1],
            hospitalName: "Square Hospital Ltd.",
            name: "Dr. Farhana Ahmed",
            specialty: "General Medicine & Diabetology",
            degrees: "MBBS, MRCP (UK), FCPS",
            roomNo: "Chamber 205, Level 2",
            consultationFee: 1500,
            availableDays: "Sun, Tue, Thu",
            availableTime: "06:00 PM - 09:30 PM",
            isAvailable: true,
          },
          {
            hospitalId: hospitalIds[2],
            hospitalName: "Popular Diagnostic Centre & Hospital",
            name: "Dr. K. M. Mahbubur Rahman",
            specialty: "Neurology & Spine Specialist",
            degrees: "MBBS, MD (Neurology), Fellow WHO",
            roomNo: "Building 2, Room 310",
            consultationFee: 1200,
            availableDays: "Everyday (Except Fri)",
            availableTime: "04:30 PM - 08:30 PM",
            isAvailable: true,
          },
          {
            hospitalId: hospitalIds[3],
            hospitalName: "United Hospital Limited",
            name: "Dr. Nazneen Sultana",
            specialty: "Gynecology & Obstetrics",
            degrees: "MBBS, DGO, FCPS (Gynae)",
            roomNo: "Level 3, Suite 304",
            consultationFee: 1800,
            availableDays: "Sat, Sun, Tue, Thu",
            availableTime: "05:00 PM - 08:00 PM",
            isAvailable: true,
          },
        ];

        await hospitalDoctorsCol.insertMany(defaultDoctors);
      }
    } catch (err) {
      console.error("[MyHospital] Error seeding initial data:", err);
    }
  }

  // Defer seeding — wait until MongoDB client is fully connected
  // setImmediate is too early; use a short retry loop instead
  function trySeedWithRetry(attemptsLeft = 5, delayMs = 2000) {
    setTimeout(async () => {
      try {
        await seedDefaultData();
      } catch (err) {
        if (
          err?.name === "MongoNotConnectedError" &&
          attemptsLeft > 1
        ) {
          console.warn(
            `[MyHospital] MongoDB not ready yet, retrying seed in ${delayMs}ms (${attemptsLeft - 1} attempts left)...`
          );
          trySeedWithRetry(attemptsLeft - 1, delayMs);
        } else {
          console.error("[MyHospital] Seed failed permanently:", err);
        }
      }
    }, delayMs);
  }
  trySeedWithRetry();

  // ==========================================
  // 1. PUBLIC / USER GET HOSPITALS & DOCTORS
  // ==========================================
  router.get("/hospitals-and-doctors", async (req, res) => {
    try {
      const hospitals = await hospitalsCol.find({ isActive: true, status: "approved" }).toArray();
      const doctors = await hospitalDoctorsCol.find({ isAvailable: true }).toArray();
      res.json({
        success: true,
        data: {
          hospitals,
          doctors,
        },
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // ==========================================
  // 2. USER: INIT / GET ACTIVE CONVERSATION
  // ==========================================
  router.post("/conversations/init", verifyTokenEarly, async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);
      const { initialMessage, problemCategory, locationPreference } = req.body;

      // Find if there is an active/waiting conversation
      let conversation = await hospitalConversationsCol.findOne({
        userId,
        status: { $in: ["waiting", "active", "suggested", "ticket_generated"] },
      });

      if (!conversation) {
        const newConv = {
          userId,
          userName: req.user.name || "FlyBook User",
          userPhone: req.user.number || "",
          userEmail: req.user.email || "",
          userPhotoURL: req.user.photoURL || "",
          status: "waiting", // waiting | active | suggested | ticket_generated | completed | closed
          userProblemSummary: initialMessage || "Medical consultation request",
          problemCategory: problemCategory || "General Consultation",
          locationPreference: locationPreference || "Any",
          assignedAdminId: null,
          unreadUserCount: 0,
          unreadAdminCount: 1,
          lastMessageText: initialMessage || "Started consultation",
          lastMessageAt: new Date(),
          createdAt: new Date(),
          updatedAt: new Date(),
        };

        const result = await hospitalConversationsCol.insertOne(newConv);
        conversation = { _id: result.insertedId, ...newConv };

        // Save initial message if provided
        if (initialMessage) {
          const msgObj = {
            conversationId: conversation._id,
            senderId: userId,
            senderName: req.user.name || "User",
            senderRole: "user",
            messageType: "text",
            text: initialMessage,
            isRead: false,
            createdAt: new Date(),
          };
          await hospitalMessagesCol.insertOne(msgObj);
        }

        // Notify Admin Desk via Socket
        io.to("hospital_admin_desk").emit("hospital:new_conversation", {
          conversation,
        });
      }

      res.json({
        success: true,
        data: conversation,
      });
    } catch (error) {
      console.error("[MyHospital] Init conversation error:", error);
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // Get active session for logged-in user
  router.get("/conversations/my-active", verifyTokenEarly, async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);
      const conversation = await hospitalConversationsCol.findOne(
        {
          userId,
          status: { $in: ["waiting", "active", "suggested", "ticket_generated"] },
        },
        { sort: { updatedAt: -1 } }
      );

      res.json({
        success: true,
        data: conversation || null,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // ==========================================
  // 3. CONVERSATION MESSAGES
  // ==========================================
  router.get("/conversations/:id/messages", verifyTokenEarly, async (req, res) => {
    try {
      const convId = new ObjectId(req.params.id);
      const limit = parseInt(req.query.limit) || 50;

      const messages = await hospitalMessagesCol
        .find({ conversationId: convId })
        .sort({ createdAt: 1 })
        .limit(limit)
        .toArray();

      // Mark unread messages as read depending on caller role
      const isAdmin = req.user.role === "admin";
      if (isAdmin) {
        await hospitalConversationsCol.updateOne(
          { _id: convId },
          { $set: { unreadAdminCount: 0 } }
        );
        await hospitalMessagesCol.updateMany(
          { conversationId: convId, senderRole: "user", isRead: false },
          { $set: { isRead: true } }
        );
      } else {
        await hospitalConversationsCol.updateOne(
          { _id: convId },
          { $set: { unreadUserCount: 0 } }
        );
        await hospitalMessagesCol.updateMany(
          { conversationId: convId, senderRole: "admin", isRead: false },
          { $set: { isRead: true } }
        );
      }

      res.json({
        success: true,
        data: messages,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // Send message via HTTP fallback
  router.post("/conversations/:id/messages", verifyTokenEarly, async (req, res) => {
    try {
      const convId = new ObjectId(req.params.id);
      const { text, messageType = "text", metadata = null } = req.body;
      const isAdmin = req.user.role === "admin";
      const senderRole = isAdmin ? "admin" : "user";

      const messageObj = {
        conversationId: convId,
        senderId: new ObjectId(req.user._id),
        senderName: req.user.name || (isAdmin ? "Hospital Support Admin" : "User"),
        senderRole,
        messageType,
        text: text || "",
        metadata,
        isRead: false,
        createdAt: new Date(),
      };

      const result = await hospitalMessagesCol.insertOne(messageObj);
      messageObj._id = result.insertedId;

      // Update Conversation record
      const updateDoc = {
        $set: {
          lastMessageText: text || `[${messageType}]`,
          lastMessageAt: new Date(),
          updatedAt: new Date(),
        },
        $inc: isAdmin ? { unreadUserCount: 1 } : { unreadAdminCount: 1 },
      };
      if (isAdmin) {
        updateDoc.$set.status = "active";
      }

      await hospitalConversationsCol.updateOne({ _id: convId }, updateDoc);

      // Emit to room
      io.to(`hospital_room_${convId}`).emit("hospital:new_message", messageObj);
      io.to("hospital_admin_desk").emit("hospital:desk_message_update", {
        conversationId: convId,
        message: messageObj,
      });

      res.json({
        success: true,
        data: messageObj,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // ==========================================
  // 4. USER TICKETS
  // ==========================================
  router.get("/tickets/my-tickets", verifyTokenEarly, async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);
      const tickets = await hospitalTicketsCol
        .find({ userId })
        .sort({ createdAt: -1 })
        .toArray();

      res.json({
        success: true,
        data: tickets,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  router.get("/tickets/:id", verifyTokenEarly, async (req, res) => {
    try {
      const ticketId = new ObjectId(req.params.id);
      const ticket = await hospitalTicketsCol.findOne({ _id: ticketId });
      if (!ticket) {
        return res.status(404).json({ success: false, message: "Ticket not found" });
      }

      res.json({
        success: true,
        data: ticket,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // ==========================================
  // 5. ADMIN: CONVERSATION QUEUE & USER SUMMARY
  // ==========================================
  router.get("/admin/conversations", verifyTokenEarly, async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({ success: false, message: "Unauthorized admin access" });
      }

      const { status, search } = req.query;
      const query = {};
      if (status && status !== "all") {
        query.status = status;
      }
      if (search) {
        query.$or = [
          { userName: { $regex: search, $options: "i" } },
          { userPhone: { $regex: search, $options: "i" } },
          { userProblemSummary: { $regex: search, $options: "i" } },
        ];
      }

      const conversations = await hospitalConversationsCol
        .find(query)
        .sort({ lastMessageAt: -1 })
        .toArray();

      res.json({
        success: true,
        data: conversations,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // Get user profile & Live Wallet/Coin Information for Admin Desk
  router.get("/admin/user-summary/:userId", verifyTokenEarly, async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({ success: false, message: "Unauthorized" });
      }

      const userId = new ObjectId(req.params.userId);
      const targetUser = await usersCol.findOne(
        { _id: userId },
        {
          projection: {
            password: 0,
          },
        }
      );

      if (!targetUser) {
        return res.status(404).json({ success: false, message: "User not found" });
      }

      const previousTickets = await hospitalTicketsCol
        .find({ userId })
        .sort({ createdAt: -1 })
        .limit(5)
        .toArray();

      res.json({
        success: true,
        data: {
          user: {
            _id: targetUser._id,
            name: targetUser.name || "FlyBook Member",
            number: targetUser.number || "",
            email: targetUser.email || "",
            photoURL: targetUser.photoURL || "",
            flyWallet: targetUser.flyWallet || targetUser.coins || 0,
            address: targetUser.address || targetUser.location || "Bangladesh",
            createdAt: targetUser.createdAt,
          },
          previousTickets,
        },
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // ==========================================
  // 6. ADMIN: GENERATE TICKET & PDF
  // ==========================================
  router.post("/admin/tickets/generate", verifyTokenEarly, async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({ success: false, message: "Unauthorized" });
      }

      const {
        conversationId,
        userId,
        patientName,
        patientPhone,
        patientAge = "N/A",
        patientGender = "N/A",
        hospitalId,
        hospitalName,
        hospitalAddress,
        doctorId,
        doctorName,
        doctorSpecialty,
        doctorDegrees,
        serviceType = "Doctor Consultation",
        appointmentDate,
        appointmentTime,
        originalFee = 1000,
        discountPercent = 20,
        coinsUsed = 0,
        specialInstructions = "",
      } = req.body;

      if (!userId || !hospitalName || !doctorName || !appointmentDate) {
        return res.status(400).json({
          success: false,
          message: "Required ticket fields are missing (userId, hospitalName, doctorName, appointmentDate)",
        });
      }

      const fee = Number(originalFee) || 0;
      const discount = Number(discountPercent) || 0;
      const discountAmount = Math.round((fee * discount) / 100);
      const finalPayableAmount = Math.max(0, fee - discountAmount);

      // Generate Ticket Number: FB-HOSP-YYYY-XXXXX
      const year = new Date().getFullYear();
      const randNum = Math.floor(10000 + Math.random() * 90000);
      const ticketNumber = `FB-HOSP-${year}-${randNum}`;

      // Fetch patient username & hospital code/ID for the ticket
      let patientUsername = req.body.patientUsername || req.body.userName || "";
      if (!patientUsername && ObjectId.isValid(userId)) {
        const patientDoc = await usersCol.findOne(
          { _id: new ObjectId(userId) },
          { projection: { userName: 1, username: 1, name: 1 } }
        );
        patientUsername = patientDoc?.userName || patientDoc?.username || patientDoc?.name || "";
      }

      let resolvedHospitalId = hospitalId && ObjectId.isValid(hospitalId) ? new ObjectId(hospitalId) : null;
      let hospitalCode = req.body.hospitalCode || "";
      if (resolvedHospitalId) {
        const hospDoc = await hospitalsCol.findOne(
          { _id: resolvedHospitalId },
          { projection: { code: 1, name: 1 } }
        );
        hospitalCode = hospDoc?.code || "";
        if (!hospitalCode && hospDoc?.name) {
          // Generate short code from name: e.g. "Dhaka Central Hospital" → "DHAKA-CTR"
          const words = hospDoc.name.trim().split(/\s+/);
          hospitalCode = words.map((w) => w.substring(0, 4).toUpperCase()).join("-").substring(0, 15);
        }
        if (!hospitalCode) hospitalCode = "HOSP-" + String(resolvedHospitalId).substring(0, 6).toUpperCase();
      } else if (hospitalName) {
        const hospDoc = await hospitalsCol.findOne(
          { name: { $regex: new RegExp("^" + hospitalName.trim() + "$", "i") } },
          { projection: { _id: 1, code: 1 } }
        );
        if (hospDoc) {
          resolvedHospitalId = hospDoc._id;
          hospitalCode = hospDoc.code || "";
        }
        if (!hospitalCode && hospitalName) {
          // Generate short code from provided hospital name
          const words = hospitalName.trim().split(/\s+/);
          hospitalCode = words.map((w) => w.substring(0, 4).toUpperCase()).join("-").substring(0, 15);
        }
      }
      const hospitalDisplayId = hospitalCode || (hospitalName ? hospitalName.substring(0, 15).toUpperCase() : "N/A");

      const ticketPayload = {
        ticketNumber,
        conversationId: conversationId && ObjectId.isValid(conversationId) ? new ObjectId(conversationId) : null,
        userId: new ObjectId(userId),
        patientUsername: patientUsername || "N/A",
        patientName,
        patientPhone,
        patientAge,
        patientGender,
        hospitalId: resolvedHospitalId,
        hospitalDisplayId,
        hospitalName,
        hospitalAddress: hospitalAddress || "Partner Hospital Center",
        doctorId: doctorId && ObjectId.isValid(doctorId) ? new ObjectId(doctorId) : null,
        doctorName,
        doctorSpecialty: doctorSpecialty || "Specialist",
        doctorDegrees: doctorDegrees || "MBBS",
        serviceType,
        appointmentDate,
        appointmentTime,
        originalFee: fee,
        discountPercent: discount,
        discountAmount,
        finalPayableAmount,
        coinsUsed: Number(coinsUsed) || 0,
        specialInstructions,
        status: "issued", // issued | confirmed | attended | cancelled
        issuedByAdminId: new ObjectId(req.user._id),
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      // Generate PDF file
      const { relativeUrl } = await generateHospitalTicketPDF(ticketPayload, uploadDir);
      ticketPayload.pdfUrl = relativeUrl;

      // Save ticket in DB
      const ticketInsert = await hospitalTicketsCol.insertOne(ticketPayload);
      ticketPayload._id = ticketInsert.insertedId;

      // Update Conversation status
      if (conversationId) {
        const convObjId = new ObjectId(conversationId);
        await hospitalConversationsCol.updateOne(
          { _id: convObjId },
          {
            $set: {
              status: "ticket_generated",
              activeTicketId: ticketPayload._id,
              selectedHospitalId: ticketPayload.hospitalId,
              selectedDoctorId: ticketPayload.doctorId,
              selectedHospitalName: ticketPayload.hospitalName,
              selectedDoctorName: ticketPayload.doctorName,
              lastMessageText: `🎫 Ticket Generated: ${ticketNumber}`,
              lastMessageAt: new Date(),
              updatedAt: new Date(),
            },
          }
        );

        // Inject ticket message into chat
        const ticketMessage = {
          conversationId: convObjId,
          senderId: new ObjectId(req.user._id),
          senderName: "Hospital Admin Desk",
          senderRole: "admin",
          messageType: "ticket_card",
          text: `🎉 Appointment Ticket Generated! Ticket: ${ticketNumber}`,
          ticketId: ticketPayload._id,
          metadata: {
            ticketNumber,
            hospitalName,
            doctorName,
            appointmentDate,
            appointmentTime,
            finalPayableAmount,
            discountPercent,
            pdfUrl: relativeUrl,
          },
          isRead: false,
          createdAt: new Date(),
        };

        await hospitalMessagesCol.insertOne(ticketMessage);

        // Broadcast to Room
        io.to(`hospital_room_${conversationId}`).emit("hospital:ticket_created", {
          ticket: ticketPayload,
          message: ticketMessage,
        });

        // 🏥 Broadcast to Hospital Management Portal
        if (hospitalId) {
          io.to(`hospital_portal_${hospitalId.toString()}`).emit("hospital:incoming_ticket", {
            ticket: ticketPayload,
            message: `New Patient Ticket #${ticketNumber} issued for Dr. ${doctorName}`,
            timestamp: new Date(),
          });
        }
      }

      // 🔔 Send Push Notification to User — Ticket Ready
      try {
        sendPushNotification(
          userId.toString(),
          "🎉 Your Appointment Ticket is Ready!",
          `Ticket ${ticketNumber} for ${doctorName} at ${hospitalName} — ${discountPercent}% FlyBook Discount applied!`,
          {
            type: "hospital_ticket",
            ticketId: ticketPayload._id.toString(),
            ticketNumber,
            pdfUrl: relativeUrl,
            screen: "SocialResponse",
            hospitalTab: "tickets",
          }
        ).catch((err) => console.warn("[MyHospital] FCM (ticket) error:", err));
      } catch (fcmErr) {
        console.warn("[MyHospital] FCM Notification error:", fcmErr);
      }

      res.status(201).json({
        success: true,
        message: "Hospital Ticket & PDF generated successfully",
        data: ticketPayload,
      });
    } catch (error) {
      console.error("[MyHospital] Ticket generation error:", error);
      res.status(500).json({ success: false, message: error.message });
    }
  });

  // Update Conversation Status
  router.patch("/admin/conversations/:id/status", verifyTokenEarly, async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({ success: false, message: "Unauthorized" });
      }

      const convId = new ObjectId(req.params.id);
      const { status } = req.body;

      await hospitalConversationsCol.updateOne(
        { _id: convId },
        { $set: { status, updatedAt: new Date() } }
      );

      io.to(`hospital_room_${req.params.id}`).emit("hospital:status_change", {
        conversationId: req.params.id,
        status,
      });

      // 🔔 Push Notification to User on status change (completed / closed)
      if (status === "completed" || status === "closed") {
        try {
          const conversation = await hospitalConversationsCol.findOne({ _id: convId });
          if (conversation && conversation.userId) {
            const statusLabel = status === "completed" ? "Completed ✅" : "Closed 🔒";
            sendPushNotification(
              conversation.userId.toString(),
              `🏥 Hospital Session ${statusLabel}`,
              "Your hospital support session has been closed. Start a new request anytime from My Hospital.",
              {
                type: "hospital_status_change",
                conversationId: req.params.id,
                status,
                screen: "SocialResponse",
                hospitalTab: "consultation",
              }
            ).catch((err) => console.warn("[MyHospital] Push (status) error:", err));
          }
        } catch (e) {
          console.error("[MyHospital] Status push notification error:", e.message);
        }
      }

      res.json({ success: true, message: `Status updated to ${status}` });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  return router;
}

module.exports = {
  createHospitalRoutes,
};
