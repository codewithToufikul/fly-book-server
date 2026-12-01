const express = require("express");
const { ObjectId } = require("mongodb");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const JWT_SECRET = process.env.JWT_SECRET || "flybook_hospital_portal_secret_key_2026";

function createHospitalPortalRoutes(db, io) {
  const router = express.Router();

  const hospitalsCol = db.collection("hospitalsCollection");
  const hospitalDoctorsCol = db.collection("hospitalDoctorsCollection");
  const hospitalTicketsCol = db.collection("hospitalTicketsCollection");
  const hospitalConversationsCol = db.collection("hospitalConversationsCollection");

  // --- Auth Middleware for Hospital Portal ---
  const verifyHospitalToken = (req, res, next) => {
    try {
      const authHeader = req.headers.authorization;
      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ success: false, message: "Authorization token required" });
      }

      const token = authHeader.split(" ")[1];
      const decoded = jwt.verify(token, JWT_SECRET);
      req.hospital = decoded;
      next();
    } catch (err) {
      return res.status(401).json({ success: false, message: "Invalid or expired token" });
    }
  };

  // ==========================================
  // 1. HOSPITAL REGISTRATION (ONBOARDING)
  // ==========================================
  router.post("/register", async (req, res) => {
    try {
      const {
        hospitalName,
        code,
        adminName,
        email,
        password,
        phone,
        city,
        address,
        departments,
        defaultDiscountPercent,
        licenseNumber,
      } = req.body;

      if (!hospitalName || !email || !password) {
        return res.status(400).json({
          success: false,
          message: "Hospital name, email, and password are required.",
        });
      }

      const normalizedEmail = email.trim().toLowerCase();

      // Check if email already registered
      const existing = await hospitalsCol.findOne({
        $or: [
          { email: normalizedEmail },
          { adminEmail: normalizedEmail },
        ],
      });

      if (existing && existing.passwordHash) {
        return res.status(400).json({
          success: false,
          message: "An account with this email already exists. Please login.",
        });
      }

      const salt = await bcrypt.genSalt(10);
      const passwordHash = await bcrypt.hash(password, salt);

      const generatedCode =
        code ||
        hospitalName
          .replace(/[^a-zA-Z0-9]/g, "")
          .substring(0, 8)
          .toUpperCase() + "-" + Math.floor(100 + Math.random() * 900);

      const hospitalDoc = {
        name: hospitalName.trim(),
        code: generatedCode,
        adminName: adminName ? adminName.trim() : "Hospital Admin",
        adminEmail: normalizedEmail,
        email: normalizedEmail,
        passwordHash,
        phone: phone ? phone.trim() : "",
        city: city ? city.trim() : "Dhaka",
        address: address ? address.trim() : "",
        departments: Array.isArray(departments) && departments.length > 0
          ? departments
          : ["General Medicine", "Cardiology", "Emergency"],
        defaultDiscountPercent: Number(defaultDiscountPercent) || 15,
        licenseNumber: licenseNumber || "",
        status: "pending", // requires FlyBook admin approval before portal access
        isActive: true,
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      let hospitalId;
      if (existing) {
        // Upgrade existing seeded hospital entry
        await hospitalsCol.updateOne(
          { _id: existing._id },
          { $set: hospitalDoc }
        );
        hospitalId = existing._id;
      } else {
        const result = await hospitalsCol.insertOne(hospitalDoc);
        hospitalId = result.insertedId;
      }

      delete hospitalDoc.passwordHash;

      // Notify FlyBook Admins via Socket.IO
      try {
        io.to("hospital_admin_desk").emit("hospital:new_registration", {
          hospital: { _id: hospitalId, ...hospitalDoc },
          message: `নতুন হাসপাতাল নিবন্ধিত হয়েছে: ${hospitalDoc.name} (অনুমোদন পেন্ডিং)`,
          timestamp: new Date(),
        });
      } catch (e) {
        console.error("[Hospital Portal] Failed to emit new_registration socket:", e);
      }

      res.status(201).json({
        success: true,
        requiresApproval: true,
        message: "হাসপাতাল সফলভাবে নিবন্ধিত হয়েছে! FlyBook Admin কর্তৃক অনুমোদন সম্পন্ন হলে আপনি ড্যাশবোর্ডে প্রবেশ করতে পারবেন।",
        hospital: { _id: hospitalId, ...hospitalDoc },
      });
    } catch (err) {
      console.error("[Hospital Portal] Register error:", err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 2. HOSPITAL LOGIN
  // ==========================================
  router.post("/login", async (req, res) => {
    try {
      const { email, password } = req.body;

      if (!email || !password) {
        return res.status(400).json({
          success: false,
          message: "Email and password are required.",
        });
      }

      const normalizedEmail = email.trim().toLowerCase();

      let hospital = await hospitalsCol.findOne({
        $or: [{ email: normalizedEmail }, { adminEmail: normalizedEmail }],
      });

      // Auto-provision demo account for Evercare Hospital for instant testing
      if (!hospital && normalizedEmail === "info@evercarebd.com") {
        const salt = await bcrypt.genSalt(10);
        const passwordHash = await bcrypt.hash("hospital123", salt);
        const demoDoc = {
          name: "Evercare Hospital Dhaka",
          code: "EVERCARE-DHK",
          adminName: "Dr. Arifur Rahman (Medical Director)",
          adminEmail: normalizedEmail,
          email: normalizedEmail,
          passwordHash,
          phone: "+880 2 8431661-5",
          emergencyPhone: "10678",
          city: "Dhaka",
          address: "Plot 81, Block E, Bashundhara R/A, Dhaka 1229",
          departments: ["Cardiology", "Neurology", "Orthopedics", "Pediatrics", "Emergency", "General Medicine"],
          defaultDiscountPercent: 15,
          licenseNumber: "DGHS-DHK-2024-8842",
          status: "approved",
          isActive: true,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        const result = await hospitalsCol.insertOne(demoDoc);
        hospital = { _id: result.insertedId, ...demoDoc };
      } else if (hospital && !hospital.passwordHash && normalizedEmail === "info@evercarebd.com") {
        const salt = await bcrypt.genSalt(10);
        const passwordHash = await bcrypt.hash("hospital123", salt);
        await hospitalsCol.updateOne(
          { _id: hospital._id },
          { $set: { passwordHash, adminEmail: normalizedEmail, updatedAt: new Date() } }
        );
        hospital.passwordHash = passwordHash;
      }

      if (!hospital) {
        return res.status(401).json({
          success: false,
          message: "No hospital found with this email. Please register.",
        });
      }

      if (!hospital.passwordHash) {
        return res.status(401).json({
          success: false,
          message: "Hospital account has not been setup with a password yet. Please register.",
        });
      }

      const isMatch = await bcrypt.compare(password, hospital.passwordHash);
      if (!isMatch) {
        return res.status(401).json({
          success: false,
          message: "Invalid credentials. Password does not match.",
        });
      }

      if (hospital.status === "pending") {
        return res.status(403).json({
          success: false,
          status: "pending",
          message: "আপনার হাসপাতাল অ্যাকাউন্টটি পর্যালোচনার জন্য প্রক্রিয়াধীন রয়েছে (Pending Approval)। FlyBook Admin অনুমোদন দেওয়ার পর আপনি লগইন করতে পারবেন।",
        });
      }

      if (hospital.status === "rejected") {
        return res.status(403).json({
          success: false,
          status: "rejected",
          message: "আপনার হাসপাতাল অ্যাকাউন্টের আবেদনটি বাতিল (Rejected) করা হয়েছে। সহায়তার জন্য FlyBook সাপোর্ট টিমের সাথে যোগাযোগ করুন।",
        });
      }

      if (hospital.isActive === false) {
        return res.status(403).json({
          success: false,
          message: "Your hospital account has been suspended. Please contact FlyBook support.",
        });
      }

      const token = jwt.sign(
        {
          hospitalId: hospital._id.toString(),
          name: hospital.name,
          email: normalizedEmail,
          code: hospital.code,
        },
        JWT_SECRET,
        { expiresIn: "60d" }
      );

      const hospitalData = { ...hospital };
      delete hospitalData.passwordHash;

      res.json({
        success: true,
        message: "Login successful!",
        token,
        hospital: hospitalData,
      });
    } catch (err) {
      console.error("[Hospital Portal] Login error:", err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 3. CURRENT AUTHENTICATED HOSPITAL
  // ==========================================
  router.get("/me", verifyHospitalToken, async (req, res) => {
    try {
      const hospital = await hospitalsCol.findOne(
        { _id: new ObjectId(req.hospital.hospitalId) },
        { projection: { passwordHash: 0 } }
      );

      if (!hospital) {
        return res.status(404).json({ success: false, message: "Hospital not found." });
      }

      res.json({ success: true, hospital });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 4. LIVE DASHBOARD STATS
  // ==========================================
  router.get("/stats", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);

      // Total tickets for this hospital
      const allTickets = await hospitalTicketsCol
        .find({ hospitalId })
        .sort({ createdAt: -1 })
        .toArray();

      const totalTickets = allTickets.length;

      // Today's tickets
      const startOfToday = new Date();
      startOfToday.setHours(0, 0, 0, 0);

      const todayTickets = allTickets.filter(
        (t) => new Date(t.createdAt) >= startOfToday
      );

      // Status breakdown
      const completedTickets = allTickets.filter((t) => t.status === "completed" || t.status === "attended");
      const activeTickets = allTickets.filter((t) => t.status === "issued" || t.status === "confirmed" || !t.status);
      const arrivedTickets = allTickets.filter((t) => t.status === "arrived");

      // Total discount savings
      const totalDiscountGiven = allTickets.reduce(
        (acc, t) => acc + (Number(t.discountAmount) || 0),
        0
      );

      // Total revenue generated
      const totalRevenue = allTickets.reduce(
        (acc, t) => acc + (Number(t.finalFee) || 0),
        0
      );

      // Doctors count
      const doctorCount = await hospitalDoctorsCol.countDocuments({
        hospitalId,
        isActive: { $ne: false },
      });

      // Recent 6 tickets
      const recentTickets = allTickets.slice(0, 6);

      res.json({
        success: true,
        stats: {
          totalTickets,
          todayTicketsCount: todayTickets.length,
          completedCount: completedTickets.length,
          activeCount: activeTickets.length,
          arrivedCount: arrivedTickets.length,
          totalDiscountGiven,
          totalRevenue,
          doctorCount,
          recentTickets,
        },
      });
    } catch (err) {
      console.error("[Hospital Portal] Stats error:", err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 5. GET TICKETS LIST (SEARCH & FILTER)
  // ==========================================
  router.get("/tickets", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const { status, dateFilter, search } = req.query;

      const query = { hospitalId };

      if (status && status !== "all") {
        if (status === "active") {
          query.status = { $in: ["issued", "confirmed", undefined] };
        } else {
          query.status = status;
        }
      }

      if (dateFilter === "today") {
        const start = new Date();
        start.setHours(0, 0, 0, 0);
        query.createdAt = { $gte: start };
      } else if (dateFilter === "week") {
        const weekAgo = new Date();
        weekAgo.setDate(weekAgo.getDate() - 7);
        query.createdAt = { $gte: weekAgo };
      } else if (dateFilter === "month") {
        const monthAgo = new Date();
        monthAgo.setDate(monthAgo.getDate() - 30);
        query.createdAt = { $gte: monthAgo };
      }

      if (search && search.trim()) {
        const searchRegex = new RegExp(search.trim(), "i");
        query.$or = [
          { ticketNumber: searchRegex },
          { userName: searchRegex },
          { userPhone: searchRegex },
          { doctorName: searchRegex },
          { department: searchRegex },
        ];
      }

      const tickets = await hospitalTicketsCol
        .find(query)
        .sort({ createdAt: -1 })
        .toArray();

      res.json({
        success: true,
        count: tickets.length,
        tickets,
      });
    } catch (err) {
      console.error("[Hospital Portal] Get tickets error:", err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 6. VERIFY / LOOKUP TICKET (QR OR CODE)
  // ==========================================
  router.get("/tickets/verify/:identifier", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const { identifier } = req.params;

      const cleanCode = identifier.trim();

      const query = {
        hospitalId,
        $or: [
          { ticketNumber: cleanCode },
          { ticketNumber: cleanCode.toUpperCase() },
          { ticketNumber: { $regex: new RegExp(cleanCode, "i") } },
        ],
      };

      if (ObjectId.isValid(cleanCode)) {
        query.$or.push({ _id: new ObjectId(cleanCode) });
      }

      if (ObjectId.isValid(cleanCode)) {
        query.$or.push({ _id: new ObjectId(cleanCode) });
      }

      const ticket = await hospitalTicketsCol.findOne(query);

      if (!ticket) {
        return res.status(404).json({
          success: false,
          message: "Ticket not found or does not belong to your hospital.",
        });
      }

      res.json({ success: true, ticket });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 7. UPDATE TICKET STATUS (ARRIVED / COMPLETED)
  // ==========================================
  router.patch("/tickets/:id/status", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const ticketId = new ObjectId(req.params.id);
      const { status, remarks } = req.body;

      if (!["issued", "arrived", "completed", "cancelled"].includes(status)) {
        return res.status(400).json({ success: false, message: "Invalid status" });
      }

      const updateFields = {
        status,
        updatedAt: new Date(),
      };

      if (status === "arrived") {
        updateFields.arrivedAt = new Date();
      } else if (status === "completed") {
        updateFields.completedAt = new Date();
      }
      if (remarks) {
        updateFields.hospitalRemarks = remarks;
      }

      const result = await hospitalTicketsCol.findOneAndUpdate(
        { _id: ticketId, hospitalId },
        { $set: updateFields },
        { returnDocument: "after" }
      );

      if (!result.value) {
        return res.status(404).json({ success: false, message: "Ticket not found" });
      }

      // Notify via socket to both portal room and app
      io.to(`hospital_portal_${hospitalId.toString()}`).emit("hospital:ticket_status_updated", {
        ticketId: ticketId.toString(),
        status,
        ticket: result.value,
      });

      res.json({
        success: true,
        message: `Ticket marked as ${status}!`,
        ticket: result.value,
      });
    } catch (err) {
      console.error("[Hospital Portal] Update ticket status error:", err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 8. DOCTOR MANAGEMENT (CRUD)
  // ==========================================
  router.get("/doctors", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const doctors = await hospitalDoctorsCol
        .find({ hospitalId })
        .sort({ name: 1 })
        .toArray();

      res.json({ success: true, count: doctors.length, doctors });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  router.post("/doctors", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const hospital = await hospitalsCol.findOne({ _id: hospitalId });

      const {
        name,
        specialty,
        qualification,
        degrees,
        department,
        regularFee,
        discountedFee,
        experience,
        visitingHours,
        visitingDays,
        roomNumber,
        photoUrl,
        bio,
      } = req.body;

      if (!name || !specialty) {
        return res.status(400).json({
          success: false,
          message: "Doctor name and specialty are required.",
        });
      }

      const calcRegFee = Number(regularFee) || 1000;
      const discountPercent = hospital?.defaultDiscountPercent || 15;
      const calcDiscountedFee =
        Number(discountedFee) ||
        Math.round(calcRegFee * (1 - discountPercent / 100));

      const newDoctor = {
        hospitalId,
        hospitalName: hospital?.name || "",
        name: name.trim(),
        specialty: specialty.trim(),
        qualification: qualification || degrees || "MBBS",
        department: department || specialty.trim(),
        regularFee: calcRegFee,
        discountedFee: calcDiscountedFee,
        discountPercent,
        experience: experience || "5+ Years",
        visitingHours: visitingHours || "5:00 PM - 9:00 PM",
        visitingDays: visitingDays || ["Sunday", "Monday", "Wednesday", "Thursday"],
        roomNumber: roomNumber || "Room 201",
        photoUrl: photoUrl || "",
        bio: bio || "",
        isActive: true,
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const result = await hospitalDoctorsCol.insertOne(newDoctor);

      res.status(201).json({
        success: true,
        message: "Doctor added successfully!",
        doctor: { _id: result.insertedId, ...newDoctor },
      });
    } catch (err) {
      console.error("[Hospital Portal] Add doctor error:", err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  router.put("/doctors/:id", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const doctorId = new ObjectId(req.params.id);

      const updateData = { ...req.body };
      delete updateData._id;
      delete updateData.hospitalId;
      updateData.updatedAt = new Date();

      if (updateData.regularFee) {
        updateData.regularFee = Number(updateData.regularFee);
      }
      if (updateData.discountedFee) {
        updateData.discountedFee = Number(updateData.discountedFee);
      }

      const result = await hospitalDoctorsCol.findOneAndUpdate(
        { _id: doctorId, hospitalId },
        { $set: updateData },
        { returnDocument: "after" }
      );

      if (!result.value) {
        return res.status(404).json({ success: false, message: "Doctor not found" });
      }

      res.json({
        success: true,
        message: "Doctor profile updated!",
        doctor: result.value,
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  router.delete("/doctors/:id", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const doctorId = new ObjectId(req.params.id);

      const result = await hospitalDoctorsCol.deleteOne({ _id: doctorId, hospitalId });

      if (result.deletedCount === 0) {
        return res.status(404).json({ success: false, message: "Doctor not found" });
      }

      res.json({ success: true, message: "Doctor deleted successfully." });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 9. HOSPITAL PROFILE & SETTINGS
  // ==========================================
  router.patch("/profile", verifyHospitalToken, async (req, res) => {
    try {
      const hospitalId = new ObjectId(req.hospital.hospitalId);
      const {
        name,
        phone,
        emergencyPhone,
        address,
        city,
        departments,
        defaultDiscountPercent,
        logoUrl,
        bannerUrl,
        description,
      } = req.body;

      const updateFields = { updatedAt: new Date() };

      if (name) updateFields.name = name.trim();
      if (phone) updateFields.phone = phone.trim();
      if (emergencyPhone) updateFields.emergencyPhone = emergencyPhone.trim();
      if (address) updateFields.address = address.trim();
      if (city) updateFields.city = city.trim();
      if (Array.isArray(departments)) updateFields.departments = departments;
      if (defaultDiscountPercent !== undefined) {
        updateFields.defaultDiscountPercent = Number(defaultDiscountPercent);
      }
      if (logoUrl) updateFields.logoUrl = logoUrl;
      if (bannerUrl) updateFields.bannerUrl = bannerUrl;
      if (description) updateFields.description = description;

      const result = await hospitalsCol.findOneAndUpdate(
        { _id: hospitalId },
        { $set: updateFields },
        { returnDocument: "after", projection: { passwordHash: 0 } }
      );

      res.json({
        success: true,
        message: "Hospital profile updated successfully!",
        hospital: result.value,
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ==========================================
  // 12. ADMIN APPROVAL & MANAGEMENT ENDPOINTS
  // ==========================================
  // List hospitals with optional status filter (e.g. pending, approved, rejected, all)
  router.get("/admin/hospitals", async (req, res) => {
    try {
      const { status } = req.query;
      const query = {};
      if (status && status !== "all") {
        query.status = status;
      }

      const hospitals = await hospitalsCol
        .find(query, { projection: { passwordHash: 0 } })
        .sort({ createdAt: -1 })
        .toArray();

      res.json({ success: true, hospitals });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // Approve or Reject a Hospital
  router.patch("/admin/hospitals/:id/status", async (req, res) => {
    try {
      const { id } = req.params;
      const { status, remarks } = req.body; // status: "approved" | "rejected" | "suspended"

      if (!["approved", "rejected", "suspended", "pending"].includes(status)) {
        return res.status(400).json({ success: false, message: "Invalid status" });
      }

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({ success: false, message: "Invalid hospital ID" });
      }

      const updateData = {
        status,
        updatedAt: new Date(),
        ...(status === "approved" ? { isActive: true, approvedAt: new Date() } : {}),
        ...(status === "rejected" ? { isActive: false, rejectedAt: new Date() } : {}),
        ...(remarks ? { adminRemarks: remarks } : {}),
      };

      const result = await hospitalsCol.findOneAndUpdate(
        { _id: new ObjectId(id) },
        { $set: updateData },
        { returnDocument: "after", projection: { passwordHash: 0 } }
      );

      if (!result.value) {
        return res.status(404).json({ success: false, message: "Hospital not found" });
      }

      // Notify hospital portal or admins via socket
      try {
        io.emit("hospital:status_changed", {
          hospitalId: id,
          status,
          hospital: result.value,
        });
      } catch (e) {
        console.error("Socket emit failed:", e);
      }

      res.json({
        success: true,
        message: `হাসপাতালের স্ট্যাটাস পরিবর্তন করে '${status}' করা হয়েছে।`,
        hospital: result.value,
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  return router;
}

module.exports = { createHospitalPortalRoutes };
