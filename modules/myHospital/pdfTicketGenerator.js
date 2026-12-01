const PDFDocument = require("pdfkit");
const fs = require("fs");
const path = require("path");
const QRCode = require("qrcode");

/**
 * Generate a professional Hospital Referral & Appointment Ticket PDF
 * @param {Object} ticketData
 * @param {string} uploadDir - Absolute path to public/hospital-tickets
 * @returns {Promise<{ filePath: string, fileName: string, relativeUrl: string }>}
 */
async function generateHospitalTicketPDF(ticketData, uploadDir) {
  return new Promise(async (resolve, reject) => {
    try {
      if (!fs.existsSync(uploadDir)) {
        fs.mkdirSync(uploadDir, { recursive: true });
      }

      const fileName = `ticket_${ticketData.ticketNumber || Date.now()}_${Math.random().toString(36).substring(2, 7)}.pdf`;
      const filePath = path.join(uploadDir, fileName);
      const relativeUrl = `/public/hospital-tickets/${fileName}`;

      const doc = new PDFDocument({
        size: "A4",
        margin: 40,
      });

      const writeStream = fs.createWriteStream(filePath);
      doc.pipe(writeStream);

      // Colors
      const primaryColor = "#0D9488"; // Teal/Emerald
      const secondaryColor = "#1E293B"; // Slate 800
      const lightBg = "#F0FDFA"; // Teal 50
      const grayText = "#64748B"; // Slate 500
      const accentGreen = "#10B981"; // Emerald

      // --- Header Background & Branding ---
      doc.rect(40, 40, 515, 80).fill(lightBg);
      doc.rect(40, 40, 6, 80).fill(primaryColor);

      // Title & Logo Text
      doc
        .fillColor(primaryColor)
        .font("Helvetica-Bold")
        .fontSize(20)
        .text("FLYBOOK HEALTHCARE NETWORK", 60, 55);

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(10)
        .text("Official Hospital Referral & Digital Appointment Ticket", 60, 80);

      doc
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .fontSize(9)
        .text("24/7 Social Response & Medical Support", 60, 95);

      // Status Badge (Top Right)
      doc.roundedRect(420, 55, 120, 26, 4).fill(accentGreen);
      doc
        .fillColor("#FFFFFF")
        .font("Helvetica-Bold")
        .fontSize(10)
        .text("CONFIRMED", 435, 62, { width: 90, align: "center" });

      // --- Ticket Meta Info Bar ---
      doc.rect(40, 130, 515, 30).fill("#F8FAFC");
      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(9)
        .text("Ticket Number:", 50, 140)
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .text(ticketData.ticketNumber || "N/A", 125, 140);

      const issueDate = ticketData.createdAt
        ? new Date(ticketData.createdAt).toLocaleDateString("en-US", {
            day: "numeric",
            month: "short",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
          })
        : new Date().toLocaleDateString();

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(9)
        .text("Issue Date:", 360, 140)
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .text(issueDate, 415, 140);

      // --- Section 1: Patient Information ---
      doc.rect(40, 175, 515, 24).fill(primaryColor);
      doc
        .fillColor("#FFFFFF")
        .font("Helvetica-Bold")
        .fontSize(11)
        .text("PATIENT INFORMATION", 50, 181);

      doc.rect(40, 199, 515, 80).fill("#FFFFFF").stroke("#E2E8F0");

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(9)
        .text("Patient Name:", 55, 210)
        .text("Contact Number:", 55, 230)
        .text("Age / Gender:", 55, 250);

      doc
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .fontSize(10)
        .text(ticketData.patientName || "Anonymous Patient", 140, 210)
        .text(ticketData.patientPhone || "N/A", 140, 230)
        .text(`${ticketData.patientAge || "N/A"} / ${ticketData.patientGender || "N/A"}`, 140, 250);

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(9)
        .text("Username:", 320, 210)
        .text("Service Category:", 320, 230)
        .text("Coins Applied:", 320, 250);

      doc
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .fontSize(10)
        .text(ticketData.patientUsername || ticketData.userName || "N/A", 415, 210)
        .text(ticketData.serviceType || "Doctor Consultation", 415, 230)
        .text(`${ticketData.coinsUsed || 0} Coins (FlyWallet)`, 415, 250);

      // --- Section 2: Hospital & Appointment Details ---
      doc.rect(40, 295, 515, 24).fill(primaryColor);
      doc
        .fillColor("#FFFFFF")
        .font("Helvetica-Bold")
        .fontSize(11)
        .text("HOSPITAL & APPOINTMENT DETAILS", 50, 301);

      doc.rect(40, 319, 515, 105).fill("#FFFFFF").stroke("#E2E8F0");

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(9)
        .text("Hospital Name:", 55, 330)
        .text("Hospital ID:", 55, 350)
        .text("Doctor Name:", 55, 375)
        .text("Specialty & Degrees:", 55, 395);

      doc
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .fontSize(10)
        .text(ticketData.hospitalName || "Partner Hospital", 150, 330)
        .font("Helvetica")
        .fontSize(9)
        .text(ticketData.hospitalDisplayId || String(ticketData.hospitalId || "N/A"), 150, 350, { width: 200 })
        .font("Helvetica-Bold")
        .fontSize(10)
        .text(ticketData.doctorName || "General Specialist", 150, 375)
        .font("Helvetica")
        .fontSize(9)
        .text(`${ticketData.doctorSpecialty || "General"} | ${ticketData.doctorDegrees || "MBBS"}`, 150, 395);

      // Appointment Slot Box
      doc.roundedRect(380, 365, 160, 50, 4).fill(lightBg).stroke(primaryColor);
      doc
        .fillColor(primaryColor)
        .font("Helvetica-Bold")
        .fontSize(9)
        .text("APPOINTMENT SCHEDULE", 390, 372, { width: 140, align: "center" })
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .fontSize(11)
        .text(ticketData.appointmentDate || "TBD", 390, 388, { width: 140, align: "center" })
        .font("Helvetica")
        .fontSize(9)
        .text(ticketData.appointmentTime || "Regular Hours", 390, 402, { width: 140, align: "center" });

      // --- Section 3: Benefits & Exclusive FlyBook Discount ---
      doc.rect(40, 440, 515, 24).fill(primaryColor);
      doc
        .fillColor("#FFFFFF")
        .font("Helvetica-Bold")
        .fontSize(11)
        .text("BENEFITS & EXCLUSIVE FLYBOOK DISCOUNT", 50, 446);

      doc.rect(40, 464, 515, 80).fill("#FFFFFF").stroke("#E2E8F0");

      const discount = Number(ticketData.discountPercent) || 0;

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(10)
        .text("FlyBook Privilege Member Discount:", 55, 480)
        .text("Billing & Payment Terms:", 55, 508);

      doc
        .font("Helvetica-Bold")
        .fontSize(12)
        .fillColor(accentGreen)
        .text(`${discount}% Discount on All Consultation & Hospital Services`, 245, 479)
        .fillColor(secondaryColor)
        .font("Helvetica")
        .fontSize(9.5)
        .text("Pay directly at partner hospital reception upon presenting this ticket to avail discount.", 245, 508, { width: 300 });

      // --- Section 4: QR Code & Instructions ---
      const qrData = JSON.stringify({
        ticketNumber: ticketData.ticketNumber,
        patientName: ticketData.patientName,
        hospital: ticketData.hospitalName,
        doctor: ticketData.doctorName,
        date: ticketData.appointmentDate,
        discount: `${discount}%`,
      });

      try {
        const qrBuffer = await QRCode.toBuffer(qrData, {
          width: 110,
          margin: 1,
          color: {
            dark: "#0F172A",
            light: "#FFFFFF",
          },
        });
        doc.image(qrBuffer, 55, 565, { width: 100, height: 100 });
      } catch (qrErr) {
        doc.rect(55, 565, 100, 100).stroke("#CBD5E1");
        doc.fontSize(8).text("QR Code Error", 65, 600);
      }

      // Instructions Box
      doc.roundedRect(170, 560, 385, 110, 4).fill("#F8FAFC").stroke("#E2E8F0");
      doc
        .fillColor(secondaryColor)
        .font("Helvetica-Bold")
        .fontSize(9)
        .text("IMPORTANT INSTRUCTIONS FOR PATIENT:", 180, 570);

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(8.5)
        .text("1. Please arrive at the hospital reception 15 minutes prior to appointment time.", 180, 588, { width: 365 })
        .text("2. Present this digital/printed ticket at the FlyBook Partner desk to claim your discount.", 180, 604, { width: 365 })
        .text("3. Any additional diagnostic tests or medicines will be billed as per hospital rates.", 180, 620, { width: 365 })
        .text(ticketData.specialInstructions ? `Special Note: ${ticketData.specialInstructions}` : "4. For rescheduling or assistance, contact FlyBook 24/7 Social Support.", 180, 636, { width: 365 });

      // --- Footer & Authorization ---
      doc.rect(40, 685, 515, 1).fill("#E2E8F0");

      doc
        .fillColor(grayText)
        .font("Helvetica")
        .fontSize(8)
        .text("Generated by FlyBook Digital Health Platform • Verified Digital Ticket", 50, 695)
        .text("Authorized by: FlyBook Hospital Desk Administrator", 340, 695, { width: 200, align: "right" });

      doc.end();

      writeStream.on("finish", () => {
        resolve({ filePath, fileName, relativeUrl });
      });

      writeStream.on("error", (err) => {
        reject(err);
      });
    } catch (err) {
      reject(err);
    }
  });
}

module.exports = {
  generateHospitalTicketPDF,
};
