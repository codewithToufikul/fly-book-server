const { createHospitalRoutes } = require("./myHospitalRoutes");
const { setupHospitalSocketHandlers } = require("./myHospitalSocket");
const { generateHospitalTicketPDF } = require("./pdfTicketGenerator");

function initMyHospitalModule(app, io, db, sendPushNotification, verifyTokenEarly) {
  // 1. Mount API Routes
  const hospitalRoutes = createHospitalRoutes(db, io, sendPushNotification, verifyTokenEarly);
  app.use("/api/my-hospital", hospitalRoutes);

  // 2. Setup Real-time Sockets
  setupHospitalSocketHandlers(io, db, sendPushNotification);

  console.log("✅ [MyHospital] Module initialized: Routes & Socket.IO registered.");
}

module.exports = {
  initMyHospitalModule,
  generateHospitalTicketPDF,
};
