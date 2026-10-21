const { createHospitalRoutes } = require("./myHospitalRoutes");
const { createHospitalPortalRoutes } = require("./hospitalPortalRoutes");
const { setupHospitalSocketHandlers } = require("./myHospitalSocket");
const { generateHospitalTicketPDF } = require("./pdfTicketGenerator");

function initMyHospitalModule(app, io, db, sendPushNotification, verifyTokenEarly) {
  // 1. Mount API Routes
  const hospitalRoutes = createHospitalRoutes(db, io, sendPushNotification, verifyTokenEarly);
  app.use("/api/my-hospital", hospitalRoutes);

  // 2. Mount Hospital Management Portal Routes
  const hospitalPortalRoutes = createHospitalPortalRoutes(db, io);
  app.use("/api/my-hospital/portal", hospitalPortalRoutes);

  // 3. Setup Real-time Sockets
  setupHospitalSocketHandlers(io, db, sendPushNotification);

  console.log("✅ [MyHospital] Module initialized: Routes & Hospital Portal registered.");
}

module.exports = {
  initMyHospitalModule,
  generateHospitalTicketPDF,
};
