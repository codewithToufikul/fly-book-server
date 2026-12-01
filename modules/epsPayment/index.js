const { createEpsRoutes } = require("./epsRoutes");
const epsService = require("./epsService");

function initEpsPaymentModule(app, io, db, sendPushNotification, verifyTokenEarly) {
  const epsRoutes = createEpsRoutes(db, io, verifyTokenEarly);
  app.use("/api/payment/eps", epsRoutes);

  console.log("✅ [EPS Payment] Module initialized: Routes registered at /api/payment/eps");
}

module.exports = {
  initEpsPaymentModule,
  epsService,
};
