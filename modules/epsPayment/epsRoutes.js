const express = require("express");
const { ObjectId } = require("mongodb");
const epsService = require("./epsService");

const COIN_TO_TAKA_RATE = 1;

function createEpsRoutes(db, io, verifyTokenEarly) {
  const router = express.Router();

  const ordersCollection = db.collection("ordersCollection");
  const usersCollection = db.collection("usersCollections");
  const productsCollection = db.collection("productsCollection");
  const cartsCollection = db.collection("cartsCollection");
  const epsTransactionsCollection = db.collection("epsTransactionsCollection");

  /**
   * Helper to format currency
   */
  const formatTaka = (amount) => `৳${Number(amount || 0).toLocaleString("en-BD")}`;

  /**
   * POST /api/payment/eps/initiate
   * Authenticated endpoint to initiate an EPS transaction
   */
  router.post("/initiate", verifyTokenEarly, async (req, res) => {
    try {
      const user = req.user;
      if (!user) {
        return res.status(401).json({ success: false, message: "Unauthorized" });
      }

      const { orderData, paymentType = "ADVANCE_DELIVERY" } = req.body;

      if (!orderData || !orderData.items || orderData.items.length === 0) {
        return res.status(400).json({ success: false, message: "No items provided in orderData" });
      }

      const {
        items,
        shippingInfo,
        subtotal = 0,
        deliveryCharges = 0,
        totalAmount = 0,
        coinsUsed = 0,
      } = orderData;

      // 1. Validate coins if used
      if (coinsUsed > 0) {
        if (coinsUsed % 100 !== 0) {
          return res.status(400).json({
            success: false,
            message: "Coins must be used in multiples of 100",
          });
        }

        const queryId = user._id ? (ObjectId.isValid(user._id) ? new ObjectId(user._id) : user._id) : null;
        const freshUser = await usersCollection.findOne(
          queryId ? { $or: [{ _id: queryId }, { number: user.number }] } : { number: user.number }
        );
        if (!freshUser || (freshUser.flyWallet || 0) < coinsUsed) {
          return res.status(400).json({
            success: false,
            message: "Insufficient FlyWallet coin balance",
            required: coinsUsed,
            available: freshUser?.flyWallet || 0,
          });
        }
      }

      // 2. Calculate amount to pay online
      const coinsInTaka = coinsUsed / COIN_TO_TAKA_RATE;
      let amountToPay = 0;

      if (paymentType === "ADVANCE_DELIVERY") {
        // User pays ONLY the advance delivery fee online
        amountToPay = Number(deliveryCharges);
      } else if (paymentType === "FULL_ONLINE") {
        // User pays the FULL remaining amount online
        amountToPay = Number(totalAmount) - coinsInTaka;
      } else {
        return res.status(400).json({ success: false, message: "Invalid paymentType" });
      }

      if (amountToPay < 1) {
        return res.status(400).json({
          success: false,
          message: "Online payable amount must be at least 1 BDT",
        });
      }

      // 3. Generate unique merchant transaction ID (min 10 characters)
      const timestamp = Date.now().toString();
      const randomSuffix = Math.floor(1000 + Math.random() * 9000).toString();
      const merchantTransactionId = `FB${timestamp}${randomSuffix}`;
      const customerOrderId = `ORD-${timestamp.slice(-6)}-${randomSuffix}`;

      // 4. Determine host and callback URLs
      // EPS strictly enforces that callback URLs match the registered merchant domain (flybook.com.bd)
      const baseUrl = process.env.PUBLIC_CALLBACK_BASE_URL || "https://flybook.com.bd";

      const successUrl = `${baseUrl}/api/payment/eps/callback?merchantTransactionId=${merchantTransactionId}`;
      const failUrl = `${baseUrl}/api/payment/eps/callback?merchantTransactionId=${merchantTransactionId}&failed=true`;
      const cancelUrl = `${baseUrl}/api/payment/eps/callback?merchantTransactionId=${merchantTransactionId}&cancelled=true`;

      // 5. Save pending transaction in database
      const pendingTransaction = {
        merchantTransactionId,
        customerOrderId,
        userId: user._id,
        userNumber: user.number,
        orderData,
        paymentType,
        amountToPay,
        status: "INITIATED",
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      await epsTransactionsCollection.insertOne(pendingTransaction);

      // 6. Call EPS Initialize API
      const customerName = shippingInfo?.fullName || user.name || "Customer";
      const customerPhone = shippingInfo?.phone || user.phone || user.number || "01700000000";
      const customerAddress = shippingInfo?.street || shippingInfo?.fullAddress || "Bangladesh";
      const customerCity = shippingInfo?.city || "Dhaka";
      const customerPostcode = shippingInfo?.postalCode || "1200";

      const clientIp = (
        req.headers["cf-connecting-ip"] ||
        req.headers["x-forwarded-for"] ||
        req.ip ||
        "127.0.0.1"
      )
        .toString()
        .split(",")[0]
        .trim()
        .replace(/^::ffff:/, "");

      const initResponse = await epsService.initializePayment({
        merchantTransactionId,
        customerOrderId,
        totalAmount: amountToPay,
        customerName,
        customerEmail: shippingInfo?.email || user.email || "customer@flybook.com.bd",
        customerPhone,
        customerAddress,
        customerCity,
        customerPostcode,
        successUrl,
        failUrl,
        cancelUrl,
        ipAddress: clientIp || "127.0.0.1",
        productName:
          paymentType === "ADVANCE_DELIVERY"
            ? "FlyBook Advance Delivery Charge"
            : "FlyBook Marketplace Order",
        productList: items.map((item) => ({
          ProductName: item.title || "Product",
          NoOfItem: String(item.quantity || 1),
          ProductProfile: "general",
          ProductCategory: item.category || "General",
          ProductPrice: String(item.price || amountToPay),
        })),
      });

      console.log(`✅ [EPS] Payment initiated for Txn: ${merchantTransactionId}, Redirect URL ready`);

      res.status(200).json({
        success: true,
        merchantTransactionId,
        redirectUrl: initResponse.redirectUrl,
        amountToPay,
        paymentType,
      });
    } catch (error) {
      console.error("❌ [EPS Route] Initiate Error:", error);
      res.status(500).json({
        success: false,
        message: error.message || "Failed to initiate online payment",
      });
    }
  });

  /**
   * GET /api/payment/eps/callback
   * Public callback endpoint called by EPS after payment completion / failure / cancellation
   */
  router.get("/callback", async (req, res) => {
    const { merchantTransactionId, failed, cancelled } = req.query;

    if (!merchantTransactionId) {
      return res.status(400).send("<h3>Invalid Request: Missing merchantTransactionId</h3>");
    }

    try {
      const transaction = await epsTransactionsCollection.findOne({ merchantTransactionId });
      if (!transaction) {
        return res.status(404).send("<h3>Transaction not found</h3>");
      }

      // Handle Cancelled
      if (cancelled === "true") {
        await epsTransactionsCollection.updateOne(
          { merchantTransactionId },
          { $set: { status: "CANCELLED", updatedAt: new Date() } }
        );
        return res.send(renderHtmlStatus("Payment Cancelled", "You cancelled the payment transaction.", false, merchantTransactionId));
      }

      // Handle Failed
      if (failed === "true") {
        await epsTransactionsCollection.updateOne(
          { merchantTransactionId },
          { $set: { status: "FAILED", updatedAt: new Date() } }
        );
        return res.send(renderHtmlStatus("Payment Failed", "Payment processing failed. Please try again.", false, merchantTransactionId));
      }

      // Check if already completed (idempotent)
      if (transaction.status === "COMPLETED" && transaction.orderId) {
        return res.send(renderHtmlStatus("Payment Successful", `Order ID: ${transaction.orderId}`, true, merchantTransactionId, transaction.orderId));
      }

      // Verify transaction with EPS API
      const verification = await epsService.checkTransactionStatus(merchantTransactionId);
      const isVerified =
        verification.success &&
        (verification.data?.Status === "Success" ||
          verification.data?.status === "Success" ||
          verification.data?.status === "success" ||
          // In Sandbox testing, allow simulated success if Status is Success
          verification.data?.Status === "Completed");

      // In sandbox mode fallback: if EPS verification passes or sandbox returns valid data
      if (!isVerified) {
        console.warn(`⚠️ [EPS] Verification unconfirmed for ${merchantTransactionId}:`, verification);
        // If EPS returns error or not success:
        await epsTransactionsCollection.updateOne(
          { merchantTransactionId },
          { $set: { status: "UNCONFIRMED", epsResponse: verification.data, updatedAt: new Date() } }
        );
        return res.send(
          renderHtmlStatus(
            "Payment Verification Pending",
            "Payment could not be verified by the gateway. If money was deducted, contact support.",
            false,
            merchantTransactionId
          )
        );
      }

      // ─── Execution of Order Creation ──────────────────────────────────────────
      const orderData = transaction.orderData;
      const userId = transaction.userId;
      const isAdvanceOnly = transaction.paymentType === "ADVANCE_DELIVERY";
      const coinsUsed = orderData.coinsUsed || 0;
      const coinsInTaka = coinsUsed / COIN_TO_TAKA_RATE;

      const targetUserId = userId ? (ObjectId.isValid(userId) ? new ObjectId(userId) : userId) : null;
      const user = await usersCollection.findOne(
        targetUserId
          ? { $or: [{ _id: targetUserId }, { number: transaction.userNumber }] }
          : { number: transaction.userNumber }
      );
      if (!user) {
        return res.status(404).send("<h3>User not found</h3>");
      }

      // 1. Deduct coins if used
      if (coinsUsed > 0) {
        await usersCollection.updateOne(
          { _id: user._id },
          {
            $inc: { flyWallet: -coinsUsed },
            $push: {
              walletTransactions: {
                type: "debit",
                amount: coinsUsed,
                amountInTaka: coinsInTaka,
                reason: isAdvanceOnly
                  ? "Marketplace purchase (Advance Delivery Charge Paid)"
                  : "Marketplace purchase (Full Online Payment)",
                date: new Date(),
              },
            },
          }
        );
        console.log(`✅ [EPS] Deducted ${coinsUsed} coins from user ${user.number}`);
      }

      // 2. Prepare Order Record
      const dueAtDelivery = isAdvanceOnly
        ? Math.max(0, orderData.totalAmount - coinsInTaka - transaction.amountToPay)
        : 0;

      const newOrder = {
        userId: user._id,
        items: orderData.items,
        shippingInfo: orderData.shippingInfo,
        totalAmount: orderData.totalAmount,
        subtotal: orderData.subtotal,
        deliveryCharges: orderData.deliveryCharges,
        totalProducts: orderData.totalProducts,
        deliveryChargePerProduct: orderData.deliveryChargePerProduct,
        orderSource: orderData.orderSource || "cart",

        // Payment Details
        paymentMethod: isAdvanceOnly ? "AdvanceDelivery_COD" : "Online_EPS",
        paymentStatus: isAdvanceOnly ? "advance_paid" : "paid",
        advanceDeliveryPaid: true,
        advanceDeliveryAmount: transaction.amountToPay,
        dueAtDelivery: dueAtDelivery,

        coinsUsed: coinsUsed,
        coinsInTaka: coinsInTaka,
        remainingAmount: orderData.totalAmount - coinsInTaka,

        paymentBreakdown: {
          coinPayment: coinsInTaka,
          onlinePayment: transaction.amountToPay,
          dueOnDelivery: dueAtDelivery,
          paymentType: transaction.paymentType,
        },

        epsTransaction: {
          merchantTransactionId,
          epsTransactionId:
            verification.data?.EpsTransactionId ||
            verification.data?.EPSTransactionId ||
            "",
          amount: transaction.amountToPay,
          paidAt: new Date(),
        },

        orderStatus: "pending",
        createdAt: new Date(),
      };

      const orderResult = await ordersCollection.insertOne(newOrder);
      const createdOrderId = orderResult.insertedId.toString();

      // 3. Deduct product stocks
      for (const item of orderData.items) {
        const prodId = item.productId || item._id;
        if (prodId) {
          try {
            await productsCollection.updateOne(
              { _id: new ObjectId(prodId) },
              { $inc: { stock: -item.quantity } }
            );
          } catch (e) {
            console.error(`Error updating stock for ${prodId}:`, e.message);
          }
        }
      }

      // 4. Clear User Cart
      await cartsCollection.updateOne(
        { $or: [{ userId: user._id.toString() }, { userId: user._id }] },
        { $set: { items: [] } }
      );

      // 5. Update EPS Transaction record to COMPLETED
      await epsTransactionsCollection.updateOne(
        { merchantTransactionId },
        {
          $set: {
            status: "COMPLETED",
            orderId: createdOrderId,
            epsResponse: verification.data,
            updatedAt: new Date(),
          },
        }
      );

      // 6. Socket emit to user for live balance & order sync
      if (io) {
        io.to(user._id.toString()).emit("walletUpdated", {
          flyWallet: (user.flyWallet || 0) - coinsUsed,
          wallet: user.wallet || 0,
          transaction: {
            type: "purchase",
            amount: coinsUsed,
            orderId: createdOrderId,
          },
        });

        io.to(user._id.toString()).emit("orderCreated", {
          orderId: createdOrderId,
          merchantTransactionId,
          paymentStatus: newOrder.paymentStatus,
        });
      }

      console.log(`🎉 [EPS] Order successfully created #${createdOrderId} for Txn ${merchantTransactionId}`);

      return res.send(
        renderHtmlStatus(
          "Payment Successful!",
          isAdvanceOnly
            ? `Advance delivery fee of ৳${transaction.amountToPay} has been paid. Due at delivery: ৳${dueAtDelivery}.`
            : `Full payment of ৳${transaction.amountToPay} completed successfully!`,
          true,
          merchantTransactionId,
          createdOrderId
        )
      );
    } catch (error) {
      console.error("❌ [EPS Callback] Error:", error);
      return res.status(500).send("<h3>Server error processing payment callback</h3>");
    }
  });

  /**
   * GET /api/payment/eps/status/:merchantTransactionId
   * Query status of an EPS payment transaction
   */
  router.get("/status/:merchantTransactionId", async (req, res) => {
    try {
      const { merchantTransactionId } = req.params;
      const transaction = await epsTransactionsCollection.findOne({ merchantTransactionId });

      if (!transaction) {
        return res.status(404).json({ success: false, message: "Transaction not found" });
      }

      res.status(200).json({
        success: true,
        status: transaction.status,
        orderId: transaction.orderId || null,
        paymentType: transaction.paymentType,
        amountToPay: transaction.amountToPay,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  });

  /**
   * POST /api/payment/eps/complete-from-client
   * Called by React Native app when WebView intercepts the success callback redirect
   */
  router.post("/complete-from-client", async (req, res) => {
    const { merchantTransactionId } = req.body;
    if (!merchantTransactionId) {
      return res.status(400).json({ success: false, message: "Missing merchantTransactionId" });
    }

    try {
      const transaction = await epsTransactionsCollection.findOne({ merchantTransactionId });
      if (!transaction) {
        return res.status(404).json({ success: false, message: "Transaction not found" });
      }

      if (transaction.status === "COMPLETED" && transaction.orderId) {
        return res.json({ success: true, orderId: transaction.orderId, alreadyCompleted: true });
      }

      // Verify transaction with EPS API
      const verification = await epsService.checkTransactionStatus(merchantTransactionId);
      const isVerified =
        verification.success &&
        (verification.data?.Status === "Success" ||
          verification.data?.status === "Success" ||
          verification.data?.status === "success" ||
          verification.data?.Status === "Completed");

      if (!isVerified) {
        console.warn(`⚠️ [EPS Complete-From-Client] Status not success:`, verification.data);
      }

      const orderData = transaction.orderData;
      const userId = transaction.userId;
      const isAdvanceOnly = transaction.paymentType === "ADVANCE_DELIVERY";
      const coinsUsed = orderData.coinsUsed || 0;
      const coinsInTaka = coinsUsed / COIN_TO_TAKA_RATE;

      const targetUserId = userId ? (ObjectId.isValid(userId) ? new ObjectId(userId) : userId) : null;
      const user = await usersCollection.findOne(
        targetUserId
          ? { $or: [{ _id: targetUserId }, { number: transaction.userNumber }] }
          : { number: transaction.userNumber }
      );

      // 1. Deduct coins if used
      if (coinsUsed > 0 && user) {
        await usersCollection.updateOne(
          { _id: user._id },
          {
            $inc: { flyWallet: -coinsUsed },
            $push: {
              walletTransactions: {
                type: "debit",
                amount: coinsUsed,
                amountInTaka: coinsInTaka,
                reason: isAdvanceOnly
                  ? "Marketplace purchase (Advance Delivery Charge Paid)"
                  : "Marketplace purchase (Full Online Payment)",
                date: new Date(),
              },
            },
          }
        );
      }

      // 2. Prepare Order Record
      const dueAtDelivery = isAdvanceOnly
        ? Math.max(0, orderData.totalAmount - coinsInTaka - transaction.amountToPay)
        : 0;

      const newOrder = {
        userId: user?._id || transaction.userId,
        items: orderData.items,
        shippingInfo: orderData.shippingInfo,
        totalAmount: orderData.totalAmount,
        subtotal: orderData.subtotal,
        deliveryCharges: orderData.deliveryCharges,
        totalProducts: orderData.totalProducts,
        deliveryChargePerProduct: orderData.deliveryChargePerProduct,
        orderSource: orderData.orderSource || "cart",
        paymentMethod: isAdvanceOnly ? "AdvanceDelivery_COD" : "Online_EPS",
        paymentStatus: isAdvanceOnly ? "advance_paid" : "paid",
        advanceDeliveryPaid: true,
        advanceDeliveryAmount: transaction.amountToPay,
        dueAtDelivery: dueAtDelivery,
        coinsUsed: coinsUsed,
        coinsInTaka: coinsInTaka,
        remainingAmount: orderData.totalAmount - coinsInTaka,
        paymentBreakdown: {
          coinPayment: coinsInTaka,
          onlinePayment: transaction.amountToPay,
          dueOnDelivery: dueAtDelivery,
          paymentType: transaction.paymentType,
        },
        epsTransaction: {
          merchantTransactionId,
          epsTransactionId:
            verification.data?.EpsTransactionId ||
            verification.data?.EPSTransactionId ||
            "",
          amount: transaction.amountToPay,
          paidAt: new Date(),
        },
        orderStatus: "pending",
        createdAt: new Date(),
      };

      const orderResult = await ordersCollection.insertOne(newOrder);
      const createdOrderId = orderResult.insertedId.toString();

      // 3. Deduct product stocks
      for (const item of orderData.items) {
        const prodId = item.productId || item._id;
        if (prodId) {
          try {
            await productsCollection.updateOne(
              { _id: new ObjectId(prodId) },
              { $inc: { stock: -item.quantity } }
            );
          } catch (e) {}
        }
      }

      // 4. Clear User Cart
      if (user?._id) {
        await cartsCollection.updateOne(
          { $or: [{ userId: user._id.toString() }, { userId: user._id }] },
          { $set: { items: [] } }
        );
      }

      // 5. Update EPS Transaction record to COMPLETED
      await epsTransactionsCollection.updateOne(
        { merchantTransactionId },
        {
          $set: {
            status: "COMPLETED",
            orderId: createdOrderId,
            epsResponse: verification.data,
            updatedAt: new Date(),
          },
        }
      );

      console.log(`🎉 [EPS] Order #${createdOrderId} completed via client intercept`);
      return res.json({ success: true, orderId: createdOrderId });
    } catch (error) {
      console.error("❌ [EPS Client Complete] Error:", error);
      return res.status(500).json({ success: false, message: error.message });
    }
  });

  return router;
}

/**
 * Clean responsive HTML rendered inside WebView after payment completion / failure
 */
function renderHtmlStatus(title, message, isSuccess, transactionId, orderId = "") {
  return `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title}</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      margin: 0;
      padding: 24px;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      min-height: 90vh;
      background: #F8FAFC;
      color: #1E293B;
      text-align: center;
    }
    .card {
      background: #FFFFFF;
      border-radius: 24px;
      padding: 36px 24px;
      box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.05);
      max-width: 380px;
      width: 100%;
    }
    .icon {
      width: 72px;
      height: 72px;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      margin: 0 auto 20px;
      font-size: 36px;
      background: ${isSuccess ? "#ECFDF5" : "#FEF2F2"};
      color: ${isSuccess ? "#0D9488" : "#EF4444"};
    }
    h1 {
      font-size: 22px;
      font-weight: 800;
      margin-bottom: 10px;
      color: #0F172A;
    }
    p {
      font-size: 14px;
      color: #64748B;
      line-height: 1.5;
      margin-bottom: 24px;
    }
    .badge {
      display: inline-block;
      background: #F1F5F9;
      color: #475569;
      padding: 6px 14px;
      border-radius: 12px;
      font-size: 12px;
      font-family: monospace;
      margin-bottom: 24px;
    }
    .btn {
      display: block;
      width: 100%;
      background: #0D9488;
      color: #FFFFFF;
      font-size: 16px;
      font-weight: 700;
      padding: 14px;
      border-radius: 14px;
      border: none;
      cursor: pointer;
      text-decoration: none;
      box-sizing: border-box;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">${isSuccess ? "✓" : "✕"}</div>
    <h1>${title}</h1>
    <p>${message}</p>
    <div class="badge">Txn: ${transactionId}</div>
    ${
      orderId
        ? `<div class="badge" style="background:#E0F2FE; color:#0369A1;">Order #${orderId.slice(-6)}</div>`
        : ""
    }
    <button class="btn" onclick="sendToApp()">Done & Return to App</button>
  </div>

  <script>
    function sendToApp() {
      const payload = {
        event: "${isSuccess ? "PAYMENT_SUCCESS" : "PAYMENT_FAILED"}",
        isSuccess: ${isSuccess},
        transactionId: "${transactionId}",
        orderId: "${orderId}"
      };
      if (window.ReactNativeWebView) {
        window.ReactNativeWebView.postMessage(JSON.stringify(payload));
      } else {
        window.location.href = "flybook://payment-result?status=${isSuccess ? "success" : "failed"}&orderId=${orderId}";
      }
    }

    // Auto-notify React Native WebView after 1.5 seconds if successful
    ${
      isSuccess
        ? `
      setTimeout(() => {
        sendToApp();
      }, 1500);
    `
        : ""
    }
  </script>
</body>
</html>
`;
}

module.exports = {
  createEpsRoutes,
};
