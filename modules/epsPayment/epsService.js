const axios = require("axios");
const crypto = require("crypto");

class EPSService {
  constructor() {
    this.isSandbox = process.env.EPS_IS_SANDBOX === "true";
    this.baseUrl = this.isSandbox
      ? "https://sandboxpgapi.eps.com.bd"
      : "https://pgapi.eps.com.bd";

    this.storeId =
      process.env.EPS_STORE_ID || "F046AF4A-3A6C-45A1-A224-8FA4AFD88C74";
    this.userName = process.env.EPS_USER_NAME || "fahad8452@gmail.com";
    this.password = process.env.EPS_PASSWORD || "Merchant@123";
    this.hashKey =
      process.env.EPS_HASH_KEY || "FMUNISHOY2lWZEPSXTy8637EFLYBOOK";

    this.cachedToken = null;
    this.tokenExpiry = null;
  }

  /**
   * Compute HMAC-SHA512 hash and return as Base64 string
   */
  generateXHash(dataToHash) {
    return crypto
      .createHmac("sha512", Buffer.from(this.hashKey, "utf8"))
      .update(String(dataToHash), "utf8")
      .digest("base64");
  }

  /**
   * Authenticate and obtain JWT token from EPS
   */
  async getToken() {
    if (this.cachedToken && this.tokenExpiry && new Date() < this.tokenExpiry) {
      return this.cachedToken;
    }

    const endpoint = `${this.baseUrl}/v1/Auth/GetToken`;
    const xHash = this.generateXHash(this.userName);

    try {
      const response = await axios.post(
        endpoint,
        {
          userName: this.userName,
          password: this.password,
        },
        {
          headers: {
            "Content-Type": "application/json",
            "x-hash": xHash,
          },
          timeout: 15000,
        }
      );

      if (response.data && response.data.token) {
        this.cachedToken = response.data.token;
        if (response.data.expireDate) {
          const exp = new Date(response.data.expireDate);
          this.tokenExpiry = new Date(exp.getTime() - 5 * 60 * 1000); // 5 mins buffer
        } else {
          this.tokenExpiry = new Date(Date.now() + 55 * 60 * 1000); // default 55 mins
        }
        return this.cachedToken;
      }

      throw new Error(
        response.data?.errorMessage || "Failed to retrieve token from EPS"
      );
    } catch (error) {
      console.error(
        "❌ [EPS Service] GetToken Error:",
        error.response?.data || error.message
      );
      throw new Error(
        error.response?.data?.errorMessage ||
          error.response?.data?.message ||
          error.message ||
          "EPS Token Generation Failed"
      );
    }
  }

  /**
   * Initialize a payment transaction with EPS
   */
  async initializePayment(params) {
    const token = await this.getToken();
    const endpoint = `${this.baseUrl}/v1/EPSEngine/InitializeEPS`;

    const {
      merchantTransactionId,
      customerOrderId,
      totalAmount,
      customerName,
      customerEmail,
      customerPhone,
      customerAddress,
      customerCity,
      customerPostcode,
      successUrl,
      failUrl,
      cancelUrl,
      ipAddress = "127.0.0.1",
      productName = "FlyBook Marketplace Order",
      productList = [],
    } = params;

    const xHash = this.generateXHash(merchantTransactionId);

    const payload = {
      storeId: this.storeId,
      merchantTransactionId,
      CustomerOrderId: customerOrderId,
      transactionTypeId: 1, // 1=Web (works seamlessly for WebView), 2=Android, 3=iOS
      financialEntityId: 0,
      transitionStatusId: 0,
      totalAmount: parseFloat(totalAmount),
      ipAddress: ipAddress || "127.0.0.1",
      version: "1",
      successUrl,
      failUrl,
      cancelUrl,
      customerName: customerName || "Customer",
      customerEmail: customerEmail || "customer@flybook.com.bd",
      CustomerAddress: customerAddress || "Dhaka, Bangladesh",
      CustomerAddress2: "",
      CustomerCity: customerCity || "Dhaka",
      CustomerState: customerCity || "Dhaka",
      CustomerPostcode: customerPostcode || "1200",
      CustomerCountry: "BD",
      CustomerPhone: customerPhone || "01700000000",
      ShipmentName: customerName || "Customer",
      ShipmentAddress: customerAddress || "Dhaka, Bangladesh",
      ShipmentAddress2: "",
      ShipmentCity: customerCity || "Dhaka",
      ShipmentState: customerCity || "Dhaka",
      ShipmentPostcode: customerPostcode || "1200",
      ShipmentCountry: "BD",
      ValueA: "",
      ValueB: "",
      ValueC: "",
      ValueD: "",
      ShippingMethod: "Standard",
      NoOfItem: String(productList.length || 1),
      ProductName: productName,
      ProductProfile: "general",
      ProductCategory: "Marketplace",
      ProductList:
        productList.length > 0
          ? productList
          : [
              {
                ProductName: productName,
                NoOfItem: "1",
                ProductProfile: "general",
                ProductCategory: "Marketplace",
                ProductPrice: String(totalAmount),
              },
            ],
    };

    const sendInitializeRequest = async (authToken) => {
      return axios.post(endpoint, payload, {
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${authToken}`,
          "x-hash": xHash,
        },
        maxRedirects: 0,
        timeout: 20000,
      });
    };

    try {
      let response;
      try {
        response = await sendInitializeRequest(token);
      } catch (firstErr) {
        const status = firstErr.response?.status;
        if (status === 401 || status === 302) {
          // Clear stale/rejected token and retry once with a fresh token
          this.cachedToken = null;
          this.tokenExpiry = null;
          const freshToken = await this.getToken();
          response = await sendInitializeRequest(freshToken);
        } else {
          throw firstErr;
        }
      }

      const data = response.data;
      if (data && (data.RedirectURL || data.redirectURL)) {
        return {
          success: true,
          transactionId: data.TransactionId || data.transactionId,
          redirectUrl: data.RedirectURL || data.redirectURL,
          merchantTransactionId,
        };
      }

      throw new Error(
        data?.ErrorMessage || data?.errorMessage || "EPS Initialize did not return a RedirectURL"
      );
    } catch (error) {
      const status = error.response?.status;
      console.error(
        "❌ [EPS Service] InitializePayment Error:",
        status,
        error.response?.headers?.location || "",
        error.response?.data || error.message
      );
      if (status === 302 || status === 401) {
        throw new Error(
          `EPS authorization rejected (${status}). Check VPS .env EPS credentials or EPS server IP whitelist.`
        );
      }
      throw new Error(
        error.response?.data?.ErrorMessage ||
          error.response?.data?.message ||
          error.message ||
          "Payment Initialization Failed"
      );
    }
  }

  /**
   * Check / Verify transaction status with EPS
   */
  async checkTransactionStatus(merchantTransactionId) {
    const token = await this.getToken();
    const endpoint = `${this.baseUrl}/v1/EPSEngine/CheckMerchantTransactionStatus?merchantTransactionId=${encodeURIComponent(
      merchantTransactionId
    )}`;

    const xHash = this.generateXHash(merchantTransactionId);

    try {
      const response = await axios.get(endpoint, {
        headers: {
          Authorization: `Bearer ${token}`,
          "x-hash": xHash,
        },
        timeout: 15000,
      });

      return {
        success: true,
        data: response.data,
      };
    } catch (error) {
      console.error(
        "❌ [EPS Service] CheckTransactionStatus Error:",
        error.response?.data || error.message
      );
      return {
        success: false,
        error: error.response?.data || error.message,
      };
    }
  }
}

module.exports = new EPSService();
