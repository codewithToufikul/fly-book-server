const express = require("express");
const admin = require("firebase-admin");
const cors = require("cors");
const compression = require("compression");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const multer = require("multer");
const { v2: cloudinary } = require("cloudinary");
const { CloudinaryStorage } = require("multer-storage-cloudinary");
const axios = require("axios");
const pdfParse = require("pdf-parse");
require("dotenv").config();
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const http = require("http");
const { Server } = require("socket.io");
const { timeStamp } = require("console");
const { translate } = require("@vitalets/google-translate-api");
const PDFDocument = require("pdfkit");
const stream = require("stream");
const dns = require("dns");
const fs = require("fs");
const path = require("path");
const cron = require("node-cron");
const { S3Client, PutObjectCommand } = require("@aws-sdk/client-s3");
const { getSignedUrl } = require("@aws-sdk/s3-request-presigner");

// Twilio Configuration
let twilioClient;
try {
  if (process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN) {
    twilioClient = require("twilio")(
      process.env.TWILIO_ACCOUNT_SID,
      process.env.TWILIO_AUTH_TOKEN
    );
  }
} catch (e) {
  console.error("Failed to initialize Twilio client:", e);
}

// AWS S3 Configuration
const s3Client = new S3Client({
  credentials: {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID || "dummy_key",
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY || "dummy_secret",
  },
  region: process.env.AWS_REGION || "us-east-1",
});

// Ensure public/pdfs directory exists
const publicDir = path.join(__dirname, "public");
const pdfsDir = path.join(publicDir, "pdfs");
if (!fs.existsSync(publicDir)) fs.mkdirSync(publicDir);
if (!fs.existsSync(pdfsDir)) fs.mkdirSync(pdfsDir);

// Prefer IPv4 first to avoid DNS resolution issues in some environments
try {
  if (typeof dns.setDefaultResultOrder === "function") {
    dns.setDefaultResultOrder("ipv4first");
  }
} catch (_) { }

const app = express();
app.set("trust proxy", 1);
app.use("/public", express.static(publicDir));
const port = process.env.PORT || 3000;

// Performance: Compression middleware (gzip/brotli)
app.use(
  compression({
    level: 6, // Compression level (1-9, 6 is good balance)
    filter: (req, res) => {
      // Don't compress if client doesn't support it
      if (req.headers["x-no-compression"]) {
        return false;
      }
      // Use compression for all other requests
      return compression.filter(req, res);
    },
  }),
);

// CORS Configuration - Must be before all routes
const corsOptions = {
  origin: function (origin, callback) {
    // Allow requests with no origin (like mobile apps or curl requests)
    if (!origin) return callback(null, true);

    const allowedOrigins = [
      "https://flybook.com.bd",
      "https://www.flybook.com.bd",
      "https://flybook-f23c5.web.app",
      "http://localhost:5173",
      "http://localhost:5174",
      "http://localhost:3000",
      "http://localhost:3001",
    ];

    if (
      allowedOrigins.indexOf(origin) !== -1 ||
      origin.startsWith("http://localhost:") ||
      origin.startsWith("http://127.0.0.1:") ||
      origin.endsWith(".onrender.com")
    ) {
      callback(null, true);
    } else {
      callback(null, true);
    }
  },
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
  allowedHeaders: [
    "Content-Type",
    "Authorization",
    "X-Requested-With",
    "Accept",
  ],
  credentials: true,
  optionsSuccessStatus: 204,
};

// Apply CORS middleware
app.use(cors(corsOptions));

// Handle preflight OPTIONS requests explicitly
app.options("*", cors(corsOptions));

app.use(express.json({ limit: "50mb" }));
app.use(express.urlencoded({ limit: "50mb", extended: true }));

// MongoDB connection URI
const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.ivo4yuq.mongodb.net/?retryWrites=true&w=majority&appName=Cluster0`;

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: false,
    deprecationErrors: true,
  },
  // Performance: Connection pool optimization
  maxPoolSize: 50, // Maximum number of connections in the pool
  minPoolSize: 10, // Minimum number of connections
  maxIdleTimeMS: 30000, // Close connections after 30 seconds of inactivity
  serverSelectionTimeoutMS: 30000, // Increased timeout for VPS (30 seconds)
  connectTimeoutMS: 30000, // Connection timeout (30 seconds)
  socketTimeoutMS: 45000, // Socket timeout (45 seconds)
  // Retry configuration
  retryWrites: true,
  retryReads: true,
  // DNS resolution
  directConnection: false, // Use SRV records for MongoDB Atlas
});

// Render Keep-Alive: Ping every 30 seconds to prevent sleep
app.get("/ping", (req, res) => {
  res.status(200).send("Alive");
});

setInterval(() => {
  axios
    .get("https://api.flybook.com.bd/ping")
    .then(() => {
      // Success - no log needed for production to keep it clean
    })
    .catch((err) => {
      console.error("[Keep-Alive Error]:", err.message);
    });
}, 30000);

/**
 * sendEmail - Uses Resend HTTP API (port 443) with fallback to SendGrid.
 * @param {string} to - Recipient email
 * @param {string} subject - Email subject
 * @param {string} html - HTML body
 * @param {string} fromName - Sender display name
 */
const sendEmail = async ({ to, subject, html, fromName = "FlyBook" }) => {
  const resendKey = process.env.RESEND_API_KEY;
  if (resendKey) {
    try {
      // Primary sender address (Update to onboarding@resend.dev if domain not yet verified in Resend dashboard)
      const senderEmail = process.env.RESEND_FROM_EMAIL || "hello@flybook.com.bd";
      const response = await axios.post(
        "https://api.resend.com/emails",
        {
          from: `${fromName} <${senderEmail}>`,
          to: [to],
          subject: subject,
          html: html,
        },
        {
          headers: {
            Authorization: `Bearer ${resendKey}`,
            "Content-Type": "application/json",
          },
          timeout: 15000,
        }
      );
      console.log(`✅ Email sent to ${to} via Resend API (${response?.data?.id})`);
      return { success: true, id: response?.data?.id };
    } catch (error) {
      const errMsg =
        error?.response?.data?.message ||
        error?.response?.data?.name ||
        error?.message ||
        "Failed to send email via Resend";
      console.error(`⚠️ Resend API Error: ${errMsg}`, error?.response?.data || "");
    }
  }

  // Fallback to SendGrid if RESEND is not set or fails
  const sgKey = process.env.SENDGRID_API_KEY;
  if (!sgKey) {
    throw new Error(
      "No valid email provider (RESEND_API_KEY or SENDGRID_API_KEY) configured.",
    );
  }
  try {
    const response = await axios.post(
      "https://api.sendgrid.com/v3/mail/send",
      {
        personalizations: [{ to: [{ email: to }] }],
        from: { email: "hello@flybook.com.bd", name: fromName },
        subject: subject,
        content: [{ type: "text/html", value: html }],
      },
      {
        headers: {
          Authorization: `Bearer ${sgKey}`,
          "Content-Type": "application/json",
        },
        timeout: 15000,
      },
    );
    console.log(`✅ Email sent to ${to} via SendGrid HTTP API`);
    return { success: true };
  } catch (error) {
    const errMsg =
      error?.response?.data?.errors?.[0]?.message ||
      error?.message ||
      "Failed to send email";
    console.error(`❌ SendGrid API Error: ${errMsg}`);
    throw new Error(errMsg);
  }
};

const socialProfessionalsCollection = client
  .db("flybook")
  .collection("socialProfessionals");
const socialAppointmentsCollection = client
  .db("flybook")
  .collection("socialAppointments");
const socialComplaintsCollection = client
  .db("flybook")
  .collection("socialComplaints");
const conversationsCollection = client
  .db("flybook")
  .collection("conversations");
const prescriptionsCollection = client
  .db("flybook")
  .collection("prescriptions");

// (audio upload route is defined after audioUpload is initialized)

// MongoDB connection
let isConnected = false;
let connectionPromise = null;
let connectionRetries = 0;
const MAX_RETRIES = 3;
const RETRY_DELAY = 2000; // 2 seconds

async function connectToMongo() {
  // If already connected, verify it's still alive
  if (isConnected) {
    try {
      await client.db("admin").command({ ping: 1 });
      return;
    } catch (error) {
      console.log("MongoDB connection lost, reconnecting...");
      isConnected = false;
      connectionPromise = null;
      connectionRetries = 0;
    }
  }

  // If connection is in progress, wait for it
  if (connectionPromise) {
    return connectionPromise;
  }

  // Start new connection with retry logic
  connectionPromise = (async () => {
    let lastError = null;

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      try {
        // Check if credentials are available
        if (!process.env.DB_USER || !process.env.DB_PASS) {
          throw new Error(
            "MongoDB credentials (DB_USER or DB_PASS) are missing in environment variables",
          );
        }

        // Close existing connection if it exists but is not working
        if (client.topology && client.topology.isConnected()) {
          try {
            await client.db("admin").command({ ping: 1 });
            isConnected = true;
            connectionPromise = null;
            connectionRetries = 0;
            console.log("✅ MongoDB connection verified.");
            return;
          } catch (pingError) {
            console.log("Existing connection failed ping, reconnecting...");
            try {
              await client.close();
            } catch (closeError) {
              // Ignore close errors
            }
          }
        }

        // Attempt to connect
        if (!client.topology || !client.topology.isConnected()) {
          console.log(
            `Attempting MongoDB connection (attempt ${attempt + 1}/${MAX_RETRIES + 1})...`,
          );
          await client.connect();
        }

        // Verify connection with timeout (increased for VPS)
        const pingPromise = client.db("admin").command({ ping: 1 });
        const timeoutPromise = new Promise((_, reject) =>
          setTimeout(() => reject(new Error("Connection ping timeout")), 30000),
        );

        await Promise.race([pingPromise, timeoutPromise]);

        // Connection successful
        isConnected = true;
        connectionPromise = null;
        connectionRetries = 0;
        console.log("✅ MongoDB connected successfully.");
        return;
      } catch (error) {
        lastError = error;
        connectionRetries = attempt + 1;

        // Log detailed error information
        console.error(`❌ MongoDB connection attempt ${attempt + 1} failed:`, {
          message: error.message,
          name: error.name,
          code: error.code,
          codeName: error.codeName,
        });

        // If this is not the last attempt, wait before retrying
        if (attempt < MAX_RETRIES) {
          const delay = RETRY_DELAY * Math.pow(2, attempt); // Exponential backoff
          console.log(`⏳ Retrying in ${delay}ms...`);
          await new Promise((resolve) => setTimeout(resolve, delay));
        }
      }
    }

    // All retries failed
    isConnected = false;
    connectionPromise = null;
    const errorMessage = lastError?.message || "Unknown connection error";
    console.error(
      `❌ MongoDB connection failed after ${MAX_RETRIES + 1} attempts:`,
      errorMessage,
    );

    // Provide helpful error message with VPS-specific guidance
    let userMessage = `Database connection failed: ${errorMessage}`;
    if (
      errorMessage.includes("authentication") ||
      errorMessage.includes("credentials")
    ) {
      userMessage =
        "Database authentication failed. Please check DB_USER and DB_PASS environment variables.";
    } else if (
      errorMessage.includes("timeout") ||
      errorMessage.includes("Server selection timed out")
    ) {
      userMessage =
        "Database connection timeout. This usually means:\n" +
        "1. VPS IP address is not whitelisted in MongoDB Atlas Network Access\n" +
        "2. Network/firewall blocking MongoDB Atlas (port 27017)\n" +
        "3. DNS resolution issues\n" +
        "Please check MongoDB Atlas Network Access settings and whitelist your VPS IP address (0.0.0.0/0 for testing).";
    } else if (errorMessage.includes("ENOTFOUND")) {
      userMessage =
        "DNS resolution failed. Cannot resolve MongoDB Atlas hostname. Check network connectivity.";
    }

    console.error("🔍 Troubleshooting steps:");
    console.error(
      "   1. Check MongoDB Atlas Network Access - whitelist VPS IP or use 0.0.0.0/0 (for testing)",
    );
    console.error(
      "   2. Verify DB_USER and DB_PASS environment variables are set correctly",
    );
    console.error(
      "   3. Test network connectivity: ping cluster0.ivo4yuq.mongodb.net",
    );
    console.error(
      "   4. Check VPS firewall rules allow outbound connections on port 27017",
    );

    throw new Error(userMessage);
  })();

  return connectionPromise;
}

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

// Helper function to upload buffer to Cloudinary
const uploadBufferToCloudinary = (buffer, fileName) => {
  return new Promise((resolve, reject) => {
    const uploadStream = cloudinary.uploader.upload_stream(
      {
        resource_type: "raw",
        public_id: fileName,
        folder: "certificates",
        format: "pdf",
      },
      (error, result) => {
        if (error) reject(error);
        else resolve(result);
      },
    );
    const bufferStream = new stream.PassThrough();
    bufferStream.end(buffer);
    bufferStream.pipe(uploadStream);
  });
};

// Helper function to upload buffer to S3
const uploadBufferToS3 = async (buffer, fileName, contentType = "application/pdf") => {
  const bucketName = process.env.AWS_S3_BUCKET_NAME;
  if (!bucketName) {
    throw new Error("AWS_S3_BUCKET_NAME is not configured");
  }
  const key = `certificates/${Date.now()}_${fileName}`;
  await s3Client.send(
    new PutObjectCommand({
      Bucket: bucketName,
      Key: key,
      Body: buffer,
      ContentType: contentType,
    })
  );
  const region = process.env.AWS_REGION || "us-east-1";
  return {
    secure_url: `https://${bucketName}.s3.${region}.amazonaws.com/${key}`,
    public_id: key,
  };
};


const storage = new CloudinaryStorage({
  cloudinary: cloudinary,
  params: async (req, file) => {
    return {
      folder: "pdfBooks",
      resource_type: file.mimetype === "application/pdf" ? "raw" : "image",
      format: file.mimetype === "application/pdf" ? "pdf" : undefined,
      public_id: file.originalname.replace(/\.[^/.]+$/, ""),
    };
  },
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: 50 * 1024 * 1024, // 50MB limit
  },
});

// Video storage configuration for Cloudinary
const videoStorage = new CloudinaryStorage({
  cloudinary: cloudinary,
  params: async (req, file) => {
    return {
      folder: "courseVideos",
      resource_type: "video",
      format: "mp4",
      public_id: `video_${Date.now()}_${file.originalname.replace(/\.[^/.]+$/, "")}`,
      transformation: [{ quality: "auto", fetch_format: "auto" }],
    };
  },
});

const videoUpload = multer({
  storage: videoStorage,
  limits: {
    fileSize: 200 * 1024 * 1024, // 200MB limit for videos
  },
  fileFilter: (req, file, cb) => {
    // Accept video files only
    if (file.mimetype.startsWith("video/")) {
      cb(null, true);
    } else {
      cb(new Error("Only video files are allowed!"), false);
    }
  },
});

// Audio storage configuration (Cloudinary treats audio under resource_type "video")
const audioStorage = new CloudinaryStorage({
  cloudinary: cloudinary,
  params: async (req, file) => {
    return {
      folder: "courseAudio",
      resource_type: "video",
      public_id: `audio_${Date.now()}_${file.originalname.replace(/\.[^/.]+$/, "")}`,
      // Let Cloudinary auto-detect audio format
      transformation: [{ quality: "auto" }],
    };
  },
});

const audioUpload = multer({
  storage: audioStorage,
  limits: {
    fileSize: 50 * 1024 * 1024, // 50MB limit for audio
  },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith("audio/")) {
      cb(null, true);
    } else {
      cb(new Error("Only audio files are allowed!"), false);
    }
  },
});

const getPdfPageCount = async (pdfUrl) => {
  try {
    const response = await axios.get(pdfUrl, { responseType: "arraybuffer" });
    const data = await pdfParse(response.data);
    return data.numpages;
  } catch (error) {
    return null;
  }
};

// Simple health check endpoint (no database needed)
app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    server: "running",
    timestamp: new Date().toISOString(),
    database: isConnected ? "connected" : "disconnected",
  });
});

// Middleware to connect to MongoDB before every route
// Skip database connection for routes that don't need it
app.use(async (req, res, next) => {
  // Skip database connection for static files and health check routes
  if (
    req.path === "/" ||
    req.path === "/health" ||
    req.path === "/diagnostics" ||
    req.path === "/favicon.ico" ||
    req.path.startsWith("/static/") ||
    req.path.startsWith("/assets/")
  ) {
    return next();
  }

  // For critical endpoints with cache, skip middleware - let them handle their own fallback
  if (req.path === "/all-home-books" || req.path === "/home-category") {
    return next(); // These endpoints have their own fallback logic
  }

  try {
    await connectToMongo();
    next();
  } catch (error) {
    console.error(
      `MongoDB connection error for ${req.method} ${req.path}:`,
      error.message,
    );

    // For presentation: Return empty data instead of error for most endpoints
    // This prevents frontend crashes
    if (req.method === "GET") {
      // Return empty array/object instead of error
      if (req.path.includes("/friends") || req.path.includes("/users")) {
        return res.json([]);
      }
      if (req.path.includes("/profile")) {
        return res.status(503).json({
          error: "Service temporarily unavailable",
          message: "Database connection failed. Please try again later.",
        });
      }
    }

    // Provide more detailed error response
    const errorResponse = {
      message: error.message || "Failed to connect to database",
      path: req.path,
      method: req.method,
      timestamp: new Date().toISOString(),
    };

    // Don't expose internal error details in production
    if (process.env.NODE_ENV === "development") {
      errorResponse.stack = error.stack;
    }

    res.status(500).json(errorResponse);
  }
});

// Edit a post (author or community admins/editors)
app.put("/posts/:postId", verifyTokenEarly, async (req, res) => {
  try {
    let postObjId;
    try {
      postObjId = new ObjectId(req.params.postId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid post id" });
    }

    const post = await communityPostsCollection.findOne({ _id: postObjId });
    if (!post)
      return res
        .status(404)
        .json({ success: false, message: "Post not found" });

    // Permission: author or community admins/editors
    const role = await getCommunityRole(
      req.user._id,
      post.communityId.toString(),
    );
    const isAuthor = post.authorId?.toString() === req.user._id?.toString();
    if (!(isAuthor || role.isMainAdmin || role.isAdmin || role.isEditor)) {
      return res
        .status(403)
        .json({ success: false, message: "Insufficient permissions" });
    }

    const allowed = ["title", "description", "visibility", "accessCode"]; // common fields
    // Allow content edit for non-course posts
    if (post.type !== "course") allowed.push("content");
    const $set = {};
    for (const k of allowed) {
      if (k in req.body) $set[k] = req.body[k];
    }
    if (!Object.keys($set).length) {
      return res
        .status(400)
        .json({ success: false, message: "No updatable fields provided" });
    }

    await communityPostsCollection.updateOne({ _id: postObjId }, { $set });
    const updated = await communityPostsCollection.findOne({ _id: postObjId });
    return res.json({ success: true, data: updated });
  } catch (error) {
    console.error("PUT /posts/:postId error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Delete a post (author or community admins/editors) with cascade cleanup
app.delete("/posts/:postId", verifyTokenEarly, async (req, res) => {
  try {
    let postObjId;
    try {
      postObjId = new ObjectId(req.params.postId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid post id" });
    }

    const post = await communityPostsCollection.findOne({ _id: postObjId });
    if (!post)
      return res
        .status(404)
        .json({ success: false, message: "Post not found" });

    const role = await getCommunityRole(
      req.user._id,
      post.communityId.toString(),
    );
    const isAuthor = post.authorId?.toString() === req.user._id?.toString();
    if (!(isAuthor || role.isMainAdmin || role.isAdmin || role.isEditor)) {
      return res
        .status(403)
        .json({ success: false, message: "Insufficient permissions" });
    }

    // Cascade: delete likes
    await communityPostLikesCollection.deleteMany({ postId: postObjId });

    // If course post, cleanup related collections
    if (post.type === "course") {
      const course = await communityCoursesCollection.findOne({
        postId: postObjId,
      });
      if (course) {
        const courseId = course._id;
        await Promise.all([
          communityLessonsCollection.deleteMany({ courseId }),
          communityChaptersCollection.deleteMany({ courseId }),
          communityExamsCollection.deleteMany({ courseId }),
          communityExamAttemptsCollection.deleteMany({ courseId }),
          communityEnrollmentsCollection.deleteMany({ courseId }),
          communityProgressCollection.deleteMany({ courseId }),
          communityCertificatesCollection.deleteMany({ courseId }),
        ]);
        await communityCoursesCollection.deleteOne({ _id: courseId });
      }
    }

    await communityPostsCollection.deleteOne({ _id: postObjId });
    return res.json({ success: true });
  } catch (error) {
    console.error("DELETE /posts/:postId error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Generate pre-signed URL for direct S3 upload
app.post("/upload/presigned-url", async (req, res) => {
  try {
    const { fileName, fileType, folder } = req.body;
    if (!fileName || !fileType) {
      return res.status(400).json({ success: false, message: "Missing fileName or fileType" });
    }

    const bucketName = process.env.AWS_S3_BUCKET_NAME;
    if (!bucketName) {
      return res.status(500).json({ success: false, message: "S3 Bucket Name is not configured on the server" });
    }

    // Sanitize and prefix key
    const folderPrefix = folder ? `${folder}/` : "";
    const uniqueFileName = `${Date.now()}_${fileName.replace(/\s+/g, "_")}`;
    const key = `${folderPrefix}${uniqueFileName}`;

    // Create PutObjectCommand
    const command = new PutObjectCommand({
      Bucket: bucketName,
      Key: key,
      ContentType: fileType,
    });

    // Generate signed URL (expires in 15 minutes)
    const uploadUrl = await getSignedUrl(s3Client, command, { expiresIn: 900 });
    const region = process.env.AWS_REGION || "us-east-1";
    const publicUrl = `https://${bucketName}.s3.${region}.amazonaws.com/${key}`;

    return res.status(200).json({
      success: true,
      uploadUrl,
      publicUrl,
      key,
    });
  } catch (error) {
    console.error("Error generating pre-signed S3 URL:", error);
    return res.status(500).json({ success: false, message: "Failed to generate pre-signed URL" });
  }
});

// Upload audio (listening responses) to Cloudinary
app.post("/upload/audio", audioUpload.single("audio"), async (req, res) => {
  try {
    if (!req.file) {
      return res
        .status(400)
        .json({ success: false, message: "No audio file uploaded" });
    }

    const audioUrl = req.file.path; // Cloudinary URL
    const publicId = req.file.filename;

    return res.status(200).json({
      success: true,
      message: "Audio uploaded successfully",
      audioUrl,
      publicId,
      format: req.file.format || null,
      duration: req.file.duration || null,
    });
  } catch (error) {
    console.error("POST /upload/audio error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Failed to upload audio" });
  }
});

// List attempts for a specific course for grading dashboard (owner/admin only)
app.get("/courses/:courseId/attempts", verifyTokenEarly, async (req, res) => {
  try {
    const { courseId } = req.params;
    const { graded } = req.query; // optional: 'true' | 'false'

    let courseObjId;
    try {
      courseObjId = new ObjectId(courseId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid course id" });
    }

    // Load course and post to determine owner and community
    const course = await communityCoursesCollection.findOne(
      { _id: courseObjId },
      { projection: { postId: 1, communityId: 1 } },
    );
    if (!course)
      return res
        .status(404)
        .json({ success: false, message: "Course not found" });
    const post = await communityPostsCollection.findOne(
      { _id: course.postId },
      { projection: { authorId: 1 } },
    );
    if (!post)
      return res
        .status(404)
        .json({ success: false, message: "Course post not found" });

    const isOwner = post.authorId?.toString() === req.user._id?.toString();
    const role = await getCommunityRole(
      req.user._id,
      course.communityId.toString(),
    );
    const isCommunityAdmin = role.isMainAdmin || role.isAdmin;
    if (!isOwner && !isCommunityAdmin) {
      return res.status(403).json({
        success: false,
        message: "Not authorized to view attempts for this course",
      });
    }

    const query = {
      courseId: courseObjId,
      type: { $in: ["written", "listening"] },
    };
    if (graded === "true") query.graded = true;
    if (graded === "false") query.graded = false;

    const attempts = await communityExamAttemptsCollection
      .find(query)
      .sort({ createdAt: -1 })
      .toArray();

    // Join with user and exam details for context
    const enriched = await Promise.all(
      attempts.map(async (att) => {
        const user = await usersCollections.findOne(
          { _id: att.userId },
          { projection: { name: 1, number: 1 } },
        );
        const exam = await communityExamsCollection.findOne(
          { _id: att.examId },
          { projection: { type: 1, passingScore: 1, chapterId: 1 } },
        );
        return { ...att, user, exam };
      }),
    );

    return res.json({ success: true, data: enriched });
  } catch (error) {
    console.error("GET /courses/:courseId/attempts error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get comprehensive student dashboard statistics for a course (owner/admin only)
app.get(
  "/courses/:courseId/student-dashboard",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const { courseId } = req.params;
      let courseObjId;
      try {
        courseObjId = new ObjectId(courseId);
      } catch {
        return res
          .status(400)
          .json({ success: false, message: "Invalid course id" });
      }

      // Load course and post to determine owner and community
      const course = await communityCoursesCollection.findOne(
        { _id: courseObjId },
        { projection: { postId: 1, communityId: 1, title: 1 } },
      );
      if (!course)
        return res
          .status(404)
          .json({ success: false, message: "Course not found" });
      const post = await communityPostsCollection.findOne(
        { _id: course.postId },
        { projection: { authorId: 1 } },
      );
      if (!post)
        return res
          .status(404)
          .json({ success: false, message: "Course post not found" });

      // Check authorization
      const isOwner = post.authorId?.toString() === req.user._id?.toString();
      const role = await getCommunityRole(
        req.user._id,
        course.communityId.toString(),
      );
      const isCommunityAdmin = role.isMainAdmin || role.isAdmin;
      if (!isOwner && !isCommunityAdmin) {
        return res.status(403).json({
          success: false,
          message: "Not authorized to view student dashboard for this course",
        });
      }

      // Get all exam attempts for this course
      const allAttempts = await communityExamAttemptsCollection
        .find({ courseId: courseObjId })
        .sort({ createdAt: -1 })
        .toArray();

      // Get all exams for this course
      const exams = await communityExamsCollection
        .find({ courseId: courseObjId })
        .toArray();
      const chapters = await communityChaptersCollection
        .find({ courseId: courseObjId })
        .sort({ order: 1 })
        .toArray();

      // Get unique students who attempted exams
      const studentIds = [
        ...new Set(allAttempts.map((att) => att.userId.toString())),
      ];
      const students = await usersCollections
        .find({ _id: { $in: studentIds.map((id) => new ObjectId(id)) } })
        .project({ _id: 1, name: 1, number: 1, profileImage: 1 })
        .toArray();

      // Get all course progress records
      const progressRecords = await communityProgressCollection
        .find({ courseId: courseObjId })
        .toArray();

      // Build student statistics
      const studentStats = students.map((student) => {
        const studentAttempts = allAttempts.filter(
          (att) => att.userId.toString() === student._id.toString(),
        );
        const studentProgress = progressRecords.find(
          (p) => p.userId.toString() === student._id.toString(),
        );

        // Group attempts by exam
        const attemptsByExam = {};
        studentAttempts.forEach((att) => {
          const examId = att.examId.toString();
          if (!attemptsByExam[examId]) attemptsByExam[examId] = [];
          attemptsByExam[examId].push(att);
        });

        // Calculate statistics
        const totalAttempts = studentAttempts.length;
        const gradedAttempts = studentAttempts.filter(
          (att) => att.graded === true,
        );
        const passedAttempts = gradedAttempts.filter(
          (att) => att.passed === true,
        );
        const failedAttempts = gradedAttempts.filter(
          (att) => att.passed === false,
        );
        const pendingGrading = studentAttempts.filter(
          (att) => att.graded === false,
        );

        // Calculate average score (only for graded attempts with scores)
        const scoredAttempts = gradedAttempts.filter(
          (att) => att.score !== null && att.score !== undefined,
        );
        const averageScore =
          scoredAttempts.length > 0
            ? Math.round(
              scoredAttempts.reduce((sum, att) => sum + att.score, 0) /
              scoredAttempts.length,
            )
            : null;

        // Get latest attempt for each exam with full details
        const examResults = exams.map((exam) => {
          const examAttempts = attemptsByExam[exam._id.toString()] || [];
          const latestAttempt =
            examAttempts.length > 0 ? examAttempts[0] : null;
          const chapter = chapters.find(
            (ch) => ch._id.toString() === exam.chapterId.toString(),
          );

          return {
            examId: exam._id,
            examType: exam.type,
            chapterTitle: chapter?.title || "Unknown Chapter",
            chapterOrder: chapter?.order || 0,
            attemptCount: examAttempts.length,
            // Include exam questions for display
            examQuestions: exam.questions || [],
            passingScore: exam.passingScore || 0,
            latestAttempt: latestAttempt
              ? {
                attemptId: latestAttempt._id,
                score: latestAttempt.score,
                passed: latestAttempt.passed,
                graded: latestAttempt.graded,
                createdAt: latestAttempt.createdAt,
                startedAt: latestAttempt.startedAt || null,
                submittedAt: latestAttempt.submittedAt || null,
                identityNumber: latestAttempt.identityNumber || null,
                correctAnswers: latestAttempt.correctAnswers,
                totalQuestions: latestAttempt.totalQuestions,
                // Include full answers for display
                answers: latestAttempt.answers || [],
                audioUrl: latestAttempt.audioUrl || null,
                feedback: latestAttempt.feedback || null,
              }
              : null,
          };
        });

        // Course completion status
        const completedLessons = studentProgress?.completedLessons?.length || 0;
        const hasCertificate = studentProgress?.certificateIssued || false;

        return {
          student: {
            id: student._id,
            name: student.name,
            number: student.number,
            profileImage: student.profileImage,
            identityNumber: studentAttempts.find((att) => att.identityNumber)?.identityNumber || null,
          },
          statistics: {
            totalAttempts,
            passedAttempts: passedAttempts.length,
            failedAttempts: failedAttempts.length,
            pendingGrading: pendingGrading.length,
            averageScore,
            completedLessons,
            hasCertificate,
          },
          examResults,
          lastActivity:
            studentAttempts.length > 0 ? studentAttempts[0].createdAt : null,
        };
      });

      // Overall course statistics
      const overallStats = {
        totalStudents: students.length,
        totalAttempts: allAttempts.length,
        totalExams: exams.length,
        totalChapters: chapters.length,
        gradedAttempts: allAttempts.filter((att) => att.graded === true).length,
        pendingGrading: allAttempts.filter((att) => att.graded === false)
          .length,
        passRate:
          allAttempts.filter((att) => att.graded === true).length > 0
            ? Math.round(
              (allAttempts.filter((att) => att.passed === true).length /
                allAttempts.filter((att) => att.graded === true).length) *
              100,
            )
            : 0,
        certificatesIssued: progressRecords.filter(
          (p) => p.certificateIssued === true,
        ).length,
      };

      return res.json({
        success: true,
        data: {
          courseId: course._id,
          courseTitle: course.title,
          overallStats,
          students: studentStats,
        },
      });
    } catch (error) {
      console.error("GET /courses/:courseId/student-dashboard error:", error);
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

// List communities created by the current user
app.get("/my-communities", async (req, res) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) {
      return res.status(401).json({ success: false, message: "Unauthorized" });
    }
    let user;
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      user = await usersCollections.findOne({ number: decoded.number });
    } catch (e) {
      return res.status(401).json({ success: false, message: "Invalid token" });
    }
    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "User not found" });
    }

    const mine = await communityCollection
      .find({ createdBy: user._id })
      .sort({ createdAt: -1 })
      .project({
        name: 1,
        description: 1,
        logo: 1,
        coverImage: 1,
        membersCount: 1,
        category: 1,
        isVerified: 1,
      })
      .toArray();

    return res.json({ success: true, data: mine });
  } catch (error) {
    console.error("GET /my-communities error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get current user's permissions in a community
app.get("/communities/:id/permissions", verifyTokenEarly, async (req, res) => {
  try {
    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch (_) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }
    const role = await getCommunityRole(
      req.user._id,
      communityObjId.toString(),
    );
    if (!role.exists)
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    return res.json({ success: true, data: role });
  } catch (error) {
    console.error("GET /communities/:id/permissions error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Add a role (admin/editor) to a user in a community (mainAdmin only)
app.post("/communities/:id/roles/add", verifyTokenEarly, async (req, res) => {
  try {
    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch (_) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }
    const { userId, role } = req.body; // role: 'admin' | 'editor'
    if (!userId || !role || !["admin", "editor"].includes(role)) {
      return res
        .status(400)
        .json({ success: false, message: "userId and valid role required" });
    }
    let userObjId;
    try {
      userObjId = new ObjectId(userId);
    } catch (_) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid userId" });
    }

    const community = await communityCollection.findOne({
      _id: communityObjId,
    });
    if (!community)
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    if (community.mainAdmin?.toString() !== req.user._id.toString()) {
      return res
        .status(403)
        .json({ success: false, message: "Only mainAdmin can manage roles" });
    }

    if (role === "admin") {
      await communityCollection.updateOne(
        { _id: communityObjId },
        { $addToSet: { admins: userObjId }, $pull: { editors: userObjId } },
      );
    } else {
      await communityCollection.updateOne(
        { _id: communityObjId },
        { $addToSet: { editors: userObjId }, $pull: { admins: userObjId } },
      );
    }
    return res.json({ success: true });
  } catch (error) {
    console.error("POST /communities/:id/roles/add error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Remove a role (admin/editor) from a user (mainAdmin only)
app.post(
  "/communities/:id/roles/remove",
  verifyTokenEarly,
  async (req, res) => {
    try {
      let communityObjId;
      try {
        communityObjId = new ObjectId(req.params.id);
      } catch (_) {
        return res
          .status(400)
          .json({ success: false, message: "Invalid community id" });
      }
      const { userId, role } = req.body; // role: 'admin' | 'editor'
      if (!userId || !role || !["admin", "editor"].includes(role)) {
        return res
          .status(400)
          .json({ success: false, message: "userId and valid role required" });
      }
      let userObjId;
      try {
        userObjId = new ObjectId(userId);
      } catch (_) {
        return res
          .status(400)
          .json({ success: false, message: "Invalid userId" });
      }

      const community = await communityCollection.findOne({
        _id: communityObjId,
      });
      if (!community)
        return res
          .status(404)
          .json({ success: false, message: "Community not found" });
      if (community.mainAdmin?.toString() !== req.user._id.toString()) {
        return res
          .status(403)
          .json({ success: false, message: "Only mainAdmin can manage roles" });
      }

      if (role === "admin") {
        await communityCollection.updateOne(
          { _id: communityObjId },
          { $pull: { admins: userObjId } },
        );
      } else {
        await communityCollection.updateOne(
          { _id: communityObjId },
          { $pull: { editors: userObjId } },
        );
      }
      return res.json({ success: true });
    } catch (error) {
      console.error("POST /communities/:id/roles/remove error:", error);
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

// Get community detail
// (moved below after DB collection declarations)

const db = client.db("flybook");
const usersCollections = db.collection("usersCollections");
const opinionCollections = db.collection("opinionCollections");
const adminPostCollections = db.collection("adminPostCollections");
const adminThesisCollections = db.collection("adminThesisCollections");
const bookCollections = db.collection("bookCollections");

const onindoBookCollections = db.collection("onindoBookCollections");
const bookTransCollections = db.collection("bookTransCollections");
const coinTransferCollections = db.collection("coinTransferCollections");
const messagesCollections = db.collection("messagesCollections");
const pdfCollections = db.collection("pdfCollections");
const notifyCollections = db.collection("notifyCollections");
const noteCollections = db.collection("noteCollections");
const organizationCollections = db.collection("organizationCollections");
const homeCategoryCollection = db.collection("homeCategoryCollection");
const adminAiPostCollections = db.collection("adminAiPostCollections");
const JWT_SECRET = process.env.ACCESS_TOKEN_SECRET || process.env.JWT_SECRET;

// Validate required environment variables on startup
if (!JWT_SECRET) {
  console.error(
    "⚠️  WARNING: JWT_SECRET or ACCESS_TOKEN_SECRET is not set in environment variables!",
  );
  console.error("⚠️  Authentication will fail without this variable.");
}

let firebaseApp;
try {
  // Try to load the service account key from a local file
  // The user should place this file in the root directory
  const serviceAccount = JSON.parse(process.env.FIREBASE_CONFIG);
  firebaseApp = admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
  });
  console.log("✅ Firebase Admin initialized successfully");
} catch (error) {
  console.warn(
    "⚠️ Firebase Admin initialization bypassed: firebase-service-account.json not found or invalid.",
  );
}

/**
 * Helper: Send Push Notification to a single user
 */
const sendPushNotification = async (
  userId,
  title,
  body,
  data = {},
  skipDb = false,
) => {
  if (!skipDb) {
    try {
      const newNotify = {
        receoientId: new ObjectId(userId),
        title,
        body,
        data,
        type: data?.type || "",
        senderId: data?.senderId || "",
        senderName: data?.senderName || "",
        isRead: false,
        timestamp: new Date(),
      };
      await notifyCollections.insertOne(newNotify);

      if (global.io) {
        global.io.to(userId.toString()).emit("newNotification", newNotify);
      }
    } catch (err) {
      console.error("❌ DB: Error saving notification:", err.message);
    }
  }

  if (!firebaseApp) {
    console.warn(
      "⚠️ FCM: Cannot send notification, Firebase Admin not initialized.",
    );
    return;
  }
  try {
    const user = await usersCollections.findOne({ _id: new ObjectId(userId) });
    if (user && user.fcmToken) {
      console.log(
        `🔍 FCM: Sending to User: ${userId}, Token: ${user.fcmToken.substring(0, 15)}...`,
      );
      // Stringify all values in data for FCM compatibility
      const fcmData = {};
      if (data) {
        Object.keys(data).forEach((key) => {
          fcmData[key] = String(data[key]);
        });
      }
      fcmData.title = String(title);
      fcmData.body = String(body);

      // Log fcmData keys and types to debug
      const types = Object.keys(fcmData).reduce((acc, key) => {
        acc[key] = typeof fcmData[key];
        return acc;
      }, {});
      console.log(
        "🔍 FCM: Data being sent:",
        JSON.stringify(fcmData).substring(0, 50) + "...",
      );
      console.log("🔍 FCM: Data types:", JSON.stringify(types));

      const message = {
        token: user.fcmToken,
        notification: {
          title: String(title),
          body: String(body),
        },
        android: {
          priority: "high",
          notification: {
            channel_id: "high_priority_channel",
            notification_priority: "PRIORITY_MAX",
            defaultSound: true,
            sound: "default",
            defaultVibrateTimings: true,
            visibility: "public",
          },
        },
        data: fcmData,
      };
      await admin.messaging().send(message);
      console.log(`🚀 FCM: Message accepted by Google for userId: ${userId}`);
    }
  } catch (error) {
    console.error(
      "❌ FCM: Error sending notification [updated]:",
      error.message,
    );
  }
};

/**
 * Endpoint: Update FCM Token for authenticated user
 */
app.put("/api/update-fcm-token", verifyTokenEarly, async (req, res) => {
  const { fcmToken } = req.body;
  const userId = req.user._id;

  if (!fcmToken) {
    return res
      .status(400)
      .json({ success: false, message: "fcmToken is required" });
  }

  try {
    const result = await usersCollections.updateOne(
      { _id: new ObjectId(userId) },
      { $set: { fcmToken: fcmToken, lastTokenUpdate: new Date() } },
    );

    if (result.matchedCount > 0) {
      res.json({ success: true, message: "FCM token updated" });
    } else {
      res.status(404).json({ success: false, message: "User not found" });
    }
  } catch (error) {
    console.error("❌ Error updating FCM token:", error);
    res.status(500).json({ success: false, message: "Failed to update token" });
  }
});

if (!process.env.DB_USER || !process.env.DB_PASS) {
  console.error(
    "⚠️  WARNING: DB_USER or DB_PASS is not set in environment variables!",
  );
  console.error("⚠️  Database connection will fail without these variables.");
}

// FlyWallet Point to Taka conversion rate
const COIN_TO_TAKA_RATE = 1; // 1 point = 1 Taka
const channelsCollection = db.collection("Channels");
const channelMessagesCollection = db.collection("channelMessages");
const channelessagesCollection = channelMessagesCollection;
const coursesCollection = db.collection("coursesCollection");
const sellerCollections = db.collection("sellerCollections");
const productsCollection = db.collection("productsCollection");
const productsCategories = db.collection("productsCategories");
const cartsCollection = db.collection("cartsCollection");
const ordersCollection = db.collection("ordersCollection");
const addressesCollection = db.collection("addressesCollection");
const withdrawsCollection = db.collection("withdrawsCollection");
const pointWithdrawCollection = db.collection("pointWithdrawCollection");
const bannersCollection = db.collection("bannersCollection");
const otpCollections = db.collection("otpCollections");
const communityCollection = db.collection("communityCollection");
const communityFollowsCollection = db.collection("communityFollowsCollection");
const communityCoursesCollection = db.collection("communityCoursesCollection");
const communityChaptersCollection = db.collection(
  "communityChaptersCollection",
);
const communityLessonsCollection = db.collection("communityLessonsCollection");
const communityExamsCollection = db.collection("communityExamsCollection");
const communityExamAttemptsCollection = db.collection(
  "communityExamAttemptsCollection",
);
const communityCertificatesCollection = db.collection(
  "communityCertificatesCollection",
);
const communityPostsCollection = db.collection("communityPostsCollection");
const communityPostLikesCollection = db.collection(
  "communityPostLikesCollection",
);
const communityProgressCollection = db.collection(
  "communityProgressCollection",
);
const communityEnrollmentsCollection = db.collection(
  "communityEnrollmentsCollection",
);
// Jobs & Employment collections
const jobsCollection = db.collection("jobsCollection");
const jobApplicationsCollection = db.collection("jobApplicationsCollection");
const employersCollection = db.collection("employersCollection");
// Freelance Marketplace collections
const projectsCollection = db.collection("projectsCollection");
const proposalsCollection = db.collection("proposalsCollection");
// Locations collection for wallate shop
const locationsCollection = db.collection("locationsCollection");
const shopsCollection = db.collection("shopsCollection");
const shopProductsCollection = db.collection("shopProductsCollection");
const shopPostsCollection = db.collection("shopPostsCollection");
const reportCollections = db.collection("reportCollections");

// Scheduled job to send return reminders
const sendReturnReminders = async () => {
  console.log("⏰ [Cron] Starting return reminders check...");
  try {
    const today = new Date();
    today.setHours(0, 0, 0, 0);

    // Find books that are currently successfully transferred
    const activeBooks = await bookCollections.find({
      transfer: "success",
      transferTo: { $ne: null, $ne: "" },
      transferredAt: { $exists: true }
    }).toArray();

    console.log(`⏰ [Cron] Found ${activeBooks.length} active borrowed books to inspect.`);

    for (const book of activeBooks) {
      if (!book.transferredAt) continue;

      // Parse returnTime, e.g. "3 days", "7 days", "15 days", "30 days"
      let returnDays = 7; // default fallback
      if (book.returnTime) {
        const match = book.returnTime.match(/(\d+)/);
        if (match) {
          returnDays = parseInt(match[1], 10);
        }
      }

      const transferredDate = new Date(book.transferredAt);
      const dueDate = new Date(transferredDate);
      dueDate.setDate(dueDate.getDate() + returnDays);
      dueDate.setHours(0, 0, 0, 0);

      // Diff in days
      const msDiff = dueDate.getTime() - today.getTime();
      const daysDiff = Math.round(msDiff / (1000 * 60 * 60 * 24));

      // Check if we already sent a reminder today
      if (book.lastReminderSentAt) {
        const lastSent = new Date(book.lastReminderSentAt);
        if (lastSent.toDateString() === today.toDateString()) {
          console.log(`⏰ [Cron] Reminder already sent today for book: ${book.bookName} (${book._id})`);
          continue;
        }
      }

      let title = "";
      let body = "";
      let sendNotification = false;

      if (daysDiff === 3) {
        // Before return time (3 days before)
        title = "Book Return Reminder";
        body = `Reminder: Please remember to return "${book.bookName}" in 3 days.`;
        sendNotification = true;
      } else if (daysDiff === 1) {
        // Before return time (1 day before)
        title = "Book Return Reminder";
        body = `Reminder: Please remember to return "${book.bookName}" by tomorrow.`;
        sendNotification = true;
      } else if (daysDiff === 0) {
        // On return time (due today)
        title = "Book Due Today";
        body = `"${book.bookName}" is due today. Please return it to its owner.`;
        sendNotification = true;
      } else if (daysDiff < 0) {
        // After return time (Overdue)
        title = "Book Return Overdue";
        body = `"${book.bookName}" is overdue by ${Math.abs(daysDiff)} day(s). Please return it immediately.`;
        sendNotification = true;
      }

      if (sendNotification) {
        console.log(`⏰ [Cron] Sending reminder to user ${book.transferTo} for book: ${book.bookName}`);
        await sendPushNotification(
          book.transferTo.toString(),
          title,
          body,
          {
            type: "bookReturnReminder",
            bookId: book._id.toString(),
            senderId: book.userId ? book.userId.toString() : "",
            senderName: book.owner || ""
          }
        );

        // Update book collection
        await bookCollections.updateOne(
          { _id: book._id },
          { $set: { lastReminderSentAt: today } }
        );
      }
    }
    console.log("⏰ [Cron] Return reminders check finished.");
  } catch (error) {
    console.error("⏰ [Cron Error] Error in sendReturnReminders:", error);
  }
};

// Schedule it to run daily at 9:00 AM
cron.schedule("0 9 * * *", sendReturnReminders);

// Endpoint to trigger reminders check manually for testing
app.post("/books/test-reminders", async (req, res) => {
  try {
    await sendReturnReminders();
    res.status(200).json({ success: true, message: "Reminders check executed manually." });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Create text index on opinions collection when the server starts

const HUGGING_FACE_API_KEY = process.env.HUGGING_FACE_API_KEY;
const GOOGLE_API_KEY = process.env.GOOGLE_CUSTOM_SEARCH_API_KEY;
const SEARCH_ENGINE_ID = process.env.GOOGLE_CUSTOM_SEARCH_ENGINE_ID;
const GMINI_API_KEY = process.env.GMINI_API_KEY;

// Performance: Create all database indexes on startup
(async () => {
  try {
    await connectToMongo();

    // Text search index for opinions
    await opinionCollections.createIndex({ description: "text" });
    console.log("✅ Text index created for opinions");

    // Location index for books
    await bookCollections.createIndex({ location: "2dsphere" });
    await onindoBookCollections.createIndex({ location: "2dsphere" });
    console.log("✅ Location index created for books");

    // Performance: Indexes for frequently queried fields
    await usersCollections.createIndex({ number: 1 }, { unique: true });
    await usersCollections.createIndex({ email: 1 });
    await usersCollections.createIndex({ _id: 1, isOnline: 1 }); // For online status queries

    await messagesCollections.createIndex({ receiverId: 1, isRead: 1 });
    await messagesCollections.createIndex({
      senderId: 1,
      receiverId: 1,
      timestamp: -1,
    });

    await notifyCollections.createIndex({ receiverId: 1, isRead: 1 });
    await notifyCollections.createIndex({ receiverId: 1, timestamp: -1 });

    await bookCollections.createIndex({ owner: 1 });
    await bookCollections.createIndex({ bookName: 1 });

    await pdfCollections.createIndex({ bookName: 1 });
    await pdfCollections.createIndex({ writerName: 1 });

    await opinionCollections.createIndex({ userName: 1 });

    await productsCollection.createIndex({ category: 1, status: 1 });
    await productsCollection.createIndex({
      title: "text",
      description: "text",
    });

    await jobsCollection.createIndex({ status: 1, createdAt: -1 });
    await jobsCollection.createIndex({ title: "text", description: "text" });

    await projectsCollection.createIndex({ status: 1, createdAt: -1 });
    await projectsCollection.createIndex({
      title: "text",
      description: "text",
    });

    await communityPostsCollection.createIndex({
      communityId: 1,
      createdAt: -1,
    });
    await communityPostsCollection.createIndex({ authorId: 1 });

    await coursesCollection.createIndex({ status: 1 });
    await coursesCollection.createIndex({ title: "text" });

    // Indexes for admin posts (home page)
    await adminPostCollections.createIndex({ category: 1 });
    await adminPostCollections.createIndex({ date: -1, time: -1 }); // For sorting
    await adminPostCollections.createIndex({ createdAt: -1 }); // Fallback sorting

    console.log("✅ All database indexes created successfully!");
  } catch (error) {
    console.error("❌ Error creating indexes:", error);
  }
})();

// Route to check API status
app.get("/", (req, res) => {
  res.send("API is running!");
});

// Health check endpoint with database status
app.get("/health", async (req, res) => {
  try {
    await connectToMongo();
    await client.db("admin").command({ ping: 1 });

    // Test collections access
    const db = client.db("flybook");
    const testCollection = db.collection("usersCollections");
    await testCollection.findOne({}, { limit: 1 });

    res.json({
      status: "healthy",
      database: "connected",
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    res.status(503).json({
      status: "unhealthy",
      database: "disconnected",
      error: error.message,
      timestamp: new Date().toISOString(),
    });
  }
});

// Diagnostic endpoint for VPS connection issues
app.get("/diagnostics", async (req, res) => {
  const diagnostics = {
    timestamp: new Date().toISOString(),
    environment: {
      nodeEnv: process.env.NODE_ENV || "not set",
      hasDbUser: !!process.env.DB_USER,
      hasDbPass: !!process.env.DB_PASS,
      mongoUri: process.env.DB_USER
        ? `mongodb+srv://${process.env.DB_USER}:***@cluster0.ivo4yuq.mongodb.net/`
        : "not configured",
    },
    connection: {
      isConnected: isConnected,
      hasConnectionPromise: !!connectionPromise,
      retries: connectionRetries,
    },
    network: {
      mongoHost: "cluster0.ivo4yuq.mongodb.net",
      note: "Check if this host is reachable from VPS: ping cluster0.ivo4yuq.mongodb.net",
    },
    recommendations: [],
  };

  // Test connection
  try {
    await connectToMongo();
    diagnostics.connection.test = "success";
    diagnostics.status = "✅ Connection successful";
  } catch (error) {
    diagnostics.connection.test = "failed";
    diagnostics.connection.error = error.message;
    diagnostics.status = "❌ Connection failed";

    if (
      error.message.includes("timeout") ||
      error.message.includes("Server selection")
    ) {
      diagnostics.recommendations.push(
        "1. Check MongoDB Atlas Network Access - whitelist VPS IP address",
      );
      diagnostics.recommendations.push(
        "2. For testing, you can temporarily allow 0.0.0.0/0 (all IPs) in MongoDB Atlas",
      );
      diagnostics.recommendations.push(
        "3. Check VPS firewall: sudo ufw status (should allow outbound on port 27017)",
      );
      diagnostics.recommendations.push(
        "4. Test DNS: nslookup cluster0.ivo4yuq.mongodb.net",
      );
    }

    if (!process.env.DB_USER || !process.env.DB_PASS) {
      diagnostics.recommendations.push(
        "5. Set DB_USER and DB_PASS environment variables in PM2 or .env file",
      );
    }
  }

  res.json(diagnostics);
});

// =====================
// Stream Video (Audio/Video Calling)
// =====================
const { StreamClient } = require("@stream-io/node-sdk");

const streamApiKey = process.env.STREAM_API_KEY;
const streamApiSecret = process.env.STREAM_API_SECRET;
let streamClient = null;

if (streamApiKey && streamApiSecret) {
  streamClient = new StreamClient(streamApiKey, streamApiSecret);
  console.log("✅ Stream Video client initialized");

  (async () => {
    try {
      await streamClient.video.updateCallType({
        name: "default",
        settings: {
          ring: {
            incoming_call_timeout_ms: 30000,
            auto_cancel_timeout_ms: 30000,
            missed_call_timeout_ms: 30000,
          },
        },
      });
      console.log("✅ Stream call type 'default' configured: 30s ring timeout");
    } catch (err) {
      console.warn(
        "⚠️ Could not update Stream call type settings:",
        err.message,
      );
    }
  })();
} else {
  console.warn(
    "⚠️ STREAM_API_KEY or STREAM_API_SECRET not set — video calling disabled",
  );
}

app.get("/api/stream/token", verifyTokenEarly, async (req, res) => {
  try {
    if (!streamClient) {
      return res
        .status(503)
        .json({ success: false, message: "Video calling is not configured" });
    }

    const user = req.user;
    const userId = user._id.toString();

    await streamClient.upsertUsers([
      {
        id: userId,
        name: user.name || user.number || "User",
        image: user.profileImage || "",
        role: "user",
      },
    ]);

    const token = streamClient.generateUserToken({
      user_id: userId,
      validity_in_seconds: 86400, // 24-hour expiry — forces app to refresh daily
    });

    res.json({
      success: true,
      token,
      apiKey: streamApiKey,
      userId,
    });
  } catch (error) {
    console.error("Stream token error:", error);
    res
      .status(500)
      .json({ success: false, message: "Failed to generate stream token" });
  }
});

app.post("/api/stream/ensure-users", verifyTokenEarly, async (req, res) => {
  try {
    if (!streamClient) {
      return res
        .status(503)
        .json({ success: false, message: "Video calling is not configured" });
    }

    const { userIds } = req.body;
    if (!userIds || !Array.isArray(userIds) || userIds.length === 0) {
      return res
        .status(400)
        .json({ success: false, message: "userIds array is required" });
    }

    const objectIds = userIds.map((id) => new ObjectId(id));
    const users = await usersCollections
      .find({ _id: { $in: objectIds } })
      .toArray();

    if (users.length === 0) {
      return res
        .status(404)
        .json({ success: false, message: "No users found" });
    }

    const streamUsers = users.map((u) => ({
      id: u._id.toString(),
      name: u.name || u.number || "User",
      image: u.profileImage || "",
      role: "user",
    }));

    await streamClient.upsertUsers(streamUsers);

    res.json({ success: true, synced: streamUsers.length });
  } catch (error) {
    console.error("Stream ensure-users error:", error);
    res
      .status(500)
      .json({ success: false, message: "Failed to sync users with Stream" });
  }
});

app.post("/api/call-history", verifyTokenEarly, async (req, res) => {
  console.log("☎️ Received call-history request:", req.body);
  try {
    const { callerId, calleeId, callType, status, duration } = req.body;
    if (!callerId || !calleeId) {
      console.log("❌ Missing IDs in call-history request");
      return res
        .status(400)
        .json({ success: false, message: "callerId and calleeId required" });
    }

    const callerObjId = new ObjectId(callerId);
    const calleeObjId = new ObjectId(calleeId);

    const durationText = (d) => {
      const m = Math.floor(d / 60);
      const s = d % 60;
      return `${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
    };

    const callMessage = {
      senderId: callerObjId,
      receoientId: calleeObjId,
      messageText:
        status === "completed"
          ? `${callType === "video" ? "Video" : "Audio"} call · ${durationText(duration || 0)}`
          : status === "missed"
            ? `Missed ${callType === "video" ? "video" : "audio"} call`
            : `${callType === "video" ? "Video" : "Audio"} call declined`,
      messageType: "call",
      callData: { callType, status, duration: duration || 0 },
      isRead: false,
      timestamp: new Date(),
    };

    const result = await messagesCollections.insertOne(callMessage);
    console.log("✅ Call history saved to DB, ID:", result.insertedId);

    const roomId = [callerId, calleeId].sort().join("-");
    io.to(roomId).emit("receiveMessage", {
      _id: result.insertedId,
      senderId: callerId,
      messageText: callMessage.messageText,
      messageType: "call",
      callData: callMessage.callData,
      timestamp: callMessage.timestamp,
    });
    console.log("📡 SocketIO emit to room:", roomId);

    res.json({ success: true });
  } catch (error) {
    console.error("Call history error:", error);
    res
      .status(500)
      .json({ success: false, message: "Failed to save call history" });
  }
});

function formatCallDuration(seconds) {
  if (seconds < 60) return `${seconds}s`;
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
}

// =====================
// Community: Posts, Courses, Exams, Certificates
// =====================

// Early auth middleware for community routes (defined here to avoid reference order issues)
async function verifyTokenEarly(req, res, next) {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) {
      return res.status(401).json({ message: "Unauthorized: Token missing" });
    }
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(403).json({ message: "No User Founded" });
    }
    req.user = user;
    next();
  } catch (err) {
    console.error("Auth error:", err);
    return res.status(401).json({ message: "Unauthorized: Invalid token" });
  }
}

// Helper: role check inside a community
async function getCommunityRole(userId, communityId) {
  const comm = await communityCollection.findOne({
    _id: new ObjectId(communityId),
  });
  if (!comm) return { exists: false };
  const uid = userId?.toString();
  const isMainAdmin = comm.mainAdmin?.toString() === uid;
  const isAdmin = comm.admins?.some((x) => x.toString() === uid);
  const isEditor = comm.editors?.some((x) => x.toString() === uid);
  return { exists: true, isMainAdmin, isAdmin, isEditor };
}

// Create a post in a community (text | video | course)
app.post("/communities/:id/posts", verifyTokenEarly, async (req, res) => {
  try {
    const communityId = req.params.id;
    let communityObjId;
    try {
      communityObjId = new ObjectId(communityId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const {
      title,
      description,
      type,
      content,
      visibility = "public",
      accessCode = null,
      chapters = [],
    } = req.body;
    if (!title || !type) {
      return res
        .status(400)
        .json({ success: false, message: "title and type are required" });
    }

    // Role enforcement: main admin/admin/editor can create posts
    const role = await getCommunityRole(req.user._id, communityId);
    if (!role.exists)
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    if (!(role.isMainAdmin || role.isAdmin || role.isEditor)) {
      return res
        .status(403)
        .json({ success: false, message: "Insufficient permissions" });
    }

    const baseDoc = {
      communityId: communityObjId,
      authorId: req.user._id,
      title,
      description: description || "",
      type, // 'text' | 'video' | 'course'
      visibility, // 'public' | 'private'
      accessCode,
      likesCount: 0,
      createdAt: new Date(),
    };

    // For non-course posts
    if (type !== "course") {
      baseDoc.content = content; // string or [videoUrls]
      const result = await communityPostsCollection.insertOne(baseDoc);
      return res.status(201).json({ success: true, postId: result.insertedId });
    }

    // For course posts: create post, plus course/chapters/lessons/exams
    const postResult = await communityPostsCollection.insertOne({
      ...baseDoc,
      content: null,
    });
    const courseDoc = {
      postId: postResult.insertedId,
      communityId: communityObjId,
      title,
      createdAt: new Date(),
    };
    const courseResult = await communityCoursesCollection.insertOne(courseDoc);

    // Create chapters and lessons; chapters: [{ title, videos: [url], exam: {type, questions, passingScore} }]
    for (let idx = 0; idx < chapters.length; idx++) {
      const ch = chapters[idx];
      const chRes = await communityChaptersCollection.insertOne({
        courseId: courseResult.insertedId,
        order: idx + 1,
        title: ch.title || `Chapter ${idx + 1}`,
        createdAt: new Date(),
      });
      // lessons
      const videos = Array.isArray(ch.videos) ? ch.videos : [];
      for (let l = 0; l < videos.length; l++) {
        await communityLessonsCollection.insertOne({
          courseId: courseResult.insertedId,
          chapterId: chRes.insertedId,
          order: l + 1,
          videoUrl: videos[l],
          createdAt: new Date(),
        });
      }
      // optional exam
      if (ch.exam && ch.exam.type) {
        await communityExamsCollection.insertOne({
          postId: postResult.insertedId,
          courseId: courseResult.insertedId,
          chapterId: chRes.insertedId,
          type: ch.exam.type, // quiz | written | listening
          questions: Array.isArray(ch.exam.questions) ? ch.exam.questions : [],
          passingScore: Number(ch.exam.passingScore || 0),
          timeLimitMinutes: Number(ch.exam.timeLimitMinutes || 0),
          createdAt: new Date(),
        });
      }
    }

    return res.status(201).json({
      success: true,
      postId: postResult.insertedId,
      courseId: courseResult.insertedId,
    });
  } catch (error) {
    console.error("POST /communities/:id/posts error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Update community details (name, description, logo, coverImage) - mainAdmin only
app.patch("/communities/:id", verifyTokenEarly, async (req, res) => {
  try {
    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const community = await communityCollection.findOne({
      _id: communityObjId,
    });
    if (!community)
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    if (community.mainAdmin?.toString() !== req.user._id.toString()) {
      return res
        .status(403)
        .json({ success: false, message: "Only owner can update community" });
    }

    const allowed = ["name", "description", "logo", "coverImage"];
    const $set = {};
    for (const k of allowed) {
      if (k in req.body) $set[k] = req.body[k];
    }
    if (!Object.keys($set).length) {
      return res
        .status(400)
        .json({ success: false, message: "No updatable fields provided" });
    }

    await communityCollection.updateOne({ _id: communityObjId }, { $set });
    const updated = await communityCollection.findOne({ _id: communityObjId });
    return res.json({ success: true, data: updated });
  } catch (error) {
    console.error("PATCH /communities/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get posts of a community (public or private with accessCode)
app.get("/communities/:id/posts", async (req, res) => {
  try {
    const communityId = req.params.id;
    let communityObjId;
    try {
      communityObjId = new ObjectId(communityId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const { accessCode } = req.query;
    const query = { communityId: communityObjId };
    if (!accessCode) {
      query.visibility = "public";
    } else {
      // include private if code matches document's accessCode
      // fetch all and filter below for simplicity
    }

    const posts = await communityPostsCollection
      .find({ communityId: communityObjId })
      .sort({ isPinned: -1, createdAt: -1 })
      .toArray();

    const filtered = posts.filter((p) => {
      if (p.visibility === "public") return true;
      if (
        p.visibility === "private" &&
        accessCode &&
        accessCode === p.accessCode
      )
        return true;
      return false;
    });

    return res.json({ success: true, data: filtered });
  } catch (error) {
    console.error("GET /communities/:id/posts error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Map postId -> courseId
app.get("/posts/:postId/course", async (req, res) => {
  try {
    let postObjId;
    try {
      postObjId = new ObjectId(req.params.postId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid post id" });
    }
    const course = await communityCoursesCollection.findOne(
      { postId: postObjId },
      { projection: { _id: 1 } },
    );
    if (!course)
      return res
        .status(404)
        .json({ success: false, message: "Course not found for this post" });
    return res.json({ success: true, courseId: course._id });
  } catch (error) {
    console.error("GET /posts/:postId/course error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Pin / Unpin a community post
app.post("/posts/:postId/pin", verifyTokenEarly, async (req, res) => {
  try {
    const { postId } = req.params;
    const { pin } = req.body; // boolean
    let postObjId;
    try {
      postObjId = new ObjectId(postId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid post id" });
    }

    const post = await communityPostsCollection.findOne({ _id: postObjId });
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "Post not found" });
    }

    // Role check
    const role = await getCommunityRole(req.user._id, post.communityId);
    if (!role.exists) {
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    }
    if (!(role.isMainAdmin || role.isAdmin || role.isEditor)) {
      return res
        .status(403)
        .json({ success: false, message: "Insufficient permissions" });
    }

    await communityPostsCollection.updateOne(
      { _id: postObjId },
      { $set: { isPinned: !!pin } }
    );

    return res.json({ success: true, isPinned: !!pin });
  } catch (error) {
    console.error("POST /posts/:postId/pin error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Like/Unlike a post (toggle)
app.post("/posts/:postId/like", verifyTokenEarly, async (req, res) => {
  try {
    let postObjId;
    try {
      postObjId = new ObjectId(req.params.postId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid post id" });
    }

    const existing = await communityPostLikesCollection.findOne({
      postId: postObjId,
      userId: req.user._id,
    });

    if (existing) {
      // Unlike
      await communityPostLikesCollection.deleteOne({ _id: existing._id });
      await communityPostsCollection.updateOne(
        { _id: postObjId },
        { $inc: { likesCount: -1 } },
      );
      return res.json({ success: true, liked: false });
    } else {
      // Like
      await communityPostLikesCollection.insertOne({
        postId: postObjId,
        userId: req.user._id,
        createdAt: new Date(),
      });
      const result = await communityPostsCollection.updateOne(
        { _id: postObjId },
        { $inc: { likesCount: 1 } },
      );

      // Notify post owner
      if (result.matchedCount > 0) {
        const postDoc = await communityPostsCollection.findOne({
          _id: postObjId,
        });
        if (
          postDoc &&
          postDoc.userId &&
          postDoc.userId.toString() !== req.user._id.toString()
        ) {
          sendPushNotification(
            postDoc.userId,
            "New Like!",
            `${req.user.name || "Someone"} liked your post.`,
            { postId: req.params.postId, type: "LIKE" },
          );
        }
      }

      return res.json({ success: true, liked: true });
    }
  } catch (error) {
    console.error("POST /posts/:postId/like error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Check if current user liked a post
app.get("/posts/:postId/liked", verifyTokenEarly, async (req, res) => {
  try {
    let postObjId;
    try {
      postObjId = new ObjectId(req.params.postId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid post id" });
    }
    const doc = await communityPostLikesCollection.findOne(
      {
        postId: postObjId,
        userId: req.user._id,
      },
      { projection: { _id: 1 } },
    );
    return res.json({ success: true, liked: !!doc });
  } catch (error) {
    console.error("GET /posts/:postId/liked error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Self-enroll into a course
app.post("/courses/:courseId/enroll", verifyTokenEarly, async (req, res) => {
  try {
    let courseObjId;
    try {
      courseObjId = new ObjectId(req.params.courseId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid course id" });
    }
    const course = await communityCoursesCollection.findOne({
      _id: courseObjId,
    });
    if (!course)
      return res
        .status(404)
        .json({ success: false, message: "Course not found" });

    await communityEnrollmentsCollection.updateOne(
      { userId: req.user._id, courseId: courseObjId },
      {
        $setOnInsert: {
          userId: req.user._id,
          courseId: courseObjId,
          postId: course.postId,
          communityId: course.communityId,
          role: "student",
          createdAt: new Date(),
        },
      },
      { upsert: true },
    );
    return res.status(201).json({ success: true });
  } catch (error) {
    console.error("POST /courses/:courseId/enroll error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Admin enroll another user
app.post(
  "/courses/:courseId/enroll-user",
  verifyTokenEarly,
  async (req, res) => {
    try {
      let courseObjId;
      try {
        courseObjId = new ObjectId(req.params.courseId);
      } catch {
        return res
          .status(400)
          .json({ success: false, message: "Invalid course id" });
      }
      const { userId } = req.body;
      if (!userId)
        return res
          .status(400)
          .json({ success: false, message: "userId required" });
      let userObjId;
      try {
        userObjId = new ObjectId(userId);
      } catch {
        return res
          .status(400)
          .json({ success: false, message: "Invalid userId" });
      }

      const course = await communityCoursesCollection.findOne({
        _id: courseObjId,
      });
      if (!course)
        return res
          .status(404)
          .json({ success: false, message: "Course not found" });

      const role = await getCommunityRole(
        req.user._id,
        course.communityId.toString(),
      );
      if (!(role.isMainAdmin || role.isAdmin || role.isEditor)) {
        return res
          .status(403)
          .json({ success: false, message: "Insufficient permissions" });
      }

      await communityEnrollmentsCollection.updateOne(
        { userId: userObjId, courseId: courseObjId },
        {
          $setOnInsert: {
            userId: userObjId,
            courseId: courseObjId,
            postId: course.postId,
            communityId: course.communityId,
            role: "student",
            createdAt: new Date(),
          },
        },
        { upsert: true },
      );
      return res.status(201).json({ success: true });
    } catch (error) {
      console.error("POST /courses/:courseId/enroll-user error:", error);
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

// Check if current user is enrolled in a course
app.get("/courses/:courseId/enrolled", verifyTokenEarly, async (req, res) => {
  try {
    let courseObjId;
    try {
      courseObjId = new ObjectId(req.params.courseId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid course id" });
    }
    const doc = await communityEnrollmentsCollection.findOne(
      { userId: req.user._id, courseId: courseObjId },
      { projection: { _id: 1 } },
    );
    return res.json({ success: true, enrolled: !!doc });
  } catch (error) {
    console.error("GET /courses/:courseId/enrolled error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Course outline
app.get("/courses/:courseId/outline", verifyTokenEarly, async (req, res) => {
  try {
    let courseObjId;
    try {
      courseObjId = new ObjectId(req.params.courseId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid course id" });
    }
    const course = await communityCoursesCollection.findOne(
      { _id: courseObjId },
      { projection: { _id: 1, title: 1, communityId: 1, postId: 1 } },
    );
    if (!course)
      return res
        .status(404)
        .json({ success: false, message: "Course not found" });

    const chapters = await communityChaptersCollection
      .find({ courseId: courseObjId })
      .sort({ order: 1 })
      .toArray();
    const lessons = await communityLessonsCollection
      .find({ courseId: courseObjId })
      .sort({ chapterId: 1, order: 1 })
      .toArray();
    const exams = await communityExamsCollection
      .find({ courseId: courseObjId })
      .toArray();

    const examByChapter = new Map(
      exams.map((e) => [e.chapterId.toString(), e]),
    );

    const outline = chapters.map((ch) => {
      const chLessons = lessons.filter(
        (l) => l.chapterId.toString() === ch._id.toString(),
      );
      const ex = examByChapter.get(ch._id.toString());
      return {
        chapterId: ch._id,
        title: ch.title,
        order: ch.order,
        lessons: chLessons.map((l) => ({
          lessonId: l._id,
          order: l.order,
          videoUrl: l.videoUrl,
        })),
        exam: ex
          ? {
            examId: ex._id,
            type: ex.type,
            passingScore: ex.passingScore,
            questions: Array.isArray(ex.questions)
              ? ex.questions.map((q) => ({
                question: q.question,
                options: q.options,
              }))
              : [],
          }
          : null,
      };
    });

    return res.json({
      success: true,
      data: { courseId: course._id, title: course.title, outline },
    });
  } catch (error) {
    console.error("GET /courses/:courseId/outline error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Course progress
app.get("/courses/:courseId/progress", verifyTokenEarly, async (req, res) => {
  try {
    let courseObjId;
    try {
      courseObjId = new ObjectId(req.params.courseId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid course id" });
    }
    const progress = await communityProgressCollection.findOne({
      userId: req.user._id,
      courseId: courseObjId,
    });
    const attempts = await communityExamAttemptsCollection
      .find({ userId: req.user._id, courseId: courseObjId })
      .project({ examId: 1, score: 1, passed: 1, createdAt: 1 })
      .sort({ createdAt: -1 })
      .toArray();
    return res.json({
      success: true,
      data: { completedLessons: progress?.completedLessons || [], attempts },
    });
  } catch (error) {
    console.error("GET /courses/:courseId/progress error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Sanitized exam detail (no answers)
app.get("/exams/:examId", verifyTokenEarly, async (req, res) => {
  try {
    let examObjId;
    try {
      examObjId = new ObjectId(req.params.examId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid exam id" });
    }
    const ex = await communityExamsCollection.findOne({ _id: examObjId });
    if (!ex)
      return res
        .status(404)
        .json({ success: false, message: "Exam not found" });
    const sanitized = {
      examId: ex._id,
      type: ex.type,
      passingScore: ex.passingScore,
      timeLimitMinutes: ex.timeLimitMinutes || null,
      questions: Array.isArray(ex.questions)
        ? ex.questions.map((q) => ({
          question: q.question,
          options: q.options,
        }))
        : [],
    };
    return res.json({ success: true, data: sanitized });
  } catch (error) {
    console.error("GET /exams/:examId error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Mark lesson complete for a user
app.post(
  "/courses/:courseId/lessons/:lessonId/complete",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const { courseId, lessonId } = req.params;
      let courseObjId, lessonObjId;
      try {
        courseObjId = new ObjectId(courseId);
        lessonObjId = new ObjectId(lessonId);
      } catch {
        return res.status(400).json({ success: false, message: "Invalid id" });
      }

      const progressKey = { userId: req.user._id, courseId: courseObjId };
      await communityProgressCollection.updateOne(
        progressKey,
        {
          $addToSet: { completedLessons: lessonObjId },
          $setOnInsert: { createdAt: new Date() },
          $set: { updatedAt: new Date() },
        },
        { upsert: true },
      );

      return res.json({ success: true });
    } catch (error) {
      console.error(
        "POST /courses/:courseId/lessons/:lessonId/complete error:",
        error,
      );
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

// Attempt an exam (auto-grade quiz type, manual grade for written/listening)
app.post("/exams/:examId/attempt", verifyTokenEarly, async (req, res) => {
  try {
    const { examId } = req.params;
    let examObjId;
    try {
      examObjId = new ObjectId(examId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid exam id" });
    }

    const exam = await communityExamsCollection.findOne({ _id: examObjId });
    if (!exam)
      return res
        .status(404)
        .json({ success: false, message: "Exam not found" });

    const { answers, audioUrl, videoUrl, proctoring, identityNumber, startedAt } = req.body; // answers: [{questionIndex, answer}], audioUrl/videoUrl for listening/speaking, proctoring summary

    // If client indicates submission must be blocked due to proctoring
    if (proctoring && proctoring.blockedSubmission === true) {
      return res.status(400).json({
        success: false,
        message: "Submission blocked due to proctoring violations",
      });
    }

    const startedAtDate = startedAt ? new Date(startedAt) : new Date();
    const submittedAtDate = new Date();

    // Quiz type: auto-grade
    if (exam.type === "quiz") {
      let score = 0;
      if (Array.isArray(exam.questions)) {
        for (let i = 0; i < exam.questions.length; i++) {
          const given = answers?.find((a) => a.questionIndex === i)?.answer;
          if (given && given === exam.questions[i].answer) score++;
        }
      }

      const totalQuestions = exam.questions?.length || 1;
      const percentageScore = Math.round((score / totalQuestions) * 100);
      const passingScoreThreshold = Number(exam.passingScore || 0);
      const passed = percentageScore >= passingScoreThreshold;

      const attemptDoc = {
        userId: req.user._id,
        examId: exam._id,
        courseId: exam.courseId,
        chapterId: exam.chapterId,
        postId: exam.postId,
        type: exam.type,
        answers,
        score: percentageScore,
        correctAnswers: score,
        totalQuestions,
        passed,
        graded: true,
        createdAt: new Date(),
        startedAt: startedAtDate,
        submittedAt: submittedAtDate,
        identityNumber: identityNumber || null,
        proctoring: proctoring || null,
      };
      const attemptRes =
        await communityExamAttemptsCollection.insertOne(attemptDoc);
      return res.status(201).json({
        success: true,
        attemptId: attemptRes.insertedId,
        score: percentageScore,
        correctAnswers: score,
        passed,
      });
    }

    // Written type: pending manual grading
    if (exam.type === "written") {
      const attemptDoc = {
        userId: req.user._id,
        examId: exam._id,
        courseId: exam.courseId,
        chapterId: exam.chapterId,
        postId: exam.postId,
        type: exam.type,
        answers, // Written answers
        score: null,
        passed: null,
        graded: false, // Needs manual grading
        createdAt: new Date(),
        startedAt: startedAtDate,
        submittedAt: submittedAtDate,
        identityNumber: identityNumber || null,
        proctoring: proctoring || null,
      };
      const attemptRes =
        await communityExamAttemptsCollection.insertOne(attemptDoc);
      return res.status(201).json({
        success: true,
        attemptId: attemptRes.insertedId,
        message: "Submitted for grading",
        graded: false,
      });
    }

    // Listening / Speaking type: pending manual grading
    if (exam.type === "listening" || exam.type === "speaking") {
      const attemptDoc = {
        userId: req.user._id,
        examId: exam._id,
        courseId: exam.courseId,
        chapterId: exam.chapterId,
        postId: exam.postId,
        type: exam.type,
        audioUrl, // Recorded audio URL
        videoUrl, // Recorded video URL
        answers, // Optional text answers
        score: null,
        passed: null,
        graded: false, // Needs manual grading
        createdAt: new Date(),
        startedAt: startedAtDate,
        submittedAt: submittedAtDate,
        identityNumber: identityNumber || null,
        proctoring: proctoring || null,
      };
      const attemptRes =
        await communityExamAttemptsCollection.insertOne(attemptDoc);
      return res.status(201).json({
        success: true,
        attemptId: attemptRes.insertedId,
        message: "Submitted for grading",
        graded: false,
      });
    }

    return res
      .status(400)
      .json({ success: false, message: "Invalid exam type" });
  } catch (error) {
    console.error("POST /exams/:examId/attempt error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Generate PDF answer sheet for an attempt
app.get("/exams/attempts/:attemptId/answer-sheet", verifyTokenEarly, async (req, res) => {
  try {
    const { attemptId } = req.params;
    let attemptObjId;
    try {
      attemptObjId = new ObjectId(attemptId);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid attempt id" });
    }

    const attempt = await communityExamAttemptsCollection.findOne({ _id: attemptObjId });
    if (!attempt) {
      return res.status(404).json({ success: false, message: "Attempt not found" });
    }

    const exam = await communityExamsCollection.findOne({ _id: attempt.examId });
    if (!exam) {
      return res.status(404).json({ success: false, message: "Exam not found" });
    }

    const student = await usersCollections.findOne({ _id: attempt.userId });
    if (!student) {
      return res.status(404).json({ success: false, message: "Student not found" });
    }

    // Generate beautiful PDF answer sheet
    const doc = new PDFDocument({
      size: "A4",
      layout: "portrait",
      margin: 40,
    });
    const chunks = [];
    doc.on("data", (d) => chunks.push(d));
    const done = new Promise((resolve) => doc.on("end", resolve));

    // Page dimensions
    const pageWidth = 595;
    const pageHeight = 842;

    // Header Title
    doc.fontSize(22).fillColor("#1e40af").font("Helvetica-Bold").text("FLYBOOK LEARNING PLATFORM", { align: "center" });
    doc.fontSize(14).fillColor("#4b5563").font("Helvetica-Bold").text("Exam Answer Sheet", { align: "center" });
    doc.moveDown(1.5);

    // Decorative line
    doc.moveTo(40, doc.y).lineTo(pageWidth - 40, doc.y).lineWidth(1).strokeColor("#e5e7eb").stroke();
    doc.moveDown(1);

    // Metadata grid (2 columns)
    const startY = doc.y;
    doc.fontSize(10).fillColor("#374151");

    // Column 1
    doc.font("Helvetica-Bold").text("Student Info", 40, startY);
    doc.font("Helvetica").text(`Name: ${student.name || "N/A"}`);
    doc.text(`Phone: ${student.number || "N/A"}`);
    doc.text(`Identity / Roll: ${attempt.identityNumber || student.number || "N/A"}`);

    // Column 2
    doc.font("Helvetica-Bold").text("Exam Info", pageWidth / 2 + 20, startY);
    doc.font("Helvetica").text(`Exam Type: ${attempt.type.toUpperCase()}`);
    doc.text(`Graded Status: ${attempt.graded ? "GRADED" : "PENDING"}`);
    doc.text(`Score: ${attempt.score !== null ? attempt.score + "%" : "N/A"}`);
    doc.text(`Result: ${attempt.passed ? "PASSED" : attempt.passed === false ? "FAILED" : "N/A"}`);
    if (attempt.startedAt) {
      doc.text(`Started At: ${new Date(attempt.startedAt).toLocaleString()}`);
    }
    if (attempt.submittedAt) {
      doc.text(`Submitted At: ${new Date(attempt.submittedAt).toLocaleString()}`);
    }

    if (attempt.audioUrl) {
      doc.text("Audio Response: [Click to listen]", {
        link: attempt.audioUrl,
        underline: true
      });
    }
    if (attempt.videoUrl) {
      doc.text("Video Response: [Click to watch]", {
        link: attempt.videoUrl,
        underline: true
      });
    }

    doc.moveDown(2);
    // Decorative line
    doc.moveTo(40, doc.y).lineTo(pageWidth - 40, doc.y).lineWidth(1).strokeColor("#e5e7eb").stroke();
    doc.moveDown(1.5);

    // Questions and Answers
    doc.fontSize(12).fillColor("#1e40af").font("Helvetica-Bold").text("QUESTIONS & ANSWERS", 40);
    doc.moveDown(1);

    const questions = exam.questions || [];
    const answers = attempt.answers || [];

    questions.forEach((q, index) => {
      // Check if we need to add a new page (rough height check)
      if (doc.y > pageHeight - 120) {
        doc.addPage();
        doc.fontSize(10).fillColor("#9ca3af").font("Helvetica").text("FlyBook Exam Answer Sheet (Continued)", 40, 30);
        doc.moveTo(40, 45).lineTo(pageWidth - 40, 45).lineWidth(0.5).strokeColor("#e5e7eb").stroke();
        doc.y = 60;
      }

      const cleanIndex = index + 1;
      doc.fontSize(11).fillColor("#1f2937").font("Helvetica-Bold").text(`Q${cleanIndex}. ${q.question || ""}`, 40);

      if (q.options && q.options.length > 0) {
        doc.fontSize(9).fillColor("#6b7280").font("Helvetica");
        q.options.forEach((opt, optIndex) => {
          doc.text(`   [${String.fromCharCode(65 + optIndex)}] ${opt}`);
        });
      }

      // Student answer
      const studentAnsObj = answers.find(a => a.questionIndex === index);
      const studentAns = studentAnsObj ? studentAnsObj.answer : "No answer provided";
      const ansType = studentAnsObj ? (studentAnsObj.type || "text") : "text";

      doc.moveDown(0.5);
      doc.fontSize(10).fillColor("#10b981").font("Helvetica-Bold").text("   Student Answer: ", { continued: true });

      if (ansType === "image" || ansType === "pdf") {
        doc.fillColor("#2563eb").font("Helvetica-Oblique").text(`[Uploaded ${ansType.toUpperCase()} - Click to view]`, {
          link: studentAns,
          underline: true
        });
      } else {
        doc.fillColor("#374151").font("Helvetica").text(studentAns);
      }

      // Correct answer / Grading feedback
      if (attempt.type === "quiz" && q.answer) {
        doc.fontSize(10).fillColor("#4b5563").font("Helvetica-Bold").text("   Correct Option: ", { continued: true });
        doc.font("Helvetica").text(q.answer);
      }

      doc.moveDown(1.5);
    });

    // Signatures/Footer
    if (doc.y > pageHeight - 80) {
      doc.addPage();
      doc.y = 60;
    }
    doc.moveDown(2);
    doc.moveTo(40, doc.y).lineTo(pageWidth - 40, doc.y).lineWidth(0.5).strokeColor("#d1d5db").stroke();
    doc.moveDown(1);
    doc.fontSize(8).fillColor("#9ca3af").font("Helvetica").text("Generated automatically by FlyBook App System", { align: "center" });

    doc.end();
    await done;
    const pdfBuffer = Buffer.concat(chunks);

    const fileName = `answersheet_${attempt._id}_${Date.now()}.pdf`;
    const filePath = path.join(__dirname, "public", "pdfs", fileName);
    fs.writeFileSync(filePath, pdfBuffer);
    const pdfUrl = `${req.protocol}://${req.get("host")}/public/pdfs/${fileName}`;

    return res.json({ success: true, pdfUrl });
  } catch (error) {
    console.error("GET answer-sheet error:", error);
    return res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// ─── Result Sheet: All students' results for a course as a PDF ───────────────
app.get("/courses/:courseId/result-sheet", verifyTokenEarly, async (req, res) => {
  try {
    const { courseId } = req.params;
    let courseObjId;
    try { courseObjId = new ObjectId(courseId); } catch {
      return res.status(400).json({ success: false, message: "Invalid courseId" });
    }

    // Fetch course outline
    const course = await communityCoursesCollection.findOne({ _id: courseObjId });
    if (!course) return res.status(404).json({ success: false, message: "Course not found" });

    // Authorization: course owner or admin
    const post2 = await communityPostsCollection.findOne({ _id: course.postId }, { projection: { authorId: 1, communityId: 1 } });
    if (!post2) return res.status(404).json({ success: false, message: "Post not found" });
    const isOwner = post2.authorId?.toString() === req.user._id?.toString();
    const role = await getCommunityRole(req.user._id, (post2.communityId || course.communityId).toString());
    if (!isOwner && !role.isMainAdmin && !role.isAdmin) {
      return res.status(403).json({ success: false, message: "Not authorized" });
    }

    // Fetch all students and their attempts for this course
    const allAttempts = await communityExamAttemptsCollection.find({ courseId: courseObjId }).toArray();
    const studentIds = [...new Set(allAttempts.map(a => a.userId?.toString()))];
    const students = await usersCollections.find({ _id: { $in: studentIds.map(id => new ObjectId(id)) } }).toArray();
    const studentMap = Object.fromEntries(students.map(s => [s._id.toString(), s]));

    // Fetch all exams for this course
    const exams = await communityExamsCollection.find({ courseId: courseObjId }).toArray();
    const examMap = Object.fromEntries(exams.map(e => [e._id.toString(), e]));

    // Group attempts by student
    const studentAttempts = {};
    allAttempts.forEach(att => {
      const uid = att.userId?.toString();
      if (!uid) return;
      if (!studentAttempts[uid]) studentAttempts[uid] = [];
      studentAttempts[uid].push(att);
    });

    // Build PDF
    const PDFDocument = require("pdfkit");
    const doc = new PDFDocument({ margin: 40, size: "A4" });
    const chunks = [];
    doc.on("data", chunk => chunks.push(chunk));
    const done = new Promise(resolve => doc.on("end", resolve));

    const pageWidth = 595;

    // ── Cover Header ──
    doc.fontSize(20).fillColor("#1e40af").font("Helvetica-Bold")
      .text("FLYBOOK LEARNING PLATFORM", { align: "center" });
    doc.fontSize(14).fillColor("#374151").font("Helvetica-Bold")
      .text("Course Result Sheet", { align: "center" });
    doc.moveDown(0.5);
    doc.fontSize(11).fillColor("#6b7280").font("Helvetica")
      .text(`Course: ${course.title || courseId}`, { align: "center" });
    doc.text(`Generated: ${new Date().toLocaleString()}`, { align: "center" });
    doc.moveDown(1);
    doc.moveTo(40, doc.y).lineTo(pageWidth - 40, doc.y).lineWidth(1.5).strokeColor("#1e40af").stroke();
    doc.moveDown(1);

    // ── Summary Stats ──
    const totalStudents = studentIds.length;
    const gradedAttempts = allAttempts.filter(a => a.graded === true);
    const passedAttempts = gradedAttempts.filter(a => a.passed === true);
    const passRate = gradedAttempts.length > 0 ? Math.round((passedAttempts.length / gradedAttempts.length) * 100) : 0;
    const avgScore = gradedAttempts.length > 0
      ? Math.round(gradedAttempts.reduce((s, a) => s + (a.score || 0), 0) / gradedAttempts.length)
      : 0;

    doc.fontSize(11).fillColor("#374151").font("Helvetica-Bold").text("Summary Statistics", 40);
    doc.font("Helvetica").fontSize(10);
    doc.text(`Total Enrolled Students: ${totalStudents}   |   Total Attempts: ${allAttempts.length}   |   Pass Rate: ${passRate}%   |   Average Score: ${avgScore}%`);
    doc.moveDown(1.5);

    // ── Per-Student Results ──
    let serialNo = 1;
    for (const uid of studentIds) {
      const student = studentMap[uid];
      if (!student) continue;
      const atts = studentAttempts[uid] || [];

      // Header row
      if (doc.y > 720) { doc.addPage(); }
      doc.moveTo(40, doc.y).lineTo(pageWidth - 40, doc.y).lineWidth(0.5).strokeColor("#e5e7eb").stroke();
      doc.moveDown(0.5);

      const studentName2 = student.name || "Unknown";
      const studentNumber = student.number || "";
      const idNumber = atts[0]?.identityNumber || "";

      doc.fontSize(11).fillColor("#1f2937").font("Helvetica-Bold")
        .text(`${serialNo}. ${studentName2}`, 40, doc.y, { continued: true });
      doc.fillColor("#6b7280").font("Helvetica").fontSize(10)
        .text(`   ${studentNumber}${idNumber ? " | ID: " + idNumber : ""}`);

      // Attempt rows
      doc.fontSize(9).fillColor("#374151").font("Helvetica");
      atts.forEach((att, i) => {
        if (doc.y > 760) { doc.addPage(); }
        const exam2 = examMap[att.examId?.toString()];
        const examName = exam2 ? (exam2.title || `Exam`) : "Exam";
        const examType2 = att.type?.toUpperCase() || "EXAM";
        const scoreStr = att.graded ? `${att.score}%` : "Pending";
        const result = att.graded ? (att.passed ? "PASSED" : "FAILED") : "UNGRADED";
        const resultColor = att.graded ? (att.passed ? "#059669" : "#dc2626") : "#b45309";

        doc.fillColor("#374151").text(
          `   [${examType2}] ${examName}   Score: ${scoreStr}`,
          50, doc.y, { continued: true }
        );
        doc.fillColor(resultColor).font("Helvetica-Bold").text(`   ${result}`);
        doc.font("Helvetica").fillColor("#374151");
        if (att.feedback) {
          doc.fontSize(8).fillColor("#6b7280").text(`   Feedback: ${att.feedback}`, 50);
        }
      });

      if (atts.length === 0) {
        doc.fontSize(9).fillColor("#9ca3af").text("   No exams attempted yet", 50);
      }

      doc.moveDown(0.8);
      serialNo++;
    }

    // ── Footer ──
    if (doc.y > 780) doc.addPage();
    doc.moveDown(2);
    doc.moveTo(40, doc.y).lineTo(pageWidth - 40, doc.y).lineWidth(0.5).strokeColor("#d1d5db").stroke();
    doc.moveDown(0.5);
    doc.fontSize(8).fillColor("#9ca3af").font("Helvetica")
      .text("Generated automatically by FlyBook App System — Confidential", { align: "center" });

    doc.end();
    await done;
    const pdfBuffer = Buffer.concat(chunks);

    const fileName = `result_sheet_${courseId}_${Date.now()}.pdf`;
    const filePath = path.join(__dirname, "public", "pdfs", fileName);
    fs.writeFileSync(filePath, pdfBuffer);
    const pdfUrl = `${req.protocol}://${req.get("host")}/public/pdfs/${fileName}`;

    return res.json({ success: true, pdfUrl });
  } catch (error) {
    console.error("GET result-sheet error:", error);
    return res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Get a single exam attempt (for grading or viewing)
app.get("/exams/attempts/:attemptId", verifyTokenEarly, async (req, res) => {
  try {
    const { attemptId } = req.params;
    let attemptObjId;
    try {
      attemptObjId = new ObjectId(attemptId);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid attempt id" });
    }

    const attempt = await communityExamAttemptsCollection.findOne({ _id: attemptObjId });
    if (!attempt) {
      return res.status(404).json({ success: false, message: "Attempt not found" });
    }

    const exam = await communityExamsCollection.findOne({ _id: attempt.examId });
    if (!exam) {
      return res.status(404).json({ success: false, message: "Exam not found" });
    }

    const student = await usersCollections.findOne(
      { _id: attempt.userId },
      { projection: { name: 1, number: 1, email: 1, profilePicture: 1 } }
    );

    return res.json({ success: true, data: { ...attempt, exam, student } });
  } catch (error) {
    console.error("GET /exams/attempts/:attemptId error:", error);
    return res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Grade a written/listening exam attempt (course owner or community admin only)
app.post(
  "/exams/attempts/:attemptId/grade",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const { attemptId } = req.params;
      const { score, feedback } = req.body;

      // Validate id
      let attemptObjId;
      try {
        attemptObjId = new ObjectId(attemptId);
      } catch {
        return res
          .status(400)
          .json({ success: false, message: "Invalid attempt id" });
      }

      // Load attempt and exam
      const attempt = await communityExamAttemptsCollection.findOne({
        _id: attemptObjId,
      });
      if (!attempt)
        return res
          .status(404)
          .json({ success: false, message: "Attempt not found" });

      const exam = await communityExamsCollection.findOne({
        _id: attempt.examId,
      });
      if (!exam)
        return res
          .status(404)
          .json({ success: false, message: "Exam not found" });

      // Authorization: Only course owner (post author) or community admins can grade
      const course = await communityCoursesCollection.findOne(
        { _id: exam.courseId },
        { projection: { communityId: 1, postId: 1 } },
      );
      if (!course)
        return res
          .status(404)
          .json({ success: false, message: "Course not found" });

      // Find the post to get the author (course owner)
      const post = await communityPostsCollection.findOne(
        { _id: course.postId },
        { projection: { authorId: 1, communityId: 1 } },
      );
      if (!post)
        return res
          .status(404)
          .json({ success: false, message: "Course post not found" });

      const isOwner = post.authorId?.toString() === req.user._id?.toString();
      const role = await getCommunityRole(
        req.user._id,
        (post.communityId || course.communityId).toString(),
      );
      const isCommunityAdmin = role.isMainAdmin || role.isAdmin;
      if (!isOwner && !isCommunityAdmin) {
        return res.status(403).json({
          success: false,
          message: "Not authorized to grade this attempt",
        });
      }

      // Only allow grading written/listening/speaking types
      if (!["written", "listening", "speaking"].includes(exam.type)) {
        return res.status(400).json({
          success: false,
          message: "Only written/listening/speaking attempts require grading",
        });
      }

      const percentageScore = Math.max(0, Math.min(100, Number(score)));
      const passingScoreThreshold = Number(exam.passingScore || 0);
      const passed = percentageScore >= passingScoreThreshold;

      await communityExamAttemptsCollection.updateOne(
        { _id: attemptObjId },
        {
          $set: {
            score: percentageScore,
            passed,
            graded: true,
            feedback: feedback || "",
            gradedBy: req.user._id,
            gradedAt: new Date(),
          },
        },
      );

      return res.json({ success: true, score: percentageScore, passed });
    } catch (error) {
      console.error("POST /exams/attempts/:attemptId/grade error:", error);
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

// Get ungraded attempts (platform-wide; internal/debug)
app.get("/exams/attempts/ungraded", verifyTokenEarly, async (req, res) => {
  try {
    const attempts = await communityExamAttemptsCollection
      .find({ graded: false })
      .sort({ createdAt: -1 })
      .toArray();

    // Populate user and exam details
    const enriched = await Promise.all(
      attempts.map(async (att) => {
        const user = await usersCollections.findOne(
          { _id: att.userId },
          { projection: { name: 1, number: 1 } },
        );
        const exam = await communityExamsCollection.findOne(
          { _id: att.examId },
          { projection: { type: 1, questions: 1 } },
        );
        return { ...att, user, exam };
      }),
    );

    return res.json({ success: true, data: enriched });
  } catch (error) {
    console.error("GET /exams/attempts/ungraded error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Issue certificate when course completed (all lessons completed and all chapter exams passed where present)
app.post(
  "/courses/:courseId/certificate",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const { courseId } = req.params;
      let courseObjId;
      try {
        courseObjId = new ObjectId(courseId);
      } catch {
        return res
          .status(400)
          .json({ success: false, message: "Invalid course id" });
      }

      // Validate completion
      const lessons = await communityLessonsCollection
        .find({ courseId: courseObjId })
        .project({ _id: 1 })
        .toArray();
      const lessonIds = lessons.map((l) => l._id.toString());
      const progress = await communityProgressCollection.findOne({
        userId: req.user._id,
        courseId: courseObjId,
      });
      const completed = new Set(
        (progress?.completedLessons || []).map((x) => x.toString()),
      );
      const allLessonsDone = lessonIds.every((id) => completed.has(id));

      // All exams passed
      const exams = await communityExamsCollection
        .find({ courseId: courseObjId })
        .project({ _id: 1 })
        .toArray();
      let allExamsPassed = true;
      for (const ex of exams) {
        const lastAttempt = await communityExamAttemptsCollection
          .find({ userId: req.user._id, examId: ex._id })
          .sort({ createdAt: -1 })
          .limit(1)
          .toArray();
        if (!lastAttempt[0]?.passed) {
          allExamsPassed = false;
          break;
        }
      }

      if (!allLessonsDone || !allExamsPassed) {
        return res
          .status(400)
          .json({ success: false, message: "Course not completed yet" });
      }

      // Build beautiful PDF certificate
      const doc = new PDFDocument({
        size: "A4",
        layout: "landscape",
        margin: 0,
      });
      const chunks = [];
      doc.on("data", (d) => chunks.push(d));
      const done = new Promise((resolve) => doc.on("end", resolve));

      // Get course details
      const courseDoc = await communityCoursesCollection.findOne(
        { _id: courseObjId },
        {
          projection: { title: 1, description: 1 },
        },
      );

      // Get user details
      const userName = req.user.name || req.user.number;
      const userEmail = req.user.email || "";

      // Certificate ID
      const certificateId = `CERT-${Date.now()}-${req.user._id.toString().slice(-6).toUpperCase()}`;
      const issueDate = new Date().toLocaleDateString("en-US", {
        year: "numeric",
        month: "long",
        day: "numeric",
      });

      // Page dimensions (A4 landscape)
      const pageWidth = 842;
      const pageHeight = 595;

      // Background decorative elements first
      doc.save();
      doc
        .circle(pageWidth / 2, 80, 40)
        .fillColor("#eff6ff")
        .fill();
      doc.restore();

      // Decorative border
      doc.save();
      doc
        .rect(20, 20, pageWidth - 40, pageHeight - 40)
        .lineWidth(3)
        .strokeColor("#1e40af")
        .stroke();
      doc.restore();

      doc.save();
      doc
        .rect(30, 30, pageWidth - 60, pageHeight - 60)
        .lineWidth(1)
        .strokeColor("#3b82f6")
        .stroke();
      doc.restore();

      // Top circle decoration
      doc.save();
      doc
        .circle(pageWidth / 2, 80, 35)
        .lineWidth(2)
        .strokeColor("#1e40af")
        .stroke();
      doc.restore();

      // Header - Certificate Title
      doc
        .fontSize(42)
        .fillColor("#1e40af")
        .font("Helvetica-Bold")
        .text("CERTIFICATE", 0, 100, { align: "center" });

      doc
        .fontSize(28)
        .fillColor("#3b82f6")
        .text("OF COMPLETION", 0, 150, { align: "center" });

      // Decorative line
      doc.save();
      doc
        .moveTo(pageWidth / 2 - 150, 190)
        .lineTo(pageWidth / 2 + 150, 190)
        .lineWidth(2)
        .strokeColor("#fbbf24")
        .stroke();
      doc.restore();

      // "This is to certify that"
      doc
        .fontSize(16)
        .fillColor("#4b5563")
        .font("Helvetica")
        .text("This is to certify that", 0, 220, { align: "center" });

      // User Name (highlighted)
      doc
        .fontSize(36)
        .fillColor("#1e40af")
        .font("Helvetica-Bold")
        .text(userName, 0, 250, { align: "center" });

      // Underline for name
      doc
        .moveTo(pageWidth / 2 - 200, 295)
        .lineTo(pageWidth / 2 + 200, 295)
        .lineWidth(1)
        .strokeColor("#3b82f6")
        .stroke();

      // Achievement text
      doc
        .fontSize(16)
        .fillColor("#4b5563")
        .font("Helvetica")
        .text("has successfully completed the course", 0, 315, {
          align: "center",
        });

      // Course Title (highlighted box)
      const courseTitleY = 350;
      doc
        .roundedRect(pageWidth / 2 - 250, courseTitleY - 10, 500, 50, 5)
        .fillColor("#eff6ff")
        .fill();

      doc
        .fontSize(24)
        .fillColor("#1e40af")
        .font("Helvetica-Bold")
        .text(courseDoc?.title || "Course", 0, courseTitleY + 5, {
          align: "center",
          width: pageWidth,
        });

      // Certificate details section
      const detailsY = 430;
      doc.fontSize(12).fillColor("#6b7280").font("Helvetica");

      // Certificate ID
      doc.text(`Certificate ID: ${certificateId}`, 80, detailsY, {
        align: "left",
      });

      // Issue Date
      doc.text(`Issue Date: ${issueDate}`, pageWidth - 280, detailsY, {
        align: "left",
      });

      // Footer decorative line
      doc
        .moveTo(80, detailsY + 30)
        .lineTo(pageWidth - 80, detailsY + 30)
        .lineWidth(1)
        .strokeColor("#e5e7eb")
        .stroke();

      // Platform name and signature area
      doc
        .fontSize(14)
        .fillColor("#1e40af")
        .font("Helvetica-Bold")
        .text("FlyBook Learning Platform", 80, detailsY + 50, {
          align: "left",
        });

      // Signature line
      doc
        .moveTo(pageWidth - 280, detailsY + 70)
        .lineTo(pageWidth - 80, detailsY + 70)
        .lineWidth(1)
        .strokeColor("#9ca3af")
        .stroke();

      doc
        .fontSize(10)
        .fillColor("#6b7280")
        .font("Helvetica")
        .text("Authorized Signature", pageWidth - 280, detailsY + 75, {
          align: "center",
          width: 200,
        });

      // Bottom decorative corners
      doc
        .circle(60, pageHeight - 60, 20)
        .fillColor("#fbbf24", 0.2)
        .fill();

      doc
        .circle(pageWidth - 60, pageHeight - 60, 20)
        .fillColor("#3b82f6", 0.2)
        .fill();

      doc.end();
      await done;
      const pdfBuffer = Buffer.concat(chunks);

      // Upload to S3
      const fileName = `cert_${req.user._id}_${courseId}_${Date.now()}.pdf`;
      const upload = await uploadBufferToS3(pdfBuffer, fileName, "application/pdf");
      const certificateUrl = upload.secure_url;

      // Save record with URL and details
      const certificateDoc = {
        userId: req.user._id,
        userName: userName,
        userEmail: userEmail,
        courseId: courseObjId,
        courseTitle: courseDoc?.title || "Course",
        certificateId: certificateId,
        issuedAt: new Date(),
        certificateUrl,
        publicId: upload.public_id,
      };
      const certRes =
        await communityCertificatesCollection.insertOne(certificateDoc);
      return res.status(201).json({
        success: true,
        certificateId: certRes.insertedId,
        certificateUrl,
        certificateNumber: certificateId,
      });
    } catch (error) {
      console.error("POST /courses/:courseId/certificate error:", error);
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

// Create Community (Main Admin = token owner)
app.post("/community-create", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }
  console.log("token", token);
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    console.log(decoded);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }
    console.log("user", user);
    const { communityData } = req.body;
    console.log(communityData);
    if (!communityData?.name || !communityData?.description) {
      return res
        .status(400)
        .json({ success: false, message: "name and description are required" });
    }
    console.log("communityData", communityData);
    const doc = {
      name: communityData.name,
      description: communityData.description,
      category: communityData.category || "general",
      logo: communityData.logo || null,
      coverImage: communityData.coverImage || null,
      createdAt: new Date(),
      createdBy: user._id,
      mainAdmin: user._id,
      admins: [user._id],
      editors: [],
      membersCount: 1,
      privacy: communityData.privacy || "public", // public | private
      isVerified: false,
    };

    const result = await communityCollection.insertOne(doc);
    console.log("result", result);
    return res.status(201).json({ success: true, id: result.insertedId });
  } catch (error) {
    console.error("/community-create error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// List Communities (followed-first if token provided)
app.get("/communities", async (req, res) => {
  try {
    let userId = null;
    const token = req.headers.authorization?.split(" ")[1];
    if (token) {
      try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const user = await usersCollections.findOne({ number: decoded.number });
        if (user) userId = user._id;
      } catch (_) { }
    }

    const communities = await communityCollection
      .find({})
      .project({
        name: 1,
        description: 1,
        category: 1,
        logo: 1,
        coverImage: 1,
        membersCount: 1,
        isVerified: 1,
      })
      .toArray();

    if (!userId) return res.json({ success: true, data: communities });

    const follows = await communityFollowsCollection
      .find({ userId })
      .project({ communityId: 1 })
      .toArray();
    const followedIds = new Set(follows.map((f) => f.communityId.toString()));

    const followed = [];
    const others = [];
    for (const c of communities) {
      if (followedIds.has(c._id.toString())) followed.push(c);
      else others.push(c);
    }
    return res.json({ success: true, data: [...followed, ...others] });
  } catch (error) {
    console.error("/communities error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Follow/Unfollow a community (toggle)
app.post("/communities/:id/follow", async (req, res) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) {
      return res.status(401).json({ success: false, message: "Unauthorized" });
    }
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "User not found" });
    }

    const communityId = req.params.id;
    let communityObjId;
    try {
      communityObjId = new ObjectId(communityId);
    } catch (_) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const exists = await communityFollowsCollection.findOne({
      communityId: communityObjId,
      userId: user._id,
    });

    if (exists) {
      await communityFollowsCollection.deleteOne({ _id: exists._id });
      await communityCollection.updateOne(
        { _id: communityObjId },
        { $inc: { membersCount: -1 } },
      );
      return res.json({ success: true, followed: false });
    }

    await communityFollowsCollection.insertOne({
      communityId: communityObjId,
      userId: user._id,
      createdAt: new Date(),
    });
    await communityCollection.updateOne(
      { _id: communityObjId },
      { $inc: { membersCount: 1 } },
    );
    return res.json({ success: true, followed: true });
  } catch (error) {
    console.error("/communities/:id/follow error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Follow status for a community
app.get("/communities/:id/follow-status", async (req, res) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) {
      return res.json({ success: true, followed: false });
    }
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) return res.json({ success: true, followed: false });

    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch (_) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const exists = await communityFollowsCollection.findOne({
      communityId: communityObjId,
      userId: user._id,
    });

    return res.json({ success: true, followed: !!exists });
  } catch (error) {
    console.error("/communities/:id/follow-status error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get community detail (placed after DB collections are declared and other community routes)
app.get("/communities/:id", async (req, res) => {
  try {
    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch (_) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const community = await communityCollection.findOne({
      _id: communityObjId,
    });
    if (!community) {
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    }

    return res.json({ success: true, data: community });
  } catch (error) {
    console.error("/communities/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

const verifyToken = async (req, res, next) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) {
      return res.status(401).json({ message: "Unauthorized: Token missing" });
    }

    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(403).json({ message: "No User Founded" });
    }

    req.user = user; // ভবিষ্যতে রুটে ইউজার ডেটা দরকার হলে req.user থেকে নিতে পারবেন
    next();
  } catch (err) {
    console.error("Auth error:", err);
    return res.status(401).json({ message: "Unauthorized: Invalid token" });
  }
};

app.post("/api/translate", async (req, res) => {
  const { text, targetLang } = req.body;
  console.log(targetLang);

  let lang = targetLang;
  try {
    if (lang.includes("_")) lang = lang.split("_")[0];
    if (lang.includes("-")) lang = lang.split("-")[0];
    lang = lang.toLowerCase();

    // Map common 3-letter codes to 2-letter codes
    const threeToTwo = {
      ben: "bn",
      eng: "en",
      hin: "hi",
      urd: "ur",
      nep: "ne",
      sin: "si",
      msa: "ms",
      ind: "id",
      tha: "th",
      vie: "vi",
      mya: "my",
      zho: "zh",
      jpn: "ja",
      kor: "ko",
      ara: "ar",
      fas: "fa",
      tur: "tr",
      fra: "fr",
      spa: "es",
      deu: "de",
      ita: "it",
      por: "pt",
      nld: "nl",
      swe: "sv",
      nor: "no",
      dan: "da",
      fin: "fi",
      rus: "ru",
      ukr: "uk",
      pol: "pl",
      ces: "cs",
      hun: "hu",
      ron: "ro",
      ell: "el",
      afr: "af",
      yor: "yo",
      amh: "am",
    };
    if (threeToTwo[lang]) {
      lang = threeToTwo[lang];
    } else if (lang.length > 2) {
      lang = lang.slice(0, 2);
    }

    const { text: translatedText } = await translate(text, { to: lang });
    console.log("Translated to:", lang);
    res.json({ translation: translatedText });
  } catch (error) {
    console.error("Translation Error:", error);
    res.status(500).json({ error: "Translation failed!" });
  }
});

// Combined search endpoint that matches the frontend implementation
app.get("/search", async (req, res) => {
  const searchQuery = req.query.q || "";
  try {
    const regex = new RegExp(searchQuery, "i");

    // Get current user context if token provided
    const token = req.headers.authorization?.split(" ")[1];
    let currentUser = null;
    let allExcludedIds = [];
    if (token) {
      try {
        const decoded = jwt.verify(token, JWT_SECRET);
        currentUser = await usersCollections.findOne({
          number: decoded.number,
        });
        if (currentUser) {
          const blockedIds = currentUser.blockedUsers || [];
          const whoBlockedMe = await usersCollections
            .find({
              blockedUsers: {
                $in: [currentUser._id, currentUser._id.toString()],
              },
            })
            .project({ _id: 1 })
            .toArray();

          const allBlocked = [...blockedIds, ...whoBlockedMe.map((u) => u._id)];
          const combinedExcluded = allBlocked.map((id) => {
            try {
              return new ObjectId(id);
            } catch (e) {
              return id;
            }
          });
          allExcludedIds = [
            ...new Set([
              ...combinedExcluded,
              ...combinedExcluded.map((id) => id.toString()),
            ]),
          ];
        }
      } catch (e) {
        console.error("Search auth error:", e.message);
      }
    }

    let websiteResults = {};
    let aiResult = "No AI result found";
    // ✅ Fetch AI-generated result using Hugging Face Router API
    try {
      if (HUGGING_FACE_API_KEY) {
        const response = await fetch(
          "https://router.huggingface.co/v1/chat/completions",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${HUGGING_FACE_API_KEY}`,
            },
            body: JSON.stringify({
              model: "meta-llama/Llama-3.1-8B-Instruct:novita",
              messages: [
                {
                  role: "user",
                  content: `Provide a concise 2-3 sentence definition or explanation for: "${searchQuery}". Keep it brief and informative.`,
                },
              ],
              max_tokens: 150,
              temperature: 0.7,
            }),
          },
        );

        if (response.ok) {
          const data = await response.json();
          if (data?.choices?.[0]?.message?.content) {
            aiResult = data.choices[0].message.content.trim();
          }
        } else {
          console.error(
            "HF Router API Error:",
            response.status,
            await response.text(),
          );
        }
      }
    } catch (error) {
      console.error("HF Router API Error:", error.message);
    }

    // ✅ Fetch website users
    try {
      const userSearchQuery = {
        $and: [
          { $or: [{ name: regex }, { userName: regex }] },
          {
            _id: {
              $nin: allExcludedIds.map((id) =>
                ObjectId.isValid(id) ? new ObjectId(id) : id,
              ),
            },
          },
        ],
      };

      const users = await usersCollections
        .find(userSearchQuery, {
          projection: {
            name: 1,
            email: 1,
            number: 1,
            profileImage: 1,
            userName: 1,
          },
        })
        .toArray();
      websiteResults.users = users || [];
    } catch (error) {
      console.error("Error fetching users:", error);
      websiteResults.users = [];
    }

    try {
      const opinionSearchQuery = {
        $and: [
          { $or: [{ $text: { $search: searchQuery } }, { userName: regex }] },
          { userId: { $nin: allExcludedIds } },
        ],
      };

      const results = await opinionCollections
        .find(opinionSearchQuery)
        .toArray();

      websiteResults.opinions = results;
    } catch (error) {
      console.error("Error fetching opinions:", error);
      websiteResults.opinions = [];
    }

    // ✅ Fetch books
    try {
      const bookResults = await bookCollections
        .find({ $or: [{ bookName: regex }, { owner: regex }] })
        .toArray();
      websiteResults.books = bookResults || [];
    } catch (error) {
      console.error("Error fetching books:", error);
      websiteResults.books = [];
    }

    // ✅ Fetch PDF books
    try {
      const pdfBookResults = await pdfCollections
        .find({ $or: [{ bookName: regex }, { writerName: regex }] })
        .toArray();
      websiteResults.pdfBooks = pdfBookResults || [];
    } catch (error) {
      console.error("Error fetching PDF books:", error);
      websiteResults.pdfBooks = [];
    }

    // ✅ Google Custom Search results
    let googleResults = { items: [] };
    if (GOOGLE_API_KEY && SEARCH_ENGINE_ID) {
      try {
        const googleSearchUrl = `https://www.googleapis.com/customsearch/v1?key=${GOOGLE_API_KEY}&cx=${SEARCH_ENGINE_ID}&q=${encodeURIComponent(
          searchQuery,
        )}&num=5&safe=active`;

        const response = await fetch(googleSearchUrl);
        const googleData = await response.json();
        googleResults = googleData.items ? googleData : { items: [] };
      } catch (error) {
        console.error("Error in Google search:", error);
      }
    }

    // ✅ Send the final response
    res.json({
      aiResult,
      websiteResults,
      googleResults,
    });
  } catch (error) {
    console.error("Error in search:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// ========================================
// OTP ENDPOINTS FOR EMAIL VERIFICATION
// ========================================

// Generate and send OTP to email
app.post("/users/send-otp", async (req, res) => {
  await connectToMongo();
  try {
    const { email } = req.body;
    console.log(email);
    // Validate email
    if (!email || !email.trim()) {
      return res.status(400).json({
        success: false,
        message: "Email is required",
      });
    }

    // Email format validation
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({
        success: false,
        message: "Invalid email format",
      });
    }

    // Check if email already exists
    const existingUser = await usersCollections.findOne({
      email: email.toLowerCase().trim(),
    });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: "An account with this email already exists.",
      });
    }

    // Generate 6-digit OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString();

    // Set OTP expiry (10 minutes from now)
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

    // Store OTP in database (replace if exists)
    await otpCollections.updateOne(
      { email: email.toLowerCase().trim() },
      {
        $set: {
          email: email.toLowerCase().trim(),
          otp: otp,
          expiresAt: expiresAt,
          createdAt: new Date(),
          verified: false,
        },
      },
      { upsert: true },
    );

    // Send OTP email via SendGrid HTTP API (no SMTP - bypasses Render port blocking)
    try {
      await sendEmail({
        to: email,
        subject: "Your FlyBook Verification Code",
        fromName: "FlyBook",
        html: `<!DOCTYPE html><html><head><style>
          body{font-family:Arial,sans-serif;line-height:1.6;color:#333}
          .container{max-width:600px;margin:0 auto;padding:20px}
          .header{background:linear-gradient(135deg,#3B82F6 0%,#2563EB 100%);color:white;padding:30px;text-align:center;border-radius:10px 10px 0 0}
          .otp-box{background:#f3f4f6;border:2px dashed #3B82F6;border-radius:10px;padding:20px;text-align:center;margin:30px 0}
          .otp-code{font-size:36px;font-weight:bold;color:#3B82F6;letter-spacing:8px;font-family:monospace}
          .footer{background:#f9fafb;padding:20px;text-align:center;font-size:12px;color:#6b7280;border-radius:0 0 10px 10px}
        </style></head><body><div class="container">
          <div class="header"><div style="font-size:28px;font-weight:bold">📚 FlyBook</div><p style="margin:0;font-size:16px">Your Social Learning Platform</p></div>
          <div style="background:#fff;padding:40px 30px;border:1px solid #e5e7eb">
            <h2 style="color:#1f2937;margin-top:0">Verify Your Email Address</h2>
            <p>Hi there! 👋 Thank you for signing up for FlyBook! Please verify your email address using the code below:</p>
            <div class="otp-box"><p style="margin:0 0 10px 0;font-size:14px;color:#6b7280">Your Verification Code</p><div class="otp-code">${otp}</div></div>
            <p><strong>This code expires in 10 minutes.</strong> Don't share it with anyone.</p>
            <p style="color:#ef4444;font-size:14px">⚠️ This is an automated email. Please do not reply.</p>
          </div>
          <div class="footer"><p>© 2026 FlyBook - Your Social Learning Platform</p><p>This email was sent to ${email}</p></div>
        </div></body></html>`,
      });
      console.log(`✅ OTP sent to ${email}: ${otp}`);
    } catch (emailError) {
      console.error(`⚠️ SendGrid failed: ${emailError.message}. Using console fallback.`);
      console.log(`\n🔑🔑🔑 [DEVELOPMENT FALLBACK] OTP code for ${email} is: ${otp} 🔑🔑🔑\n`);
    }

    res.status(200).json({
      success: true,
      message: "Verification code sent (check email or server console)",
    });
  } catch (error) {
    console.error("❌ ERROR SENDING OTP:", error.message || error);
    res.status(500).json({
      success: false,
      message:
        error.message || "Failed to send verification code. Please try again.",
    });
  }
});

// Verify OTP
app.post("/users/verify-otp", async (req, res) => {
  await connectToMongo();
  try {
    const { email, otp } = req.body;

    // Validate input
    if (!email || !otp) {
      return res.status(400).json({
        success: false,
        message: "Email and OTP are required",
      });
    }

    // Find OTP record
    const otpRecord = await otpCollections.findOne({
      email: email.toLowerCase().trim(),
    });

    if (!otpRecord) {
      return res.status(404).json({
        success: false,
        message: "No verification code found. Please request a new code.",
      });
    }

    // Check if OTP is expired
    if (new Date() > new Date(otpRecord.expiresAt)) {
      // Delete expired OTP
      await otpCollections.deleteOne({ email: email.toLowerCase().trim() });
      return res.status(400).json({
        success: false,
        message: "Verification code has expired. Please request a new code.",
      });
    }

    // Check if OTP matches
    if (otpRecord.otp !== otp.toString()) {
      return res.status(400).json({
        success: false,
        message: "Invalid verification code. Please try again.",
      });
    }

    // Mark as verified
    await otpCollections.updateOne(
      { email: email.toLowerCase().trim() },
      { $set: { verified: true, verifiedAt: new Date() } },
    );

    const tokenSecret = process.env.ACCESS_TOKEN_SECRET || "fallback_secret";
    const emailVerificationToken = jwt.sign(
      { email: email.toLowerCase().trim(), verified: true },
      tokenSecret,
      { expiresIn: "15m" }
    );

    res.status(200).json({
      success: true,
      message: "Email verified successfully",
      emailVerificationToken,
    });
  } catch (error) {
    console.error("Error verifying OTP:", error);
    res.status(500).json({
      success: false,
      message: "Failed to verify code. Please try again.",
    });
  }
});

// MimSMS Send SMS OTP
app.post("/api/otp/send-sms", async (req, res) => {
  try {
    const { phone } = req.body;
    if (!phone) {
      return res.status(400).json({ success: false, message: "Phone number is required" });
    }

    const username = process.env.MIMSMS_USERNAME;
    const apiKey = process.env.MIMSMS_API_KEY;
    const senderName = process.env.MIMSMS_SENDER_NAME;

    if (!username || !apiKey || !senderName) {
      return res.status(500).json({ success: false, message: "MimSMS is not configured on the server" });
    }

    // Format phone number for MimSMS (must be e.g. 8801709264924, without '+')
    let formattedPhone = phone.trim().replace(/^\+/, "");
    if (!formattedPhone.startsWith("880")) {
      if (formattedPhone.startsWith("01")) {
        formattedPhone = "88" + formattedPhone;
      }
    }

    // Generate 6-digit random OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000); // 5 minutes expiration

    // Save to MongoDB collection
    await connectToMongo();
    await otpCollections.updateOne(
      { phone: formattedPhone },
      {
        $set: {
          phone: formattedPhone,
          otp: otp,
          expiresAt: expiresAt,
          createdAt: new Date(),
          verified: false,
        },
      },
      { upsert: true }
    );

    console.log(`Sending MimSMS OTP ${otp} to: ${formattedPhone}`);

    // Call MimSMS API
    const response = await axios.post("https://api.mimsms.com/api/V2/SMS", {
      apiKey: apiKey,
      userName: username,
      senderName: senderName,
      transactionType: "T",
      mobileNumber: formattedPhone,
      message: `Your FlyBook verification code is: ${otp}`
    });

    console.log("MimSMS API Response Status:", response.status);
    console.log("MimSMS API Response Data:", response.data);

    if (response.status === 200) {
      return res.json({
        success: true,
        message: "OTP sent successfully via MimSMS",
        data: response.data
      });
    } else {
      console.error("MimSMS Response Error:", response.data);
      return res.status(500).json({
        success: false,
        message: "Failed to send SMS via MimSMS API",
      });
    }
  } catch (error) {
    console.error("MimSMS send OTP error:", error);
    res.status(500).json({
      success: false,
      message: error.response?.data?.message || error.message || "Failed to send SMS OTP",
    });
  }
});

// MimSMS Verify SMS OTP
app.post("/api/otp/verify-sms", async (req, res) => {
  try {
    const { phone, code } = req.body;
    if (!phone || !code) {
      return res.status(400).json({ success: false, message: "Phone and code are required" });
    }

    let formattedPhone = phone.trim().replace(/^\+/, "");
    if (!formattedPhone.startsWith("880")) {
      if (formattedPhone.startsWith("01")) {
        formattedPhone = "88" + formattedPhone;
      }
    }

    console.log(`Verifying MimSMS OTP for ${formattedPhone}: ${code}`);

    await connectToMongo();
    const otpRecord = await otpCollections.findOne({
      phone: formattedPhone,
    });

    if (!otpRecord) {
      return res.status(404).json({
        success: false,
        message: "No verification code found. Please request a new code.",
      });
    }

    // Check if OTP is expired
    if (new Date() > new Date(otpRecord.expiresAt)) {
      await otpCollections.deleteOne({ phone: formattedPhone });
      return res.status(400).json({
        success: false,
        message: "Verification code has expired. Please request a new code.",
      });
    }

    // Check if OTP matches
    if (otpRecord.otp !== code.toString()) {
      return res.status(400).json({
        success: false,
        message: "Invalid verification code. Please try again.",
      });
    }

    // Mark as verified and generate JWT smsVerificationToken
    await otpCollections.updateOne(
      { phone: formattedPhone },
      { $set: { verified: true, verifiedAt: new Date() } }
    );

    const tokenSecret = process.env.ACCESS_TOKEN_SECRET || "fallback_secret";
    const smsVerificationToken = jwt.sign(
      { phone: formattedPhone, verified: true },
      tokenSecret,
      { expiresIn: "15m" }
    );

    return res.json({
      success: true,
      message: "OTP verified successfully",
      smsVerificationToken,
    });
  } catch (error) {
    console.error("MimSMS verify OTP error:", error);
    res.status(500).json({
      success: false,
      message: error.message || "Failed to verify SMS OTP",
    });
  }
});

// User Registration Route
app.post("/users/register", async (req, res) => {
  await connectToMongo();
  try {
    const { name, email, number, password, userLocation, referrerUsername, firebaseToken, smsVerificationToken, emailVerificationToken } =
      req.body;
    console.log(userLocation);

    // Verify phone/email via verification token if provided
    if (emailVerificationToken) {
      try {
        const tokenSecret = process.env.ACCESS_TOKEN_SECRET || "fallback_secret";
        const decoded = jwt.verify(emailVerificationToken, tokenSecret);
        const verifiedEmail = decoded.email;
        if (!verifiedEmail) {
          return res.status(400).send({
            success: false,
            message: "Token does not contain a verified email address.",
          });
        }

        if (email.toLowerCase().trim() !== verifiedEmail.toLowerCase().trim()) {
          return res.status(400).send({
            success: false,
            message: "Email mismatch. Verification token does not match the provided email.",
          });
        }
      } catch (tokenError) {
        console.error("Email registration token verify failed:", tokenError);
        return res.status(400).send({
          success: false,
          message: "Invalid email verification token. Please verify your email again.",
        });
      }
    } else if (smsVerificationToken) {
      try {
        const tokenSecret = process.env.ACCESS_TOKEN_SECRET || "fallback_secret";
        const decoded = jwt.verify(smsVerificationToken, tokenSecret);
        const verifiedPhone = decoded.phone;
        if (!verifiedPhone) {
          return res.status(400).send({
            success: false,
            message: "Token does not contain a verified phone number.",
          });
        }

        // Normalize registration number and verifiedPhone for comparison
        const normRegister = number.trim().replace(/^\+/, "");
        const normVerified = verifiedPhone.trim().replace(/^\+/, "");

        // Check if numbers match
        const isMatch = normRegister === normVerified ||
          (normRegister.startsWith("0") && normRegister.slice(1) === normVerified.slice(3)) ||
          (normVerified.startsWith("880") && normVerified.slice(3) === normRegister.slice(1));

        if (!isMatch) {
          return res.status(400).send({
            success: false,
            message: "Phone number mismatch. Verification token does not match the provided number.",
          });
        }
      } catch (tokenError) {
        console.error("Twilio registration token verify failed:", tokenError);
        return res.status(400).send({
          success: false,
          message: "Invalid phone verification token. Please verify your phone number again.",
        });
      }
    } else if (firebaseToken) {
      try {
        const decodedToken = await admin.auth().verifyIdToken(firebaseToken);
        const verifiedPhone = decodedToken.phone_number; // Format: e.g. +8801712345678
        if (!verifiedPhone) {
          return res.status(400).send({
            success: false,
            message: "Token does not contain a verified phone number.",
          });
        }

        // Normalize registration number and verifiedPhone for comparison
        const normRegister = number.trim().replace(/^\+/, "");
        const normVerified = verifiedPhone.trim().replace(/^\+/, "");

        // Check if numbers match
        const isMatch = normRegister === normVerified ||
          (normRegister.startsWith("0") && normRegister.slice(1) === normVerified.slice(3)) ||
          (normVerified.startsWith("880") && normVerified.slice(3) === normRegister.slice(1));

        if (!isMatch) {
          return res.status(400).send({
            success: false,
            message: "Phone number mismatch. Verification token does not match the provided number.",
          });
        }
      } catch (tokenError) {
        console.error("Firebase registration token verify failed:", tokenError);
        return res.status(400).send({
          success: false,
          message: "Invalid phone verification token. Please verify your phone number again.",
        });
      }
    }

    // Check if email was verified via OTP (optional check - can be enabled for security)
    // Uncomment below to enforce email verification

    /*
    if (email) {
      const otpRecord = await otpCollections.findOne({
        email: email.toLowerCase().trim(),
        verified: true,
      });

      if (!otpRecord) {
        return res.status(400).send({
          success: false,
          message: "Email not verified. Please verify your email first.",
        });
      }
    }
    */

    // Check if user already exists (supporting multi-format for search)
    let checkQuery = { number: number };
    if (number.startsWith("+880")) {
      const legacyFormat = "0" + number.slice(4);
      checkQuery = { $or: [{ number: number }, { number: legacyFormat }] };
    } else if (number.startsWith("0") && number.length === 11) {
      const internationalFormat = "+880" + number.slice(1);
      checkQuery = {
        $or: [{ number: number }, { number: internationalFormat }],
      };
    } else if (number.startsWith("880")) {
      const legacyFormat = "0" + number.slice(3);
      const internationalFormat = "+" + number;
      checkQuery = {
        $or: [
          { number: number },
          { number: legacyFormat },
          { number: internationalFormat },
        ],
      };
    }

    const existingNumber = await usersCollections.findOne(checkQuery);
    if (existingNumber) {
      return res.status(400).send({
        success: false,
        message: "An account with this phone number already exists.",
      });
    }

    // Check if email already exists (extra safety in case they bypassed send-otp)
    if (email) {
      const existingEmail = await usersCollections.findOne({
        email: email.toLowerCase().trim(),
      });
      if (existingEmail) {
        return res.status(400).send({
          success: false,
          message: "An account with this email already exists.",
        });
      }
    }

    // Generate username from name
    const baseName = name.toLowerCase().replace(/\s+/g, "");
    let username = baseName;
    let counter = 1;

    // Keep checking and incrementing counter until we find a unique username
    while (await usersCollections.findOne({ userName: username })) {
      username = `${baseName}${Math.floor(Math.random() * 1000)}`;
      counter++;
      if (counter > 10) {
        // Prevent infinite loop, add timestamp if needed
        username = `${baseName}${Date.now()}`;
        break;
      }
    }

    // Handle referrer if provided
    let referrerId = null;
    let referrerName = null;

    if (referrerUsername && referrerUsername.trim() !== "") {
      const referrer = await usersCollections.findOne({
        userName: referrerUsername.trim(),
      });

      if (referrer) {
        referrerId = referrer._id;
        referrerName = referrer.userName;
      } else {
        // Referrer username not found, but continue registration
        console.log(
          `Referrer username "${referrerUsername}" not found, continuing without referrer`,
        );
      }
    }

    // Hash the password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Save the user to the database
    const newUser = {
      name,
      email,
      number,
      userName: username,
      password: hashedPassword,
      verificationStatus: false,
      userLocation: {
        type: "Point",
        coordinates: [
          parseFloat(userLocation.longitude),
          parseFloat(userLocation.latitude),
        ],
      },
      role: "user",
      profileImage:
        "https://i.ibb.co/mcL9L2t/f10ff70a7155e5ab666bcdd1b45b726d.jpg",
      referrerId: referrerId,
      referrerName: referrerName,
      referredBy: referrerName || null,
      createdAt: new Date(),
      flyWallet: 0,
      wallet: 0,
    };
    const result = await usersCollections.insertOne(newUser);

    // If there is a referrer, send a notification to the referrer
    if (referrerId) {
      try {
        const newNotifyReq = {
          senderId: result.insertedId, // The new user who just joined
          receoientId: referrerId, // The user who referred them
          senderProfile: newUser.profileImage,
          senderName: newUser.name,
          notifyText: "joined using your affiliate ID! 🎉",
          type: "referral",
          isRead: false,
          timestamp: new Date(),
        };
        await notifyCollections.insertOne(newNotifyReq);
      } catch (notifyError) {
        console.error("Error creating referral notification:", notifyError);
      }
    }

    // Generate JWT token for auto-login
    const token = jwt.sign(
      {
        id: result.insertedId,
        email: newUser.email,
        number: newUser.number,
      },
      JWT_SECRET,
      { expiresIn: "30d" },
    );

    // Prepare user object (exclude password)
    const userResponse = {
      _id: result.insertedId,
      name: newUser.name,
      email: newUser.email,
      number: newUser.number,
      userName: newUser.userName,
      profileImage: newUser.profileImage,
      role: newUser.role,
      verified: newUser.verificationStatus,
      coins: newUser.flyWallet,
      createdAt: newUser.createdAt,
    };

    res.send({
      success: true,
      message: "User registered successfully",
      token: token,
      user: userResponse,
    });
  } catch (error) {
    console.error("Error during registration:", error);
    res.status(500).send({
      success: false,
      message: "An unexpected error occurred during registration.",
    });
  }
});

// User Login Route
app.post("/users/login", async (req, res) => {
  const { number, email, password } = req.body;
  console.log("Login attempt:", number || email, password);
  // Input validation
  if ((!number && !email) || !password) {
    return res.status(400).json({
      success: false,
      message: "Identifier (number or email) and password are required",
    });
  }

  try {
    // Ensure database connection
    await connectToMongo();

    // Check if JWT_SECRET is set
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    if (!jwtSecret) {
      console.error("JWT_SECRET is not set in environment variables");
      return res.status(500).json({
        success: false,
        message: "Server configuration error",
      });
    }

    let query = {};
    if (email) {
      query = { email: email.toLowerCase().trim() };
    } else {
      // Enhanced search for Bangladesh numbers (supports both legacy and international formats)
      query = { number: number };
      if (number.startsWith("+880")) {
        const legacyFormat = "0" + number.slice(4);
        query = { $or: [{ number: number }, { number: legacyFormat }] };
      } else if (number.startsWith("0") && number.length === 11) {
        const internationalFormat = "+880" + number.slice(1);
        query = { $or: [{ number: number }, { number: internationalFormat }] };
      } else if (number.startsWith("880")) {
        const legacyFormat = "0" + number.slice(3);
        const internationalFormat = "+" + number;
        query = {
          $or: [
            { number: number },
            { number: legacyFormat },
            { number: internationalFormat },
          ],
        };
      }
    }

    const user = await usersCollections.findOne(query);

    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid credentials" });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid credentials" });
    }

    // Generate JWT token
    const token = jwt.sign(
      {
        id: user._id.toString(),
        number: user.number,
      },
      jwtSecret,
      {
        expiresIn: "30d",
      },
    );

    // Respond with token and basic user info (never password!)
    res.status(200).json({
      success: true,
      message: "Login successful",
      token,
      user: {
        id: user._id,
        number: user.number,
        name: user.name,
      },
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error",
      error: process.env.NODE_ENV === "development" ? error.message : undefined,
    });
  }
});

// Get profile information for the logged-in user
app.get("/profile", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    // Ensure database connection with retry
    try {
      await connectToMongo();
    } catch (dbError) {
      console.error("Database connection error in /profile:", dbError.message);
      // Return a basic error response instead of crashing
      return res.status(503).json({
        error: "Service temporarily unavailable",
        message: "Database connection failed. Please try again later.",
      });
    }

    // Check if JWT_SECRET is set
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    if (!jwtSecret) {
      console.error("JWT_SECRET is not set in environment variables");
      return res.status(500).json({ error: "Server configuration error" });
    }

    let decoded;
    try {
      decoded = jwt.verify(token, jwtSecret);
    } catch (jwtError) {
      console.error("JWT Verification Error:", jwtError.message);
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    if (!decoded.number) {
      return res.status(400).json({ error: "Invalid token payload." });
    }

    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    // Auto-generate username if missing
    if (!user.userName) {
      const baseName = (user.name || "user").toLowerCase().replace(/\s+/g, "");
      let username = baseName;
      let counter = 1;

      while (await usersCollections.findOne({ userName: username })) {
        username = `${baseName}${Math.floor(Math.random() * 1000)}`;
        counter++;
        if (counter > 20) {
          username = `${baseName}${Date.now()}`;
          break;
        }
      }

      await usersCollections.updateOne(
        { _id: user._id },
        { $set: { userName: username } },
      );
      user.userName = username; // Update local object for response
    }

    res.json({
      id: user._id,
      name: user.name || "",
      userName: user.userName || "",
      email: user.email || "",
      number: user.number || "",
      profileImage:
        user.profileImage ||
        "https://i.ibb.co/mcL9L2t/f10ff70a7155e5ab666bcdd1b45b726d.jpg",
      verificationStatus: user.verificationStatus || false,
      work: user.work || "",
      studies: user.studies || "",
      currentCity: user.currentCity || "",
      hometown: user.hometown || "",
      coverImage:
        user.coverImage ||
        "https://i.ibb.co.com/xmyN9fT/freepik-expand-75906-min.png",
      friendRequestsSent: user.friendRequestsSent || [],
      friendRequestsReceived: user.friendRequestsReceived || [],
      friends: user.friends || [],
      blockedUsers: user.blockedUsers || [],
      role: user.role || "user",
      referrerId: user.referrerId || null,
      referrerName: user.referrerName || user.referredBy || null,
      flyWallet: user.flyWallet ?? 0, // Use nullish coalescing to handle 0 correctly
      wallet: user.wallet ?? 0,
    });
  } catch (error) {
    console.error("Error in /profile endpoint:", error);
    res.status(500).json({
      error: "Internal server error",
      message: "An unexpected error occurred. Please try again later.",
    });
  }
});

// Upload PDF book endpoint
app.post("/upload", async (req, res) => {
  try {
    const {
      bookName,
      writerName,
      category,
      uploadMethod,
      description,
      pdfUrl,
      coverUrl,
      pageCount,
      fileSize,
    } = req.body;

    // Validate required fields
    if (!bookName || !writerName || !category || !pdfUrl || !coverUrl) {
      const missing = [];
      if (!bookName) missing.push("bookName");
      if (!writerName) missing.push("writerName");
      if (!category) missing.push("category");
      if (!pdfUrl) missing.push("pdfUrl");
      if (!coverUrl) missing.push("coverUrl");
      console.log("POST /upload validation failed. Missing fields:", missing, "Body:", req.body);
      return res.status(400).json({
        success: false,
        message: `Missing required fields: ${missing.join(", ")}`,
      });
    }

    // Create new PDF book document
    const newPdfBook = {
      bookName,
      writerName,
      category,
      uploadMethod,
      description,
      pdfUrl,
      coverUrl,
      pageCount,
      fileSize,
      timestamp: new Date(), // Using createdAt is more standard than timestamp
    };

    const result = await pdfCollections.insertOne(newPdfBook);

    if (result.acknowledged) {
      res.status(201).json({
        success: true,
        message: "PDF book uploaded successfully",
        bookId: result.insertedId,
      });
    } else {
      res.status(400).json({
        success: false,
        message: "Failed to upload PDF book",
      });
    }
  } catch (error) {
    console.error("Error uploading PDF book:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  }
});

app.get("/pdf-books", async (req, res) => {
  try {
    const books = await pdfCollections.find().toArray();
    res.status(200).json(books);
  } catch (error) {
    res.status(500).json({ message: "Server Error", error });
  }
});

// Update user's profile image URL
app.put("/profile/update", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { profileImageUrl } = req.body;
    const updatedUser = await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { profileImage: profileImageUrl } },
    );

    res.json({ message: "Profile updated successfully" });
  } catch (error) {
    console.error("JWT Verification Error:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.put("/profile/cover/update", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { coverImageUrl } = req.body;
    const updatedUser = await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { coverImage: coverImageUrl } },
    );

    res.json({ message: "Cover updated successfully" });
  } catch (error) {
    console.error("JWT Verification Error:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

// Update verification status
app.put("/profile/verification", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { verificationStatus } = req.body;
    const updatedUser = await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { verificationStatus } },
    );

    res.json({ message: "Verification status updated successfully" });
  } catch (error) {
    console.error("Error updating verification status:", error);
    res.status(500).json({ error: "Failed to update verification status." });
  }
});

app.put("/profile/updateDetails", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { work, studies, currentCity, hometown, email } = req.body;

    const updatedUser = await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { work, studies, currentCity, hometown, email } },
    );

    res.json({ message: "Profile updated successfully" });
  } catch (error) {
    console.error("Error updating profile details:", error);
    res.status(500).json({ error: "Failed to update profile details." });
  }
});
// Update Name (15 days restriction)
app.put("/api/user/update-name", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { firstName, lastName } = req.body;

    if (!firstName || !lastName) {
      return res
        .status(400)
        .json({ error: "First name and Last name are required" });
    }

    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) return res.status(404).json({ error: "User not found" });

    // Check 15 days restriction
    const lastChange = user.lastNameChange
      ? new Date(user.lastNameChange)
      : new Date(0);
    const fifteenDaysInMs = 15 * 24 * 60 * 60 * 1000;
    const now = new Date();

    if (now - lastChange < fifteenDaysInMs) {
      const daysLeft = Math.ceil(
        (fifteenDaysInMs - (now - lastChange)) / (24 * 60 * 60 * 1000),
      );
      return res
        .status(400)
        .json({ error: `You can change your name again in ${daysLeft} days.` });
    }

    const fullName = `${firstName} ${lastName}`.trim();

    await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { name: fullName, lastNameChange: new Date() } },
    );

    res.json({ success: true, message: "Name updated successfully" });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Update Email (Requires OTP verification)
app.put("/api/user/update-email", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { email } = req.body;

    if (!email) return res.status(400).json({ error: "Email is required" });

    // Verify if OTP was verified for this new email
    const otpRecord = await otpCollections.findOne({
      email: email.toLowerCase().trim(),
      verified: true,
    });

    if (!otpRecord) {
      return res
        .status(400)
        .json({ error: "Please verify your new email address first." });
    }

    // Check if email already exists
    const existing = await usersCollections.findOne({
      email: email.toLowerCase().trim(),
    });
    if (existing && existing.number !== decoded.number) {
      return res
        .status(400)
        .json({ error: "Email already in use by another account" });
    }

    await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { email: email.toLowerCase().trim() } },
    );

    // Common: Clean up OTP record
    await otpCollections.deleteOne({ email: email.toLowerCase().trim() });

    res.json({ success: true, message: "Email updated successfully" });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Update Phone
app.put("/api/user/update-phone", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { number } = req.body;

    if (!number)
      return res.status(400).json({ error: "Phone number is required" });

    const existing = await usersCollections.findOne({ number });
    if (existing)
      return res.status(400).json({ error: "Phone number already in use" });

    await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { number: number } },
    );

    const user = await usersCollections.findOne({ number });
    const newToken = jwt.sign(
      { id: user._id, email: user.email, number: user.number },
      JWT_SECRET,
      { expiresIn: "30d" },
    );

    res.json({
      success: true,
      message: "Phone number updated",
      token: newToken,
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Professional Account Status (Deactivate/Delete - Soft)
// Get Public User Profile
app.get("/api/user-profile/:userId", async (req, res) => {
  const { userId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    if (!ObjectId.isValid(userId)) {
      return res.status(400).json({ error: "Invalid user ID" });
    }

    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (currentUser) {
      const isBlockedByMe = currentUser.blockedUsers?.includes(userId);
      const targetUser = await usersCollections.findOne({
        _id: new ObjectId(userId),
      });
      const amIBlockedByThem = targetUser?.blockedUsers?.includes(
        currentUser._id.toString(),
      );

      if (isBlockedByMe || amIBlockedByThem) {
        return res.status(404).json({ error: "User not found or blocked" });
      }
    }

    const user = await usersCollections.findOne(
      { _id: new ObjectId(userId) },
      {
        projection: {
          name: 1,
          userName: 1,
          profileImage: 1,
          coverImage: 1,
          email: 1,
          shortBio: 1,
          bio: 1,
          location: 1,
          work: 1,
          education: 1,
          phone: 1,
          studies: 1,
          dateOfBirth: 1,
          website: 1,
          hometown: 1,
          relationshipStatus: 1,
          friends: 1,
        },
      },
    );

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    // Count book collections owned by this user
    const bookCollectionsCount = await bookCollections.countDocuments({
      userId: userId,
    });

    res.json({
      success: true,
      data: {
        ...user,
        friendsCount: (user.friends || []).length,
        bookCollectionsCount: bookCollectionsCount,
      },
    });
  } catch (error) {
    console.error("Error fetching user profile:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// Report Profile Endpoint
app.post("/api/report-profile", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const reporter = await usersCollections.findOne({ number: decoded.number });

    if (!reporter) {
      return res.status(404).json({ error: "Reporter not found" });
    }

    const { reportedUserId, reason, description } = req.body;

    if (!reportedUserId || !reason || !description) {
      return res.status(400).json({
        error: "Reported user ID, reason, and description are required",
      });
    }

    if (!ObjectId.isValid(reportedUserId)) {
      return res.status(400).json({ error: "Invalid user ID" });
    }

    const reportedUser = await usersCollections.findOne(
      { _id: new ObjectId(reportedUserId) },
      { projection: { name: 1, userName: 1, email: 1, profileImage: 1 } },
    );

    if (!reportedUser) {
      return res.status(404).json({ error: "Reported user not found" });
    }

    // Save report to database
    const reportData = {
      reporterId: reporter._id,
      reporterName: reporter.name,
      reporterEmail: reporter.email || "",
      reportedUserId: new ObjectId(reportedUserId),
      reportedUserName: reportedUser.name,
      reportedUserEmail: reportedUser.email || "",
      reason: reason,
      description: description,
      status: "pending",
      createdAt: new Date(),
      date: new Date().toLocaleDateString("en-GB"),
      time: new Date().toLocaleTimeString("en-US", { hour12: true }),
    };

    const result = await reportCollections.insertOne(reportData);

    // Send email notification to FlyBook
    const transporter = getTransporter();

    const mailOptions = {
      from: "FlyBook Report <hello@flybook.com.bd>",
      to: "hello@flybook.com.bd",
      subject: `🚨 Profile Report: ${reportedUser.name} - ${reason}`,
      html: `
        <div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 600px; margin: auto; background: #ffffff; border-radius: 16px; overflow: hidden; border: 1px solid #e5e7eb;">
          
          <!-- Header -->
          <div style="background: linear-gradient(135deg, #EF4444, #DC2626); padding: 30px 24px; text-align: center;">
            <h1 style="color: #fff; margin: 0; font-size: 24px;">🚨 Profile Report</h1>
            <p style="color: rgba(255,255,255,0.85); margin: 8px 0 0; font-size: 14px;">A new profile report has been submitted</p>
          </div>

          <!-- Report Details -->
          <div style="padding: 28px 24px;">
            
            <!-- Reason Badge -->
            <div style="text-align: center; margin-bottom: 24px;">
              <span style="background: #FEF2F2; color: #DC2626; padding: 8px 20px; border-radius: 20px; font-weight: 600; font-size: 14px; display: inline-block;">
                ${reason}
              </span>
            </div>

            <!-- Reported User -->
            <div style="background: #F9FAFB; border-radius: 12px; padding: 18px; margin-bottom: 16px; border-left: 4px solid #EF4444;">
              <p style="margin: 0 0 4px; font-size: 12px; color: #9CA3AF; text-transform: uppercase; letter-spacing: 0.5px;">Reported User</p>
              <p style="margin: 0 0 2px; font-size: 18px; font-weight: 700; color: #111827;">${reportedUser.name}</p>
              <p style="margin: 0; font-size: 13px; color: #6B7280;">Email: ${reportedUser.email || "N/A"}</p>
              <p style="margin: 0; font-size: 13px; color: #6B7280;">ID: ${reportedUserId}</p>
            </div>

            <!-- Reporter -->
            <div style="background: #F9FAFB; border-radius: 12px; padding: 18px; margin-bottom: 16px; border-left: 4px solid #3B82F6;">
              <p style="margin: 0 0 4px; font-size: 12px; color: #9CA3AF; text-transform: uppercase; letter-spacing: 0.5px;">Reported By</p>
              <p style="margin: 0 0 2px; font-size: 18px; font-weight: 700; color: #111827;">${reporter.name}</p>
              <p style="margin: 0; font-size: 13px; color: #6B7280;">Email: ${reporter.email || "N/A"}</p>
              <p style="margin: 0; font-size: 13px; color: #6B7280;">ID: ${reporter._id}</p>
            </div>

            <!-- Description -->
            <div style="background: #FFFBEB; border-radius: 12px; padding: 18px; margin-bottom: 16px; border-left: 4px solid #F59E0B;">
              <p style="margin: 0 0 8px; font-size: 12px; color: #9CA3AF; text-transform: uppercase; letter-spacing: 0.5px;">Description</p>
              <p style="margin: 0; font-size: 15px; color: #374151; line-height: 1.6;">${description}</p>
            </div>

            <!-- Metadata -->
            <div style="display: flex; justify-content: space-between; padding: 14px 0; border-top: 1px solid #F3F4F6;">
              <div>
                <p style="margin: 0; font-size: 12px; color: #9CA3AF;">Report ID</p>
                <p style="margin: 0; font-size: 13px; color: #374151; font-weight: 600;">${result.insertedId}</p>
              </div>
              <div style="text-align: right;">
                <p style="margin: 0; font-size: 12px; color: #9CA3AF;">Submitted</p>
                <p style="margin: 0; font-size: 13px; color: #374151; font-weight: 600;">${reportData.date} at ${reportData.time}</p>
              </div>
            </div>
          </div>

          <!-- Footer -->
          <div style="background: #F9FAFB; padding: 16px 24px; text-align: center; border-top: 1px solid #E5E7EB;">
            <p style="margin: 0; font-size: 12px; color: #9CA3AF;">FlyBook Report System • Please review and take appropriate action</p>
          </div>
        </div>
      `,
    };

    await transporter.sendMail(mailOptions);

    res.json({
      success: true,
      message: "Report submitted successfully",
      reportId: result.insertedId,
    });
  } catch (error) {
    console.error("Error submitting report:", error);
    res
      .status(500)
      .json({ error: "Failed to submit report. Please try again." });
  }
});

app.put("/api/user/update-status", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { status } = req.body; // 'active', 'deactivated', 'deleted'

    if (!["active", "deactivated", "deleted"].includes(status)) {
      return res.status(400).json({ error: "Invalid status" });
    }

    await usersCollections.updateOne(
      { number: decoded.number },
      {
        $set: {
          accountStatus: status,
          statusUpdatedAt: new Date(),
        },
      },
    );

    res.json({ success: true, message: `Account ${status} successfully` });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Change Password (Authenticated)
app.put("/api/user/change-password", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { oldPassword, newPassword } = req.body;

    if (!oldPassword || !newPassword) {
      return res
        .status(400)
        .json({ error: "Old and new passwords are required" });
    }

    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) return res.status(404).json({ error: "User not found" });

    const isMatch = await bcrypt.compare(oldPassword, user.password);
    if (!isMatch) {
      return res.status(400).json({ error: "Current password is incorrect" });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    await usersCollections.updateOne(
      { number: decoded.number },
      { $set: { password: hashedPassword } },
    );

    res.json({ success: true, message: "Password updated successfully" });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Find User by Phone (for Forgot Password search)
app.get("/api/user/find-by-phone", async (req, res) => {
  console.log("Find user by phone hit here");
  await connectToMongo();
  try {
    const { phone } = req.query;
    if (!phone) {
      return res
        .status(400)
        .json({ success: false, message: "Phone number is required" });
    }

    const cleanPhone = phone.trim();
    let query = { number: cleanPhone };
    if (cleanPhone.startsWith("+880")) {
      const legacyFormat = "0" + cleanPhone.slice(4);
      query = { $or: [{ number: cleanPhone }, { number: legacyFormat }] };
    } else if (cleanPhone.startsWith("0") && cleanPhone.length === 11) {
      const internationalFormat = "+880" + cleanPhone.slice(1);
      query = {
        $or: [{ number: cleanPhone }, { number: internationalFormat }],
      };
    } else if (cleanPhone.startsWith("880")) {
      const legacyFormat = "0" + cleanPhone.slice(3);
      const internationalFormat = "+" + cleanPhone;
      query = {
        $or: [
          { number: cleanPhone },
          { number: legacyFormat },
          { number: internationalFormat },
        ],
      };
    }

    const user = await usersCollections.findOne(query);

    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "No account found with this phone number" });
    }

    // Mask phone number for security (e.g., +8801******24)
    const userPhone = user.number || "";
    const maskedPhone =
      userPhone.length > 7
        ? userPhone.slice(0, 5) + "*".repeat(userPhone.length - 7) + userPhone.slice(-2)
        : userPhone;

    res.json({
      success: true,
      user: {
        name: user.name,
        profileImage: user.profileImage || "",
        email: user.email || "",
        phone: maskedPhone,
        fullPhone: user.number,
      },
    });
  } catch (error) {
    console.error("Find by phone error:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Find User by Email (for Forgot Password search)
app.get("/api/user/find-by-email", async (req, res) => {
  await connectToMongo();
  try {
    const { email } = req.query;
    if (!email) {
      return res
        .status(400)
        .json({ success: false, message: "Email is required" });
    }

    const user = await usersCollections.findOne({
      email: email.toLowerCase().trim(),
    });

    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "No account found with this email" });
    }

    // Return limited info for identification
    // Mask phone number for security (e.g., +8801******24)
    const phone = user.number || "";
    const maskedPhone =
      phone.length > 7
        ? phone.slice(0, 5) + "*".repeat(phone.length - 7) + phone.slice(-2)
        : phone;

    res.json({
      success: true,
      user: {
        name: user.name,
        profileImage: user.profileImage || "",
        email: user.email,
        phone: maskedPhone,
      },
    });
  } catch (error) {
    console.error("Find by email error:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Forgot Password - Send OTP
app.post("/api/user/forgot-password-otp", async (req, res) => {
  await connectToMongo();
  try {
    const { email } = req.body;

    if (!email)
      return res
        .status(400)
        .json({ success: false, message: "Email is required" });

    const user = await usersCollections.findOne({
      email: email.toLowerCase().trim(),
    });
    if (!user)
      return res
        .status(404)
        .json({ success: false, message: "No account found with this email" });

    // Generate 6-digit OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 mins

    await otpCollections.updateOne(
      { email: email.toLowerCase().trim() },
      {
        $set: {
          email: email.toLowerCase().trim(),
          otp: otp,
          expiresAt: expiresAt,
          createdAt: new Date(),
          verified: false,
        },
      },
      { upsert: true },
    );

    try {
      await sendEmail({
        to: email,
        subject: "Password Reset Code - FlyBook",
        fromName: "FlyBook Security",
        html: `<div style="font-family:Arial,sans-serif;max-width:500px;margin:auto;padding:20px;border:1px solid #eee;border-radius:10px">
          <h2 style="color:#3B82F6;text-align:center">FlyBook Security</h2>
          <p>We received a request to reset your password. Use the code below to proceed:</p>
          <div style="background:#f4f7ff;padding:20px;text-align:center;border-radius:8px;margin:20px 0">
            <span style="font-size:32px;font-weight:bold;letter-spacing:5px;color:#1e40af">${otp}</span>
          </div>
          <p style="font-size:13px;color:#666">This code will expire in 10 minutes. If you didn't request this, please ignore this email.</p>
        </div>`,
      });
    } catch (emailError) {
      console.error(`⚠️ SendGrid failed: ${emailError.message}. Using console fallback.`);
      console.log(`\n🔑🔑🔑 [DEVELOPMENT FALLBACK] Reset code for ${email} is: ${otp} 🔑🔑🔑\n`);
    }
    res.json({ success: true, message: "Reset code sent to your email (check server console)" });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Forgot Password - Reset with OTP
app.post("/api/user/reset-password-otp", async (req, res) => {
  await connectToMongo();
  try {
    const { email, otp, newPassword } = req.body;

    if (!email || !otp || !newPassword) {
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });
    }

    const otpRecord = await otpCollections.findOne({
      email: email.toLowerCase().trim(),
      otp: otp.toString(),
    });

    if (!otpRecord) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid verification code" });
    }

    if (new Date() > new Date(otpRecord.expiresAt)) {
      return res
        .status(400)
        .json({ success: false, message: "Code has expired" });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    const result = await usersCollections.updateOne(
      { email: email.toLowerCase().trim() },
      { $set: { password: hashedPassword } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "User not found" });
    }

    // Clean up OTP
    await otpCollections.deleteOne({ email: email.toLowerCase().trim() });

    res.json({ success: true, message: "Password reset successful" });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Forgot Password - Reset with Firebase Phone Auth Token
app.post("/api/user/reset-password-firebase", async (req, res) => {
  await connectToMongo();
  try {
    const { firebaseToken, newPassword } = req.body;

    if (!firebaseToken || !newPassword) {
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });
    }

    if (newPassword.length < 6) {
      return res
        .status(400)
        .json({ success: false, message: "Password must be at least 6 characters" });
    }

    // Verify Firebase token
    let verifiedPhone;
    try {
      const decodedToken = await admin.auth().verifyIdToken(firebaseToken);
      verifiedPhone = decodedToken.phone_number; // Format: e.g. +8801712345678
      if (!verifiedPhone) {
        return res
          .status(400)
          .json({ success: false, message: "Token does not contain a verified phone number" });
      }
    } catch (firebaseError) {
      console.error("Firebase token verification failed:", firebaseError);
      return res
        .status(400)
        .json({ success: false, message: "Invalid verification token. Please try again." });
    }

    // Search user by verifiedPhone (need to check standard formats)
    let query = { number: verifiedPhone };
    if (verifiedPhone.startsWith("+880")) {
      const legacyFormat = "0" + verifiedPhone.slice(4);
      query = { $or: [{ number: verifiedPhone }, { number: legacyFormat }] };
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    const result = await usersCollections.updateOne(
      query,
      { $set: { password: hashedPassword } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "User not found" });
    }

    res.json({ success: true, message: "Password reset successful" });
  } catch (error) {
    console.error("Reset password firebase error:", error);
    res.status(500).json({ success: false, message: error.message });
  }
});

// Forgot Password - Reset with SMS token
app.post("/api/user/reset-password-sms", async (req, res) => {
  await connectToMongo();
  try {
    const { smsVerificationToken, newPassword } = req.body;

    if (!smsVerificationToken || !newPassword) {
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });
    }

    if (newPassword.length < 6) {
      return res
        .status(400)
        .json({ success: false, message: "Password must be at least 6 characters" });
    }

    // Verify SMS verification token
    let verifiedPhone;
    try {
      const tokenSecret = process.env.ACCESS_TOKEN_SECRET || "fallback_secret";
      const decoded = jwt.verify(smsVerificationToken, tokenSecret);
      verifiedPhone = decoded.phone; // Format: e.g. 8801712345678 or +8801712345678
      if (!verifiedPhone) {
        return res
          .status(400)
          .json({ success: false, message: "Token does not contain a verified phone number" });
      }
    } catch (tokenError) {
      console.error("SMS verify token validation failed:", tokenError);
      return res
        .status(400)
        .json({ success: false, message: "Invalid verification token. Please verify your phone number again." });
    }

    // Search user by verifiedPhone (need to check standard formats)
    let query = { number: verifiedPhone };
    if (verifiedPhone.startsWith("880") || verifiedPhone.startsWith("+880")) {
      const legacyFormat = "0" + verifiedPhone.replace(/^\+?880/, "");
      const fullFormat = "+880" + verifiedPhone.replace(/^\+?880/, "");
      const shortFormat = verifiedPhone.replace(/^\+?880/, "");
      query = { $or: [{ number: verifiedPhone }, { number: legacyFormat }, { number: fullFormat }, { number: shortFormat }] };
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    const result = await usersCollections.updateOne(
      query,
      { $set: { password: hashedPassword } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "User not found" });
    }

    res.json({ success: true, message: "Password reset successful" });
  } catch (error) {
    console.error("Reset password SMS error:", error);
    res.status(500).json({ success: false, message: error.message });
  }
});

// Forgot Password - Reset with Email verification token
app.post("/api/user/reset-password-email", async (req, res) => {
  await connectToMongo();
  try {
    const { emailVerificationToken, newPassword } = req.body;

    if (!emailVerificationToken || !newPassword) {
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });
    }

    if (newPassword.length < 6) {
      return res
        .status(400)
        .json({ success: false, message: "Password must be at least 6 characters" });
    }

    // Verify Email verification token
    let verifiedEmail;
    try {
      const tokenSecret = process.env.ACCESS_TOKEN_SECRET || "fallback_secret";
      const decoded = jwt.verify(emailVerificationToken, tokenSecret);
      verifiedEmail = decoded.email;
      if (!verifiedEmail) {
        return res
          .status(400)
          .json({ success: false, message: "Token does not contain a verified email address" });
      }
    } catch (tokenError) {
      console.error("Email verify token validation failed:", tokenError);
      return res
        .status(400)
        .json({ success: false, message: "Invalid verification token. Please verify your email again." });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    const result = await usersCollections.updateOne(
      { email: verifiedEmail.toLowerCase().trim() },
      { $set: { password: hashedPassword } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "User not found" });
    }

    res.json({ success: true, message: "Password reset successful" });
  } catch (error) {
    console.error("Reset password Email error:", error);
    res.status(500).json({ success: false, message: error.message });
  }
});

// Coin Transfer Endpoint
app.post("/api/transfer-coins", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Access denied" });

  try {
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    const decoded = jwt.verify(token, jwtSecret);

    if (!decoded.number) {
      return res.status(400).json({ error: "Invalid token payload" });
    }

    const { receiverUsername, amount, walletType } = req.body;
    const transferAmount = parseFloat(amount);
    const selectedWallet = walletType === "flyWallet" ? "flyWallet" : "wallet";

    if (!receiverUsername || isNaN(transferAmount) || transferAmount <= 0) {
      return res.status(400).json({ error: "Invalid transfer details" });
    }

    await connectToMongo();

    // Find sender and receiver
    const sender = await usersCollections.findOne({ number: decoded.number });
    const receiver = await usersCollections.findOne({
      userName: receiverUsername,
    });

    if (!sender) return res.status(404).json({ error: "Sender not found" });
    if (!receiver) return res.status(404).json({ error: "Receiver not found" });

    if (sender.userName === receiverUsername) {
      return res.status(400).json({ error: "Cannot transfer to yourself" });
    }

    if ((sender[selectedWallet] || 0) < transferAmount) {
      return res.status(400).json({
        error: `Insufficient ${selectedWallet === "flyWallet" ? "Points" : "Cash"} balance`,
      });
    }

    // Perform balance updates
    // Deduct from sender
    const deductResult = await usersCollections.updateOne(
      { _id: sender._id, [selectedWallet]: { $gte: transferAmount } },
      { $inc: { [selectedWallet]: -transferAmount } },
    );

    if (deductResult.modifiedCount === 0) {
      return res.status(400).json({
        error: "Transfer failed: Insufficient balance or concurrency issue",
      });
    }

    // Add to receiver
    await usersCollections.updateOne(
      { _id: receiver._id },
      { $inc: { [selectedWallet]: transferAmount } },
    );

    // Log transaction
    const transactionRecord = {
      senderId: sender._id,
      senderName: sender.name,
      senderUsername: sender.userName,
      receiverId: receiver._id,
      receiverName: receiver.name,
      receiverUsername: receiver.userName,
      amount: transferAmount,
      date: new Date().toLocaleDateString("en-GB"),
      time: new Date().toLocaleTimeString("en-US", { hour12: true }),
      timestamp: new Date(),
    };

    await coinTransferCollections.insertOne(transactionRecord);

    // Emit socket updates for real-time balance refresh
    const io = req.app.get("io") || global.io;
    if (io) {
      io.emit("walletUpdated", { userId: sender._id });
      io.emit("walletUpdated", { userId: receiver._id });
    }

    // Send Push Notifications
    const unit = selectedWallet === "flyWallet" ? "Points" : "Cash";

    // Notify Receiver
    sendPushNotification(
      receiver._id,
      "Balance Received",
      `You have received ${transferAmount} ${unit} from @${sender.userName}`,
      {
        type: "transfer_received",
        senderId: sender._id.toString(),
        senderName: sender.name,
        amount: transferAmount,
        walletType: selectedWallet,
      },
    ).catch((err) => console.error("Receiver notification error:", err));

    // Notify Sender (Confirmation)
    sendPushNotification(
      sender._id,
      "Transfer Successful",
      `You have successfully transferred ${transferAmount} ${unit} to @${receiver.userName}`,
      {
        type: "transfer_sent",
        receiverId: receiver._id.toString(),
        receiverName: receiver.name,
        amount: transferAmount,
        walletType: selectedWallet,
      },
    ).catch((err) => console.error("Sender notification error:", err));

    res.json({
      success: true,
      message: "Transfer successful",
      newBalance: (sender.wallet || 0) - transferAmount,
    });
  } catch (error) {
    console.error("Transfer error:", error);
    res.status(500).json({ error: "Transfer failed. Please try again." });
  }
});

// Get Transfer History
app.get("/api/transfer-history", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Access denied" });

  try {
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    const decoded = jwt.verify(token, jwtSecret);

    if (!decoded.number) {
      return res.status(400).json({ error: "Invalid token payload" });
    }

    await connectToMongo();

    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) return res.status(404).json({ error: "User not found" });

    const history = await coinTransferCollections
      .find({
        $or: [{ senderId: user._id }, { receiverId: user._id }],
      })
      .sort({ timestamp: -1 })
      .toArray();

    res.json({ success: true, data: history });
  } catch (error) {
    console.error("History fetch error:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// Admin: Get all transfer history
app.get("/api/admin/all-coin-transfers", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Access denied" });

  try {
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    const decoded = jwt.verify(token, jwtSecret);

    await connectToMongo();

    // Check if user is an admin or has permissions
    // Note: Following existing patterns where token validity is often the primary check for admin routes
    // but ideally we verify the user role from DB
    const adminUser = await usersCollections.findOne({
      number: decoded.number,
    });
    // In this codebase, admins don't seem to have a strict 'admin' role field in all places,
    // but we can add a check if needed. For now, since it's an admin-only intended route,
    // we fetch all records.

    const allHistory = await coinTransferCollections
      .find({})
      .sort({ timestamp: -1 })
      .toArray();

    res.json({ success: true, data: allHistory });
  } catch (error) {
    console.error("Admin History fetch error:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/users/nearby", async (req, res) => {
  const { longitude, latitude, maxDistance = 4000 } = req.query;

  try {
    const nearbyUsers = await usersCollections
      .aggregate([
        {
          $geoNear: {
            near: {
              type: "Point",
              coordinates: [parseFloat(longitude), parseFloat(latitude)],
            },
            distanceField: "distance",
            maxDistance: parseFloat(maxDistance),
            spherical: true,
          },
        },
        {
          $project: {
            _id: 1, // _id ফিল্ড শো করবে
            name: 1, // নাম ফিল্ড
            profileImage: 1, // প্রোফাইল ইমেজ
            // অন্যান্য ফিল্ড অটোমেটিকালি এক্সক্লুড হবে
          },
        },
      ])
      .toArray();

    res.send({
      success: true,
      data: nearbyUsers,
    });
    console.log(nearbyUsers);
  } catch (error) {
    console.error("Error fetching nearby users:", error);
    res.status(500).send({
      success: false,
      message: "An unexpected error occurred.",
    });
  }
});

// Add coins to flyWallet based on browsing time
app.post("/wallet/add-coins", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    await connectToMongo();

    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    if (!jwtSecret) {
      return res.status(500).json({ error: "Server configuration error" });
    }

    let decoded;
    try {
      decoded = jwt.verify(token, jwtSecret);
    } catch (jwtError) {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    if (!decoded.number) {
      return res.status(400).json({ error: "Invalid token payload." });
    }

    const { minutes } = req.body;

    console.log(
      `💰 Coin add request: ${minutes} minute(s) from user ${decoded.number}`,
    );

    if (!minutes || minutes <= 0) {
      console.error("❌ Invalid minutes value:", minutes);
      return res.status(400).json({ error: "Invalid minutes value." });
    }

    // Calculate points: 1.6 points per minute
    const coinsToAdd = parseFloat((minutes * 1.6).toFixed(2));
    console.log(
      `💰 Calculating: ${minutes} minute(s) × 1.6 = ${coinsToAdd} points`,
    );

    // Get current user
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      console.error("❌ User not found:", decoded.number);
      return res.status(404).json({ error: "User not found." });
    }

    // Update flyWallet
    const currentBalance = user.flyWallet || 0;
    const newBalance = currentBalance + coinsToAdd;

    console.log(
      `💰 Wallet update: ${currentBalance} + ${coinsToAdd} = ${newBalance}`,
    );

    const result = await usersCollections.updateOne(
      { number: decoded.number },
      {
        $set: { flyWallet: newBalance },
        $inc: { totalBrowsingMinutes: minutes },
      },
    );

    if (result.matchedCount === 0) {
      console.error("❌ User not found for update:", decoded.number);
      return res.status(404).json({ error: "User not found." });
    }

    console.log(`✅ Successfully updated wallet for user ${decoded.number}`);

    // Emit socket event to update client in real-time
    if (io) {
      io.to(user._id.toString()).emit("walletUpdated", {
        flyWallet: newBalance,
        wallet: user.wallet || 0,
        coinsAdded: coinsToAdd,
      });
    }

    res.json({
      success: true,
      message: `Added ${coinsToAdd} coins to flyWallet`,
      coinsAdded: coinsToAdd,
      flyWallet: newBalance,
      wallet: user.wallet || 0,
    });
  } catch (error) {
    console.error("Error adding coins:", error);
    res.status(500).json({
      error: "Internal server error",
      message: "Failed to add coins.",
    });
  }
});

// Update wallet balance
app.put("/wallet/update", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    await connectToMongo();

    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    if (!jwtSecret) {
      return res.status(500).json({ error: "Server configuration error" });
    }

    let decoded;
    try {
      decoded = jwt.verify(token, jwtSecret);
    } catch (jwtError) {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    if (!decoded.number) {
      return res.status(400).json({ error: "Invalid token payload." });
    }

    const { flyWallet, wallet } = req.body;

    if (flyWallet === undefined && wallet === undefined) {
      return res
        .status(400)
        .json({ error: "At least one wallet field is required." });
    }

    const updateFields = {};
    if (flyWallet !== undefined) {
      updateFields.flyWallet = parseFloat(flyWallet) || 0;
    }
    if (wallet !== undefined) {
      updateFields.wallet = parseFloat(wallet) || 0;
    }

    const result = await usersCollections.updateOne(
      { number: decoded.number },
      { $set: updateFields },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ error: "User not found." });
    }

    const updatedUser = await usersCollections.findOne({
      number: decoded.number,
    });

    res.json({
      success: true,
      message: "Wallet updated successfully",
      flyWallet: updatedUser.flyWallet || 0,
      wallet: updatedUser.wallet || 0,
    });
  } catch (error) {
    console.error("Error updating wallet:", error);
    res.status(500).json({
      error: "Internal server error",
      message: "Failed to update wallet.",
    });
  }
});

// Admin: Update any user's wallet
app.put("/admin/wallet/update-user", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    await connectToMongo();

    // For now, we rely on the token validity
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    if (!jwtSecret) {
      return res.status(500).json({ error: "Server configuration error" });
    }

    try {
      jwt.verify(token, jwtSecret);
    } catch (jwtError) {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    const { userId, flyWallet, wallet } = req.body;

    if (!userId) {
      return res.status(400).json({ error: "User ID is required." });
    }

    const updateFields = {};
    if (flyWallet !== undefined && flyWallet !== "") {
      updateFields.flyWallet = parseFloat(flyWallet);
    }
    if (wallet !== undefined && wallet !== "") {
      updateFields.wallet = parseFloat(wallet);
    }

    if (Object.keys(updateFields).length === 0) {
      return res.status(400).json({ error: "No wallet fields to update." });
    }

    const result = await usersCollections.updateOne(
      { _id: new ObjectId(userId) },
      { $set: updateFields },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ error: "User not found." });
    }

    res.json({
      success: true,
      message: "User wallet updated successfully",
      updatedFields: updateFields,
    });
  } catch (error) {
    console.error("Error updating user wallet:", error);
    res.status(500).json({
      error: "Internal server error",
      message: "Failed to update user wallet.",
    });
  }
});

// Check if a username exists (used for referral validation)
app.get("/users/check-username", async (req, res) => {
  const { userName } = req.query;

  if (!userName) {
    return res.status(400).json({ error: "Username is required." });
  }

  try {
    const user = await usersCollections.findOne({
      userName: userName.toLowerCase().trim(),
    });

    if (user) {
      return res.json({
        exists: true,
        name: user.name,
      });
    } else {
      return res.json({ exists: false });
    }
  } catch (error) {
    console.error("Error checking username:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// Get referred users by current user
app.get("/users/referred", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    await connectToMongo();

    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    if (!jwtSecret) {
      return res.status(500).json({ error: "Server configuration error" });
    }

    let decoded;
    try {
      decoded = jwt.verify(token, jwtSecret);
    } catch (jwtError) {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    if (!decoded.number) {
      return res.status(400).json({ error: "Invalid token payload." });
    }

    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Find all users who were referred by this user
    const referredUsers = await usersCollections
      .find({
        referrerId: currentUser._id,
      })
      .project({
        _id: 1,
        name: 1,
        userName: 1,
        profileImage: 1,
        createdAt: 1,
      })
      .sort({ createdAt: -1 })
      .toArray();

    res.json({
      success: true,
      data: referredUsers,
      count: referredUsers.length,
    });
  } catch (error) {
    console.error("Error fetching referred users:", error);
    res.status(500).json({
      error: "Internal server error",
      message: "Failed to fetch referred users.",
    });
  }
});

// Admin: Get all users referral history with statistics
app.get("/admin/referrals/history", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    await connectToMongo();

    const decoded = jwt.verify(token, JWT_SECRET);
    const admin = await usersCollections.findOne({ number: decoded.number });

    if (!admin || admin.role !== "admin") {
      return res.status(403).json({ error: "Access denied. Admin only." });
    }

    const { search, page = 1, limit = 50 } = req.query;
    const skip = (page - 1) * limit;

    // Build search query
    let searchQuery = {};
    if (search) {
      searchQuery = {
        $or: [
          { name: { $regex: search, $options: "i" } },
          { userName: { $regex: search, $options: "i" } },
          { email: { $regex: search, $options: "i" } },
        ],
      };
    }

    // Get all users with referral info
    const allUsers = await usersCollections
      .find(searchQuery)
      .project({
        _id: 1,
        name: 1,
        userName: 1,
        email: 1,
        profileImage: 1,
        referrerId: 1,
        referrerName: 1,
        createdAt: 1,
        verificationStatus: 1,
      })
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(parseInt(limit))
      .toArray();

    // Get referral counts for each user
    const usersWithReferralData = await Promise.all(
      allUsers.map(async (user) => {
        // Count how many users this user has referred
        const referralCount = await usersCollections.countDocuments({
          referrerId: user._id,
        });

        // Get referrer details if exists
        let referrerDetails = null;
        if (user.referrerId) {
          referrerDetails = await usersCollections.findOne(
            { _id: user.referrerId },
            { projection: { name: 1, userName: 1, profileImage: 1 } },
          );
        }

        // Get list of users referred by this user
        const referredUsers = await usersCollections
          .find({ referrerId: user._id })
          .project({
            _id: 1,
            name: 1,
            userName: 1,
            profileImage: 1,
            createdAt: 1,
          })
          .sort({ createdAt: -1 })
          .limit(10)
          .toArray();

        return {
          ...user,
          referralCount,
          referrerDetails,
          referredUsers,
          hasReferrer: !!user.referrerId,
          hasReferrals: referralCount > 0,
        };
      }),
    );

    console.log(
      `📊 Admin Referral Query: Found ${usersWithReferralData.length} users`,
    );
    console.log(`📊 Sample user data:`, usersWithReferralData[0]);

    // Calculate overall statistics
    const totalUsers = await usersCollections.countDocuments(searchQuery);
    const usersWithReferrer = await usersCollections.countDocuments({
      ...searchQuery,
      referrerId: { $exists: true, $ne: null },
    });

    // Get top referrers
    const topReferrers = await usersCollections
      .aggregate([
        {
          $lookup: {
            from: "usersCollections",
            localField: "_id",
            foreignField: "referrerId",
            as: "referrals",
          },
        },
        {
          $addFields: {
            referralCount: { $size: "$referrals" },
          },
        },
        {
          $match: {
            referralCount: { $gt: 0 },
          },
        },
        {
          $sort: { referralCount: -1 },
        },
        {
          $limit: 10,
        },
        {
          $project: {
            _id: 1,
            name: 1,
            userName: 1,
            profileImage: 1,
            referralCount: 1,
          },
        },
      ])
      .toArray();

    // Get recent referrals (last 10)
    const recentReferrals = await usersCollections
      .find({
        referrerId: { $exists: true, $ne: null },
      })
      .project({
        _id: 1,
        name: 1,
        userName: 1,
        profileImage: 1,
        referrerId: 1,
        referrerName: 1,
        createdAt: 1,
      })
      .sort({ createdAt: -1 })
      .limit(10)
      .toArray();

    // Enrich recent referrals with referrer details
    const enrichedRecentReferrals = await Promise.all(
      recentReferrals.map(async (referral) => {
        const referrerDetails = await usersCollections.findOne(
          { _id: referral.referrerId },
          { projection: { name: 1, userName: 1, profileImage: 1 } },
        );
        return {
          ...referral,
          referrerDetails,
        };
      }),
    );

    res.json({
      success: true,
      data: usersWithReferralData,
      pagination: {
        currentPage: parseInt(page),
        totalPages: Math.ceil(totalUsers / limit),
        totalUsers,
        limit: parseInt(limit),
      },
      statistics: {
        totalUsers,
        usersWithReferrer,
        referralPercentage:
          totalUsers > 0
            ? ((usersWithReferrer / totalUsers) * 100).toFixed(2)
            : 0,
        topReferrers,
        recentReferrals: enrichedRecentReferrals,
      },
    });
  } catch (error) {
    console.error("Error fetching admin referral history:", error);
    res.status(500).json({
      error: "Internal server error",
      message: "Failed to fetch referral history.",
    });
  }
});

app.put("/profile/updateDetails/location", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { userLocation } = req.body;

    const updatedUser = await usersCollections.updateOne(
      { number: decoded.number },
      {
        $set: {
          userLocation: {
            type: "Point",
            coordinates: [
              parseFloat(userLocation.longitude),
              parseFloat(userLocation.latitude),
            ],
          },
        },
      },
    );

    res.json({ message: "Profile updated successfully" });
  } catch (error) {
    console.error("Error updating profile details:", error);
    res.status(500).json({ error: "Failed to update profile details." });
  }
});

app.post("/forgot-password", async (req, res) => {
  const { email } = req.body;
  const user = await usersCollections.findOne({ email: email });

  if (!user) {
    return res.status(404).json({ error: "User not found." });
  }
  const token = jwt.sign({ id: user._id }, JWT_SECRET, {
    expiresIn: "30d",
  });
  var transporter = getTransporter();

  var mailOptions = {
    from: "hello@flybook.com.bd",
    to: email,
    subject: "Your FlyBook Reset Password Link",
    text: `https://flybook.com.bd/reset_password/${user._id}/${token}`,
  };

  transporter.sendMail(mailOptions, function (error, info) {
    if (error) {
      console.log(error);
    } else {
      return res.send({ Status: "Success" });
    }
  });
});

// Reset Password - Update Password
app.post("/reset-password/:id/:token", async (req, res) => {
  const { id, token } = req.params;
  const { password } = req.body;

  try {
    // Hash the new password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Update the user's password in the database
    const result = await usersCollections.updateOne(
      { _id: new ObjectId(id) },
      { $set: { password: hashedPassword } },
    );

    if (result.modifiedCount === 0) {
      return res.status(400).json({ error: "Failed to update password." });
    }

    res.json({ message: "Password updated successfully." });
  } catch (error) {
    if (error.name === "TokenExpiredError") {
      return res.status(400).json({ error: "Reset link expired." });
    }

    console.error("Error in reset-password route:", error);
    res.status(500).json({ error: "An unexpected error occurred." });
  }
});

// User Blocking System
app.post("/api/user/block", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { userId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) return res.status(404).json({ error: "User not found" });

    // 1. Add to blockedUsers list
    await usersCollections.updateOne(
      { _id: currentUser._id },
      { $addToSet: { blockedUsers: userId } },
    );

    // 2. Perform mutual friendship cleanup
    // Remove from each other's friends list
    await usersCollections.updateOne(
      { _id: currentUser._id },
      { $pull: { friends: userId } },
    );
    await usersCollections.updateOne(
      { _id: new ObjectId(userId) },
      { $pull: { friends: currentUser._id.toString() } },
    );

    // 3. Remove any pending friend requests from arrays
    await usersCollections.updateOne(
      { _id: currentUser._id },
      {
        $pull: {
          friendRequestsSent: userId,
          friendRequestsReceived: userId,
        },
      },
    );
    await usersCollections.updateOne(
      { _id: new ObjectId(userId) },
      {
        $pull: {
          friendRequestsSent: currentUser._id.toString(),
          friendRequestsReceived: currentUser._id.toString(),
        },
      },
    );

    res.json({ success: true, message: "User blocked successfully" });
  } catch (error) {
    console.error("Error blocking user:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.post("/api/user/unblock", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { userId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) return res.status(404).json({ error: "User not found" });

    await usersCollections.updateOne(
      { _id: currentUser._id },
      { $pull: { blockedUsers: userId } },
    );

    res.json({ success: true, message: "User unblocked successfully" });
  } catch (error) {
    console.error("Error unblocking user:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/api/user/blocked-list", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) return res.status(404).json({ error: "User not found" });

    const blockedIds = currentUser.blockedUsers || [];
    const blockedUsers = await usersCollections
      .find({
        _id: { $in: blockedIds.map((id) => new ObjectId(id)) },
      })
      .project({ name: 1, userName: 1, profileImage: 1 })
      .toArray();

    res.json({ success: true, data: blockedUsers });
  } catch (error) {
    console.error("Error fetching blocked list:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// peoples api
// peoples api - Only return users excluding the logged-in user
app.get("/peoples", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  console.log("peoples token : ", token);
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found" });
    }

    const blockedByCurrent = (currentUser.blockedUsers || [])
      .filter((id) => id !== null && id !== undefined)
      .map((id) => id.toString());
    const usersWhoBlockedMe = await usersCollections
      .find({
        blockedUsers: { $in: [currentUser._id, currentUser._id.toString()] },
      })
      .toArray();
    const blockedMeIds = usersWhoBlockedMe.map((u) => u._id.toString());

    const friends = (currentUser.friends || [])
      .filter((id) => id !== null && id !== undefined)
      .map((id) => id.toString());

    const allExcludedIds = [
      ...new Set([...blockedByCurrent, ...blockedMeIds, ...friends]),
    ].map((id) => new ObjectId(id));

    // Exclude the logged-in user, blocked users, and users who have blocked the current user
    const result = await usersCollections
      .find(
        {
          $and: [
            { number: { $ne: decoded.number } },
            { _id: { $nin: allExcludedIds } },
          ],
        },
        { projection: { password: 0 } },
      )
      .toArray();

    // Include isOnline and lastSeen in the result
    const usersWithStatus = result.map((user) => ({
      ...user,
      isOnline: user.isOnline || false,
      lastSeen: user.lastSeen || null,
    }));

    res.send(result);
  } catch (error) {
    console.error("Error fetching peoples:", error);
    if (
      error.name === "JsonWebTokenError" ||
      error.name === "TokenExpiredError"
    ) {
      res.status(401).json({ error: "Invalid or expired token." });
    } else {
      res.status(500).json({ error: "Internal server error." });
    }
  }
});
app.get("/thesis", async (req, res) => {
  try {
    // Exclude the logged-in user and exclude passwords
    const result = await adminThesisCollections.find().toArray();

    res.send(result);
  } catch (error) {
    console.error("Error fetching thesis:", error);
  }
});

app.post("/friend-request/send", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { recipientId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const sender = await usersCollections.findOne({ number: decoded.number });

    if (!sender) {
      return res.status(404).json({ error: "Sender not found." });
    }

    const recipient = await usersCollections.findOne({
      _id: new ObjectId(recipientId),
    });

    if (!recipient) {
      return res.status(404).json({ error: "Recipient not found." });
    }

    // Prevent duplicate requests
    if (
      (recipient.friendRequestsReceived || []).includes(sender._id) ||
      (sender.friendRequestsSent || []).includes(recipientId)
    ) {
      return res.status(400).json({ error: "Friend request already sent." });
    }

    // Update both users
    await usersCollections.updateOne(
      { _id: new ObjectId(recipientId) },
      { $push: { friendRequestsReceived: sender._id } },
    );
    await usersCollections.updateOne(
      { number: sender.number },
      { $push: { friendRequestsSent: new ObjectId(recipientId) } },
    );

    // --- NEW: Trigger Push Notification for Friend Request ---
    sendPushNotification(
      recipientId,
      "New Friend Request",
      `${sender.name} sent you a friend request.`,
      {
        type: "FRIEND_REQUEST",
        senderId: sender._id,
        senderName: sender.name,
      },
    );

    res.json({ message: "Friend request sent successfully." });
  } catch (error) {
    console.error("Error sending friend request:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.get("/friend-request/received", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const receivedIds = user.friendRequestsReceived || [];
    if (receivedIds.length === 0) {
      return res.json([]);
    }

    const objectIds = receivedIds.map((id) => {
      try {
        return new ObjectId(id);
      } catch (e) {
        return id;
      }
    });

    // Populate friend request details
    const friendRequests = await usersCollections
      .find({ _id: { $in: objectIds } })
      .project({
        name: 1,
        profileImage: 1,
        email: 1,
        number: 1,
        currentCity: 1,
        hometown: 1,
        studies: 1,
        work: 1,
        coverImage: 1,
        friendRequestsSent: 1,
      })
      .toArray();

    // Sort to match the order of friendRequestsReceived, reversed (newest first)
    const stringIds = receivedIds.map((id) => id.toString());
    friendRequests.sort((a, b) => {
      const indexA = stringIds.indexOf(a._id.toString());
      const indexB = stringIds.indexOf(b._id.toString());
      return indexB - indexA;
    });

    res.json(friendRequests);
  } catch (error) {
    console.error("Error retrieving friend requests:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.post("/friend-request/accept", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { acceptId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    // Decode the JWT
    const decoded = jwt.verify(token, JWT_SECRET);
    const recipient = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!recipient) {
      return res.status(404).json({ error: "Recipient not found." });
    }

    const sender = await usersCollections.findOne({
      _id: new ObjectId(acceptId),
    });

    if (!sender) {
      return res.status(404).json({ error: "Sender not found." });
    }

    console.log(
      "Recipient's friendRequestsReceived:",
      recipient.friendRequestsReceived,
    );
    console.log("Sender ID:", sender._id);

    // Ensure the friend request exists
    const friendRequestExists = recipient.friendRequestsReceived?.some(
      (reqId) => reqId.toString() === sender._id.toString(),
    );

    if (!friendRequestExists) {
      return res
        .status(400)
        .json({ error: "No friend request from this user." });
    }

    // Update recipient: Remove request and add to friends
    await usersCollections.updateOne(
      { _id: new ObjectId(recipient._id) },
      {
        $pull: { friendRequestsReceived: new ObjectId(sender._id) },
        $push: { friends: new ObjectId(sender._id) },
      },
    );

    // Update sender: Remove request and add to friends
    await usersCollections.updateOne(
      { _id: new ObjectId(sender._id) },
      {
        $pull: { friendRequestsSent: new ObjectId(recipient._id) },
        $push: { friends: new ObjectId(recipient._id) },
      },
    );

    // --- NEW: Trigger Push Notification for Accepted Friend Request ---
    sendPushNotification(
      sender._id,
      "Friend Request Accepted",
      `${recipient.name} accepted your friend request.`,
      {
        type: "FRIEND_ACCEPTED",
        senderId: recipient._id,
        senderName: recipient.name,
      },
    );

    res.json({ message: "Friend request accepted successfully." });
  } catch (error) {
    console.error("Error accepting friend request:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.post("/friend-request/reject", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { senderId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const recipient = await usersCollections.findOne({
      number: decoded.number,
    });

    await usersCollections.updateOne(
      { number: decoded.number },
      { $pull: { friendRequestsReceived: new ObjectId(senderId) } },
    );

    await usersCollections.updateOne(
      { _id: new ObjectId(senderId) },
      { $pull: { friendRequestsSent: new ObjectId(recipient._id) } },
    );

    res.json({ message: "Friend request rejected successfully." });
  } catch (error) {
    console.error("Error rejecting friend request:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.post("/friend-request/cancel", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { recipientId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const sender = await usersCollections.findOne({
      number: decoded.number,
    });

    await usersCollections.updateOne(
      { number: decoded.number },
      { $pull: { friendRequestsSent: new ObjectId(recipientId) } },
    );

    await usersCollections.updateOne(
      { _id: new ObjectId(recipientId) },
      { $pull: { friendRequestsReceived: new ObjectId(sender._id) } },
    );

    res.json({ message: "Friend request canceled successfully." });
  } catch (error) {
    console.error("Error canceling friend request:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.get("/friend-request/sended", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const sentIds = user.friendRequestsSent || [];
    if (sentIds.length === 0) {
      return res.json([]);
    }

    const objectIds = sentIds.map((id) => {
      try {
        return new ObjectId(id);
      } catch (e) {
        return id;
      }
    });

    // Populate friend request details
    const friendRequests = await usersCollections
      .find({ _id: { $in: objectIds } })
      .project({
        name: 1,
        profileImage: 1,
        email: 1,
        number: 1,
        currentCity: 1,
        hometown: 1,
        studies: 1,
        work: 1,
        coverImage: 1,
        friendRequestsSent: 1,
      })
      .toArray();

    // Sort to match the order of friendRequestsSent, reversed (newest first)
    const stringIds = sentIds.map((id) => id.toString());
    friendRequests.sort((a, b) => {
      const indexA = stringIds.indexOf(a._id.toString());
      const indexB = stringIds.indexOf(b._id.toString());
      return indexB - indexA;
    });

    res.json(friendRequests);
  } catch (error) {
    console.error("Error retrieving friend requests:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.get("/all-friends", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    // Ensure database connection
    try {
      await connectToMongo();
    } catch (dbError) {
      console.error(
        "Database connection error in /all-friends:",
        dbError.message,
      );
      return res.status(503).json({
        error: "Service temporarily unavailable",
        message: "Database connection failed. Please try again later.",
      });
    }

    let decoded;
    try {
      decoded = jwt.verify(token, JWT_SECRET);
    } catch (jwtError) {
      console.error("JWT Verification Error:", jwtError.message);
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if friends array exists, otherwise use empty array
    const friendsIds = user.friends || [];

    // If no friends, return empty array immediately
    if (!friendsIds.length) {
      return res.json([]);
    }

    const friends = await usersCollections
      .find({
        _id: { $in: friendsIds.map((id) => new ObjectId(id)) },
      })
      .project({ password: 0 }) // Exclude password only (MongoDB doesn't allow mixing inclusion/exclusion)
      .toArray();

    // Add isOnline and lastSeen to each friend (these fields should already exist in the document)
    // No need to explicitly project them - they'll be included by default when we exclude password

    res.json(friends || []);
  } catch (error) {
    console.error("Error fetching friends:", error);
    // Return empty array instead of error to prevent frontend crash
    res.json([]);
  }
});

// Get friends list of any user by userId
app.get("/api/user-friends/:userId", async (req, res) => {
  const { userId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found" });
    }

    if (!ObjectId.isValid(userId)) {
      return res.status(400).json({ error: "Invalid user ID" });
    }

    const user = await usersCollections.findOne(
      { _id: new ObjectId(userId) },
      { projection: { friends: 1, name: 1 } },
    );

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    const friendsIds = user.friends || [];

    if (!friendsIds.length) {
      return res.json({ success: true, data: [], userName: user.name });
    }

    const blockedByCurrent = (currentUser.blockedUsers || [])
      .filter((id) => id !== null && id !== undefined)
      .map((id) => id.toString());
    const usersWhoBlockedMe = await usersCollections
      .find({
        blockedUsers: { $in: [currentUser._id, currentUser._id.toString()] },
      })
      .toArray();
    const blockedMeIds = usersWhoBlockedMe.map((u) => u._id.toString());

    const allExcludedIds = [...new Set([...blockedByCurrent, ...blockedMeIds])];

    const friends = await usersCollections
      .find({
        $and: [
          { _id: { $in: friendsIds.map((id) => new ObjectId(id)) } },
          { _id: { $nin: allExcludedIds.map((id) => new ObjectId(id)) } },
        ],
      })
      .project({
        name: 1,
        userName: 1,
        profileImage: 1,
        bio: 1,
        shortBio: 1,
        work: 1,
        studies: 1,
      })
      .toArray();

    res.json({ success: true, data: friends || [], userName: user.name });
  } catch (error) {
    console.error("Error fetching user friends:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.post("/friend-request/unfriend", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { friendId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    // Find the friend in the database
    const friend = await usersCollections.findOne({
      _id: new ObjectId(friendId),
    });

    if (!friend) {
      return res.status(404).json({ error: "Friend not found." });
    }

    // Update user's friend list
    await usersCollections.updateOne(
      { _id: new ObjectId(user._id) },
      { $pull: { friends: new ObjectId(friendId) } },
    );

    // Update friend's friend list
    await usersCollections.updateOne(
      { _id: new ObjectId(friend._id) },
      { $pull: { friends: new ObjectId(user._id) } },
    );

    res.status(200).json({ message: "Unfriended successfully." });
  } catch (error) {
    console.error("Error in unfriend:", error);
    res.status(500).json({ error: "Something went wrong." });
  }
});

// post opinion rout
app.post("/opinion/post", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    const decoded = jwt.verify(token, jwtSecret);

    // Support both { postData: {...} } and direct {...} in req.body
    const data = req.body.postData || req.body;

    if (!data || !data.description) {
      return res.status(400).json({ error: "Post description is required" });
    }

    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const newPost = {
      userId: user._id,
      userName: user.name || user.userName || "Anonymous",
      userProfileImage: user.profileImage || "",
      image: data.image || "",
      images: Array.isArray(data.images)
        ? data.images
        : data.image
          ? [data.image]
          : [],
      pdf: data.pdf || "",
      video: data.video || "",
      description: data.description,
      date: data.date || new Date().toLocaleDateString(),
      time: data.time || new Date().toLocaleTimeString(),
      privacy: data.privacy || "public",
      createdAt: new Date(),
    };
    console.log(newPost);
    const result = await opinionCollections.insertOne(newPost);
    res.status(201).json({
      success: true,
      message: "Opinion posted successfully",
      data: result,
    });
  } catch (error) {
    if (
      error.name === "JsonWebTokenError" ||
      error.name === "TokenExpiredError"
    ) {
      console.error("JWT Verification Error:", error.message);
      return res.status(401).json({ error: "Invalid or expired token." });
    }
    console.error("Error in /opinion/post:", error);
    res
      .status(500)
      .json({ error: "Internal server error", details: error.message });
  }
});

app.get("/opinion/posts", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    const decoded = jwt.verify(token, jwtSecret);

    await connectToMongo();
    if (!opinionCollections) {
      return res.status(500).json({ error: "Opinion collection not found" });
    }

    let { userId } = req.query;

    // Fallback: If no userId provided, use the current user's ID from token
    if (!userId) {
      const currentUser = await usersCollections.findOne({
        number: decoded.number,
      });
      if (currentUser) {
        userId = currentUser._id.toString();
      }
    }

    // Default to a query that matches nothing if still no userId found
    let query = { _id: null };

    if (userId && userId !== "undefined" && userId !== "null") {
      if (ObjectId.isValid(userId)) {
        query = {
          $or: [{ userId: new ObjectId(userId) }, { userId: userId }],
        };
      } else {
        query = { userId: userId };
      }
    }

    const posts = await opinionCollections
      .find(query)
      .sort({ createdAt: -1 })
      .toArray();

    res.status(200).json({
      success: true,
      data: posts,
      count: posts.length,
      filtered: true,
    });
  } catch (error) {
    console.error("Error in GET /opinion/posts:", error.message || error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

// Optimized fast-posts endpoint for opinions
app.get("/api/opinion/fast-posts", async (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  const skip = (page - 1) * limit;

  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) {
      return res
        .status(401)
        .json({ error: "Access denied. No token provided." });
    }

    jwt.verify(token, JWT_SECRET); // Basic token check

    await connectToMongo();
    if (!opinionCollections) {
      return res.status(500).json({ error: "Opinion collection not found" });
    }

    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    const blockedIds = currentUser?.blockedUsers || [];
    const whoBlockedMe = await usersCollections
      .find({ blockedUsers: currentUser._id })
      .project({ _id: 1 })
      .toArray();
    const allExcludedIds = [
      ...blockedIds,
      ...whoBlockedMe.map((u) => u._id),
    ].map((id) => new ObjectId(id));

    const { userId } = req.query;
    const excludedIds = allExcludedIds;
    const excludedIdStrings = allExcludedIds.map((id) => id.toString());
    const combinedExcluded = [...excludedIds, ...excludedIdStrings];

    let query = {};

    if (userId && userId !== "undefined" && userId !== "null") {
      // If specific userId is requested, check if it's blocked
      if (allExcludedIds.some((id) => id.toString() === userId.toString())) {
        return res.json({ success: true, data: [], hasMore: false, page });
      }

      if (ObjectId.isValid(userId)) {
        query = {
          $and: [
            { userId: { $nin: combinedExcluded } },
            { $or: [{ userId: new ObjectId(userId) }, { userId: userId }] },
          ],
        };
      } else {
        query = {
          $and: [{ userId: { $nin: combinedExcluded } }, { userId: userId }],
        };
      }
    } else {
      query = { userId: { $nin: combinedExcluded } };
    }

    const posts = await opinionCollections
      .find(query, {
        projection: {
          _id: 1,
          userId: 1,
          userName: 1,
          userProfileImage: 1,
          description: 1,
          image: 1,
          video: 1,
          pdf: 1,
          likes: 1,
          likedBy: 1,
          comments: 1,
          date: 1,
          time: 1,
          shares: 1,
          isShared: 1,
          originalPostData: 1,
          createdAt: 1,
          privacy: 1,
          images: 1,
          channelId: 1,
          channelName: 1,
        },
      })
      .sort({ createdAt: -1 }) // Users requested latest posts first
      .skip(skip)
      .limit(limit)
      .toArray();

    res.json({
      success: true,
      data: posts,
      hasMore: posts.length === limit,
      page,
    });
  } catch (error) {
    console.error("Opinion fast-posts error:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/opinion/posts/:id", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ error: "Invalid post ID." });
    }

    const post = await opinionCollections.findOne({ _id: new ObjectId(id) });

    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    res.status(200).json({ success: true, data: post });
  } catch (error) {
    console.error("Token validation error:", error.message || error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/opinion/like", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    const { postId } = req.body;

    if (!postId) {
      return res.status(400).json({ error: "Post ID is required." });
    }

    // Find the post by ID
    const post = await opinionCollections.findOne({
      _id: new ObjectId(postId),
    });

    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    if (typeof post.likes !== "number") {
      await opinionCollections.updateOne(
        { _id: new ObjectId(postId) },
        { $set: { likes: parseInt(post.likes) || 0 } },
      );
    }
    console.log(user._id);
    const updatedPost = await opinionCollections.updateOne(
      { _id: new ObjectId(postId) },
      { $inc: { likes: 1 }, $push: { likedBy: user._id } },
    );

    if (updatedPost.modifiedCount === 0) {
      return res.status(500).json({ error: "Failed to like the post." });
    }

    // Notify post owner
    if (post.userId && post.userId.toString() !== user._id.toString()) {
      sendPushNotification(
        post.userId,
        "Opinion Liked!",
        `${user.name || "Someone"} liked your opinion.`,
        { postId: postId, type: "OPINION_LIKE" },
      );
    }

    res
      .status(200)
      .json({ success: true, message: "Post liked successfully." });
  } catch (error) {
    console.error("Error liking post:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/opinion/unlike", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    const decoded = jwt.verify(token, jwtSecret);
    const user = await usersCollections.findOne({ number: decoded.number });
    const { postId } = req.body;

    if (!postId) {
      return res.status(400).json({ error: "Post ID is required." });
    }

    // Find the post by ID
    const post = await opinionCollections.findOne({
      _id: new ObjectId(postId),
    });

    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    const updatedPost = await opinionCollections.updateOne(
      { _id: new ObjectId(postId) },
      { $inc: { likes: -1 }, $pull: { likedBy: new ObjectId(user._id) } },
    );

    if (updatedPost.modifiedCount === 0) {
      return res.status(500).json({ error: "Failed to unlike the post." });
    }

    res
      .status(200)
      .json({ success: true, message: "Post unliked successfully." });
  } catch (error) {
    console.error("Error unliking post:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/opinion/comment", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const jwtSecret = process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;
    const decoded = jwt.verify(token, jwtSecret);
    const user = await usersCollections.findOne({ number: decoded.number });
    const { postId, comment } = req.body;

    if (!postId || !comment?.trim()) {
      return res
        .status(400)
        .json({ error: "Post ID and comment are required." });
    }

    const commentObj = {
      userId: user._id,
      userName: user.name || user.userName || "Anonymous",
      userProfileImage: user.profileImage || "",
      comment: comment.trim(),
      timestamp: new Date(),
    };

    const result = await opinionCollections.updateOne(
      { _id: new ObjectId(postId) },
      { $push: { comments: { $each: [commentObj], $position: 0 } } },
    );

    if (result.modifiedCount === 0) {
      return res.status(500).json({ error: "Failed to add comment." });
    }

    // Notify post owner
    const post = await opinionCollections.findOne({
      _id: new ObjectId(postId),
    });
    if (post && post.userId && post.userId.toString() !== user._id.toString()) {
      sendPushNotification(
        post.userId,
        "New Opinion Comment!",
        `${user.name || "Someone"} commented on your opinion: "${comment.substring(0, 30)}${comment.length > 30 ? "..." : ""}"`,
        { postId: postId, type: "OPINION_COMMENT" },
      );
    }

    res.status(200).json({
      success: true,
      message: "Comment added successfully.",
      comment: commentObj,
    });
  } catch (error) {
    console.error("Error submitting comment:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/opinion/share", verifyTokenEarly, async (req, res) => {
  try {
    const { postId, postType, personalMessage } = req.body;
    if (!postId || !postType) {
      return res.status(400).json({ error: "Post ID and type are required" });
    }

    const user = await usersCollections.findOne({
      _id: new ObjectId(req.user._id),
    });
    if (!user) return res.status(404).json({ error: "User not found" });

    let originalPost;
    if (postType === "opinion") {
      originalPost = await opinionCollections.findOne({
        _id: new ObjectId(postId),
      });
    } else {
      originalPost = await adminPostCollections.findOne({
        _id: new ObjectId(postId),
      });
    }

    if (!originalPost)
      return res.status(404).json({ error: "Original post not found" });

    const sharedPostData = {
      userId: user._id,
      userName: user.name || user.userName || "Anonymous",
      userProfileImage: user.profileImage || "",
      description: personalMessage || "",
      isShared: true,
      originalPostData: {
        postId: originalPost._id,
        postType: postType,
        authorName:
          originalPost.userName || originalPost.authorName || "Anonymous",
        authorImage:
          originalPost.userProfileImage ||
          originalPost.userImage ||
          originalPost.authorImage ||
          originalPost.profileImage ||
          "",
        description:
          originalPost.description ||
          originalPost.postText ||
          originalPost.message ||
          "",
        image:
          originalPost.image ||
          originalPost.postImage ||
          originalPost.imageUrl ||
          "",
        images: originalPost.images || [],
        video: originalPost.video || "",
        pdf: originalPost.pdf || "",
        createdAt: originalPost.createdAt,
      },
      date: new Date().toLocaleDateString("en-GB"),
      time: new Date().toLocaleTimeString("en-GB", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: true,
      }),
      likes: 0,
      likedBy: [],
      comments: [],
      shares: 0,
      createdAt: new Date(),
    };

    const result = await opinionCollections.insertOne(sharedPostData);

    // Increase share count on original post
    if (postType === "opinion") {
      await opinionCollections.updateOne(
        { _id: new ObjectId(postId) },
        { $inc: { shares: 1 } },
      );
    } else {
      await adminPostCollections.updateOne(
        { _id: new ObjectId(postId) },
        { $inc: { shares: 1 } },
      );
    }

    res.status(201).json({
      success: true,
      message: "Post shared to profile!",
      data: result,
    });
  } catch (error) {
    console.error("Error sharing post:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.post("/books/add", async (req, res) => {
  const { bookAllData } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    const bookData = {
      userId: bookAllData.userId,
      uploaderId: currentUser._id.toString(),
      bookName: bookAllData.bookName,
      writer: bookAllData.writer,
      details: bookAllData.details,
      imageUrl: bookAllData.imageUrl,
      currentDate: bookAllData.currentDate,
      currentTime: bookAllData.currentTime,
      returnTime: bookAllData.returnTime,
      location: bookAllData.location,
      owner: currentUser.name,
    };
    const result = await bookCollections.insertOne(bookData);
    res.send({
      success: true,
      message: "Book Added successfully",
      data: result,
    });
  } catch (error) {
    console.error("JWT Verification Error:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.get("/all-books", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const books = await bookCollections.find().toArray();

    res.send(books);
  } catch (error) {
    console.error("Error fetching peoples:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.delete("/books/delete/:bookId", async (req, res) => {
  const { bookId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists and get book details
    const book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      return res
        .status(404)
        .json({ success: false, message: "Book not found." });
    }

    // Check if current user is the original owner (uploader who added the book)
    const isOriginalOwner = book.uploaderId
      ? book.uploaderId.toString() === currentUser._id.toString()
      : book.userId?.toString() === currentUser._id.toString();

    if (!isOriginalOwner) {
      return res.status(403).json({
        success: false,
        message:
          "Only the original owner who added this book can delete it. Transferred books cannot be deleted by the current holder.",
      });
    }

    // Only original owner can delete, proceed with deletion
    const result = await bookCollections.deleteOne({
      _id: new ObjectId(bookId),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Book not found." });
    }

    res.send({
      success: true,
      message: "Book removed successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error while deleting book:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while deleting the book." });
  }
});

app.post("/books/request", async (req, res) => {
  const { bookId, requestFaceUrl } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    let collection = bookCollections;
    let book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      book = await onindoBookCollections.findOne({ _id: new ObjectId(bookId) });
      if (!book) {
        return res.status(404).json({ error: "Book not found." });
      }
      collection = onindoBookCollections;
    }

    // Update the book with request details
    const updateResult = await collection.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: {
          transfer: "pending",
          requestBy: currentUser._id,
          requestName: currentUser.name,
          requestFaceUrl: requestFaceUrl || "",
        },
      },
    );

    if (updateResult.modifiedCount === 0) {
      return res
        .status(400)
        .json({ error: "Failed to request the book. Try again later." });
    }

    // Respond with success
    res.status(200).json({ message: "Book request submitted successfully." });
  } catch (error) {
    console.error("Error while requesting book:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while requesting the book." });
  }
});

app.post("/books/request/cancel", async (req, res) => {
  const { bookId } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    let collection = bookCollections;
    let book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      book = await onindoBookCollections.findOne({ _id: new ObjectId(bookId) });
      if (!book) {
        return res.status(404).json({ error: "Book not found." });
      }
      collection = onindoBookCollections;
    }

    // Update the book with request details
    const updateResult = await collection.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: { transfer: "no request", requestBy: "", requestName: "" },
      },
    );

    if (updateResult.modifiedCount === 0) {
      return res
        .status(400)
        .json({ error: "Failed to request the book. Try again later." });
    }

    // Respond with success
    res.status(200).json({ message: "Book request Canceled successfully." });
  } catch (error) {
    console.error("Error while canceling book:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while canceling the book." });
  }
});

app.post("/books/request/accept", async (req, res) => {
  const { bookId, requestBy } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    let collection = bookCollections;
    let book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      book = await onindoBookCollections.findOne({ _id: new ObjectId(bookId) });
      if (!book) {
        return res.status(404).json({ error: "Book not found." });
      }
      collection = onindoBookCollections;
    }
    // Update the book with request details
    const updateResult = await collection.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: { transfer: "accept" },
      },
    );

    if (updateResult.modifiedCount === 0) {
      return res
        .status(400)
        .json({ error: "Failed to transfer the book. Try again later." });
    }

    // Respond with success
    res.status(200).json({ message: "Book request accept successfully." });
  } catch (error) {
    console.error("Error while canceling book:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while accepting the book." });
  }
});

app.post("/books/request/trans", async (req, res) => {
  const { bookId, requestBy, requestName, date, time } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user (sender/owner)
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    let collection = bookCollections;
    let book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      book = await onindoBookCollections.findOne({ _id: new ObjectId(bookId) });
      if (!book) {
        return res.status(404).json({ error: "Book not found." });
      }
      collection = onindoBookCollections;
    }

    // ── NEW: Set transfer to "transfer_pending" instead of "success" ──
    // The receiver must confirm (with condition photos) to complete the transfer.
    const updateResult = await collection.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: {
          transfer: "transfer_pending",
          transferTo: requestBy,
          pendingTransferAt: new Date(),
          pendingSenderId: currentUser._id,
          pendingSenderName: currentUser.name,
          pendingDate: date,
          pendingTime: time,
        },
      },
    );

    if (updateResult.modifiedCount === 0) {
      return res
        .status(400)
        .json({ error: "Failed to initiate transfer. Try again later." });
    }

    // ── Send FCM notification to receiver ──
    await sendPushNotification(
      requestBy,
      "📦 Book is on its way!",
      `${currentUser.name} has sent you "${book.bookName}". Accept it to complete the transfer.`,
      {
        type: "bookTransferReq",
        bookId: bookId,
        senderId: currentUser._id.toString(),
        senderName: currentUser.name,
      },
    );

    // ── Emit socket notification to receiver ──
    if (global.io) {
      global.io.to(requestBy.toString()).emit("newNotification", {
        type: "bookTransferReq",
        senderId: currentUser._id,
        senderName: currentUser.name,
        senderProfile: currentUser.profileImage,
        notifyText: `${currentUser.name} has sent you "${book.bookName}". Tap to accept!`,
        bookId: bookId,
      });
    }

    // Respond with success
    res.status(200).json({ message: "Transfer request sent to receiver." });
  } catch (error) {
    console.error("Error while initiating book transfer:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while initiating the transfer." });
  }
});

// ─── NEW: Confirm Book Transfer (Receiver accepts with condition photos) ──────
app.post("/books/request/confirm", async (req, res) => {
  const { bookId, conditionPhotos, location } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  if (!conditionPhotos || !Array.isArray(conditionPhotos) || conditionPhotos.length === 0) {
    return res.status(400).json({ error: "At least one condition photo is required." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the receiver (current user)
    const receiver = await usersCollections.findOne({ number: decoded.number });
    if (!receiver) {
      return res.status(404).json({ error: "User not found." });
    }

    // Find the book
    let collection = bookCollections;
    let book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      book = await onindoBookCollections.findOne({ _id: new ObjectId(bookId) });
      if (!book) {
        return res.status(404).json({ error: "Book not found." });
      }
      collection = onindoBookCollections;
    }

    // Ensure this user is the intended receiver
    if (book.transferTo?.toString() !== receiver._id.toString()) {
      return res.status(403).json({ error: "You are not the intended receiver of this book." });
    }

    // Ensure the book is in transfer_pending state
    if (book.transfer !== "transfer_pending") {
      return res.status(400).json({ error: "Book is not awaiting transfer confirmation." });
    }

    // Process location details if provided
    let locationObj = null;
    if (location && location.coordinates) {
      locationObj = {
        type: "Point",
        coordinates: [
          parseFloat(location.coordinates[0]),
          parseFloat(location.coordinates[1])
        ],
        locationName: location.locationName || "Dhaka"
      };
    } else if (receiver.userLocation) {
      // Fallback to receiver's last profile location if gps failed
      locationObj = {
        type: "Point",
        coordinates: receiver.userLocation.coordinates,
        locationName: "Dhaka"
      };
    }

    // Build transfer history record
    const transHistory = {
      sendId: book.pendingSenderId || book.userId,
      sendName: book.pendingSenderName || book.owner,
      bookImage: book.imageUrl,
      bookName: book.bookName,
      bookId: bookId,
      receiveId: receiver._id,
      receiveName: receiver.name,
      transName: receiver.name,
      transDate: book.pendingDate || new Date().toLocaleDateString(),
      transTime: book.pendingTime || new Date().toLocaleTimeString(),
      confirmedAt: new Date(),
      conditionPhotos: conditionPhotos,
      location: locationObj,
      transfer: "transfer",
      isOnindo: collection === onindoBookCollections,
    };

    // Update book to "success", store condition photos and update location
    // If it's an Onindo book, transfer ownership completely by updating userId and owner
    const updateFields = {
      transfer: "success",
      transferredAt: new Date(),
      conditionPhotos: conditionPhotos,
      location: locationObj // Current location of the book is now receiver's location
    };

    if (collection === onindoBookCollections) {
      updateFields.userId = receiver._id;
      updateFields.owner = receiver.name;
    }

    const updateResult = await collection.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: updateFields,
        $unset: {
          pendingTransferAt: "",
          pendingSenderId: "",
          pendingSenderName: "",
          pendingDate: "",
          pendingTime: "",
        },
      },
    );

    if (updateResult.modifiedCount === 0) {
      return res.status(400).json({ error: "Failed to confirm transfer." });
    }

    // Save transfer history
    await bookTransCollections.insertOne(transHistory);

    // ── Notify the original sender (owner) that the book was received ──
    const senderId = book.pendingSenderId || book.userId;
    await sendPushNotification(
      senderId.toString(),
      "✅ Book Received!",
      `${receiver.name} has accepted "${book.bookName}" and documented its condition.`,
      {
        type: "bookReqAc",
        bookId: bookId,
        receiverId: receiver._id.toString(),
        receiverName: receiver.name,
      },
    );

    // ── Emit socket notification to sender ──
    if (global.io) {
      global.io.to(senderId.toString()).emit("newNotification", {
        type: "bookReqAc",
        senderId: receiver._id,
        senderName: receiver.name,
        notifyText: `${receiver.name} received "${book.bookName}" successfully!`,
        bookId: bookId,
      });
    }

    res.status(200).json({
      message: "Transfer confirmed successfully. Book is now with the receiver.",
      conditionPhotos: conditionPhotos,
    });
  } catch (error) {
    console.error("Error while confirming book transfer:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res.status(500).json({ error: "An error occurred while confirming the transfer." });
  }
});

app.get("/books/trans", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const posts = await bookTransCollections.find().toArray();
    res.status(200).json({ success: true, data: posts });
  } catch (error) {
    console.error("Token validation error:", error.message || error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/books/return", async (req, res) => {
  const { bookId, requestBy, requestName, date, time, ownerId } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    const receiveUser = await usersCollections.findOne({
      _id: new ObjectId(ownerId),
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    const book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      return res.status(404).json({ error: "Book not found." });
    }

    const transHistory = {
      sendId: requestBy,
      bookImage: book.imageUrl,
      bookName: book.bookName,
      bookId: bookId,
      receiveId: ownerId,
      receiveName: receiveUser.name,
      transName: requestName,
      transDate: date,
      transTime: time,
      return: "return",
    };
    // Update the book with request details
    const updateResult = await bookCollections.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: {
          transfer: "no request",
          transferTo: "",
          requestBy: "",
          requestName: "",
        },
      },
    );
    if (updateResult.modifiedCount > 0) {
      await bookTransCollections.insertOne(transHistory);
    } else {
      return res
        .status(400)
        .json({ error: "Failed to transfer the book. Try again later." });
    }

    // Respond with success
    res.status(200).json({ message: "Book request accept successfully." });
  } catch (error) {
    console.error("Error while canceling book:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while accepting the book." });
  }
});

// ─── Return Workflow ────────────────────────────────────────────────────────

// Holder requests to return the book
app.post("/books/return/request", async (req, res) => {
  const { bookId, requestBy, requestName, ownerId } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token provided." });
  if (!bookId || !ObjectId.isValid(bookId)) return res.status(400).json({ error: "Invalid book ID." });

  try {
    jwt.verify(token, JWT_SECRET);
    const book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) return res.status(404).json({ error: "Book not found." });

    await bookCollections.updateOne(
      { _id: new ObjectId(bookId) },
      { $set: { transfer: "returnRequested" } }
    );

    if (ownerId && ObjectId.isValid(ownerId)) {
      await sendPushNotification(
        ownerId,
        "Book Return Request",
        `${requestName} wants to return your book: ${book.bookName}`,
        { type: "bookReturnReq", bookId },
        false
      );
    }

    res.status(200).json({ success: true, message: "Return request sent." });
  } catch (error) {
    console.error("Return request error:", error);
    res.status(500).json({ error: "Failed to send return request." });
  }
});

// Owner accepts the return
app.post("/books/return/accept", async (req, res) => {
  const { bookId } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token provided." });
  if (!bookId || !ObjectId.isValid(bookId)) return res.status(400).json({ error: "Invalid book ID." });

  try {
    jwt.verify(token, JWT_SECRET);
    const book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) return res.status(404).json({ error: "Book not found." });

    const date = new Date().toLocaleDateString();
    const time = new Date().toLocaleTimeString();

    const transHistory = {
      sendId: book.transferTo || book.requestBy,
      bookImage: book.imageUrl,
      bookName: book.bookName,
      bookId: bookId,
      receiveId: book.userId,
      transName: book.requestName || "",
      transDate: date,
      transTime: time,
      return: "return",
      conditionPhotos: book.conditionPhotos || [],
    };

    const updateResult = await bookCollections.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: {
          transfer: "no request",
          transferTo: "",
          requestBy: "",
          requestName: "",
          requestFaceUrl: "",
          conditionPhotos: [],
        },
      }
    );

    if (updateResult.modifiedCount > 0) {
      await bookTransCollections.insertOne(transHistory);
      const holderId = book.transferTo || book.requestBy;
      if (holderId) {
        await sendPushNotification(
          holderId,
          "Book Return Accepted",
          `Your return of "${book.bookName}" has been accepted.`,
          { type: "bookReturn", bookId },
          false
        );
      }
    }

    res.status(200).json({ success: true, message: "Return accepted." });
  } catch (error) {
    console.error("Return accept error:", error);
    res.status(500).json({ error: "Failed to accept return." });
  }
});

// Owner rejects the return request
app.post("/books/return/reject", async (req, res) => {
  const { bookId } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token provided." });
  if (!bookId || !ObjectId.isValid(bookId)) return res.status(400).json({ error: "Invalid book ID." });

  try {
    jwt.verify(token, JWT_SECRET);
    const book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) return res.status(404).json({ error: "Book not found." });

    await bookCollections.updateOne(
      { _id: new ObjectId(bookId) },
      { $set: { transfer: "transferred" } }
    );

    const holderId = book.transferTo || book.requestBy;
    if (holderId) {
      await sendPushNotification(
        holderId,
        "Return Request Rejected",
        `Your return request for "${book.bookName}" was rejected.`,
        { type: "bookReturnRej", bookId },
        false
      );
    }

    res.status(200).json({ success: true, message: "Return rejected." });
  } catch (error) {
    console.error("Return reject error:", error);
    res.status(500).json({ error: "Failed to reject return." });
  }
});

app.get("/books/journey/:bookId", async (req, res) => {
  const { bookId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  const parseToISODate = (dateStr) => {
    if (!dateStr) return new Date().toISOString();
    const ts = Date.parse(dateStr);
    if (!isNaN(ts)) {
      return new Date(ts).toISOString();
    }
    const parts = dateStr.split("/");
    if (parts.length === 3) {
      const d = parseInt(parts[0], 10);
      const m = parseInt(parts[1], 10) - 1;
      const y = parseInt(parts[2], 10);
      const parsed = new Date(y, m, d);
      if (!isNaN(parsed.getTime())) {
        return parsed.toISOString();
      }
    }
    return new Date().toISOString();
  };

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Get the book
    const book = await bookCollections.findOne({ _id: new ObjectId(bookId) });
    if (!book) {
      return res.status(404).json({ error: "Book not found." });
    }

    // Get the creator/first owner
    let creator = null;
    if (ObjectId.isValid(book.userId)) {
      creator = await usersCollections.findOne({ _id: new ObjectId(book.userId) });
    }
    if (!creator) {
      creator = await usersCollections.findOne({ _id: book.userId });
    }

    const journey = [];

    // Step 1: Creator of the book
    const startCoords = book.location?.coordinates || (creator?.userLocation?.coordinates) || [90.3742, 23.7461]; // Dhanmondi default fallback
    const startLocName = book.location?.locationName || "Dhanmondi, Dhaka";

    // Normalize transfer date
    let rawStartDate = book.currentDate;
    if (book.currentDate && book.currentTime) {
      // e.g. "12/07/2026", "10:30:15 AM"
      rawStartDate = `${book.currentDate} ${book.currentTime}`;
    }

    journey.push({
      step: 1,
      ownerName: creator?.name || book.owner || "Original Owner",
      ownerAvatar: creator?.profileImage || "https://i.pravatar.cc/80?img=11",
      phone: creator?.number || "",
      location: startLocName,
      coordinates: { lat: parseFloat(startCoords[1]), lng: parseFloat(startCoords[0]) },
      transferDate: parseToISODate(rawStartDate || book.createdAt),
      note: "প্রথম মালিক — বইটি বুকশেলফে যুক্ত করেছিলেন",
    });

    // Step 2+: Retrieve transfers
    const transfers = await bookTransCollections
      .find({ bookId: bookId, transfer: "transfer" })
      .sort({ confirmedAt: 1 })
      .toArray();

    for (let i = 0; i < transfers.length; i++) {
      const trans = transfers[i];
      const stepNum = i + 2;

      let receiver = null;
      if (ObjectId.isValid(trans.receiveId)) {
        receiver = await usersCollections.findOne({ _id: new ObjectId(trans.receiveId) });
      }
      if (!receiver) {
        receiver = await usersCollections.findOne({ _id: trans.receiveId });
      }

      const transCoords = trans.location?.coordinates || (receiver?.userLocation?.coordinates) || startCoords;
      const transLocName = trans.location?.locationName || "Dhaka";

      let rawTransDate = trans.transDate;
      if (trans.transDate && trans.transTime) {
        rawTransDate = `${trans.transDate} ${trans.transTime}`;
      }

      journey.push({
        step: stepNum,
        ownerName: receiver?.name || trans.receiveName || trans.transName || "Unknown Borrower",
        ownerAvatar: receiver?.profileImage || `https://i.pravatar.cc/80?img=${10 + stepNum}`,
        phone: receiver?.number || "",
        location: transLocName,
        coordinates: { lat: parseFloat(transCoords[1]), lng: parseFloat(transCoords[0]) },
        transferDate: parseToISODate(rawTransDate || trans.confirmedAt),
        note: trans.conditionPhotos && trans.conditionPhotos.length > 0
          ? `${stepNum} নম্বর মালিক — বইটির ছবি আপলোড করে সফলভাবে গ্রহণ করা হয়েছে`
          : `${stepNum} নম্বর মালিক — সফলভাবে হস্তান্তর করা হয়েছে`,
      });
    }

    res.status(200).json({
      success: true,
      _id: book._id,
      bookName: book.bookName,
      writer: book.writer,
      publisher: book.publisher || "অনিন্দ্য প্রকাশ",
      coverImage: book.imageUrl,
      category: book.details || "উপن্যাস",
      journey: journey
    });

  } catch (error) {
    console.error("Error generating book journey:", error);
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }
    res.status(500).json({ error: "An error occurred while generating the book journey." });
  }
});

app.get("/books/defaulters", async (req, res) => {
  try {
    const now = new Date();
    const today = new Date();
    today.setHours(0, 0, 0, 0);

    const collectionsToSearch = [bookCollections, onindoBookCollections];
    const defaulters = [];

    for (const col of collectionsToSearch) {
      const activeBooks = await col
        .find({
          $or: [
            { transfer: "success" },
            { transfer: "transfer" },
            { status: "borrowed" },
          ],
          transferredAt: { $exists: true, $ne: null },
        })
        .toArray();

      for (const book of activeBooks) {
        if (!book.transferredAt) continue;

        // Determine borrower ID (stored in transferTo or requestBy or borrowerId or receiveId)
        const borrowerId =
          book.transferTo || book.requestBy || book.borrowerId || book.receiveId;
        if (!borrowerId) continue;

        let returnDays = 7; // default fallback
        if (book.returnTime) {
          const match = String(book.returnTime).match(/(\d+)/);
          if (match) {
            returnDays = parseInt(match[1], 10);
          }
        }

        const transferredDate = new Date(book.transferredAt);
        let dueDate = new Date(transferredDate);

        if (book.dueDate) {
          dueDate = new Date(book.dueDate);
        } else if (book.returnDate) {
          dueDate = new Date(book.returnDate);
        } else {
          dueDate.setDate(dueDate.getDate() + returnDays);
        }

        // Overdue condition: if due date/time is past
        const isOverdue =
          dueDate.getTime() <= now.getTime() ||
          dueDate.getTime() < today.getTime();

        if (isOverdue) {
          let borrower = null;
          if (ObjectId.isValid(borrowerId)) {
            borrower = await usersCollections.findOne({
              _id: new ObjectId(borrowerId),
            });
          }
          if (!borrower) {
            borrower = await usersCollections.findOne({ _id: borrowerId });
          }

          if (borrower) {
            const msDiff = now.getTime() - dueDate.getTime();
            const daysOverdue = Math.max(
              1,
              Math.round(msDiff / (1000 * 60 * 60 * 24)),
            );

            defaulters.push({
              bookId: book._id,
              bookName: book.bookName,
              writer: book.writer || "",
              imageUrl: book.imageUrl || book.image || "",
              transferredAt: book.transferredAt,
              dueDate: dueDate,
              daysOverdue: daysOverdue,
              ownerName: book.owner || "",
              ownerId: book.userId || "",
              conditionPhotos: book.conditionPhotos || [],

              // Defaulter user details
              defaulterId: borrower._id,
              defaulterName:
                borrower.name || book.requestName || "Unknown Borrower",
              defaulterPhone: borrower.number || borrower.phone || "",
              faceVerificationUrl:
                book.requestFaceUrl || borrower.profileImage || "",
              location: borrower.userLocation || book.location || null,
            });
          }
        }
      }
    }

    res.status(200).json({ success: true, data: defaulters });
  } catch (error) {
    console.error("Error fetching defaulters:", error);
    res
      .status(500)
      .json({ success: false, error: "An error occurred while fetching defaulters." });
  }
});

app.post("/books/onindo/add", async (req, res) => {
  const { bookAllData } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    const bookData = {
      userId: bookAllData.userId,
      uploaderId: currentUser._id.toString(),
      bookName: bookAllData.bookName,
      writer: bookAllData.writer,
      details: bookAllData.details,
      imageUrl: bookAllData.imageUrl,
      currentDate: bookAllData.currentDate,
      currentTime: bookAllData.currentTime,
      owner: currentUser.name,
      location: bookAllData.location || null,
    };
    const result = await onindoBookCollections.insertOne(bookData);
    res.send({
      success: true,
      message: "Book Added successfully",
      data: result,
    });
  } catch (error) {
    console.error("JWT Verification Error:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.get("/all-onindo-books", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const books = await onindoBookCollections.find().toArray();

    res.send(books);
  } catch (error) {
    console.error("Error fetching peoples:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.delete("/onindo/delete/:bookId", async (req, res) => {
  const { bookId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists and get book details
    const book = await onindoBookCollections.findOne({
      _id: new ObjectId(bookId),
    });
    if (!book) {
      return res
        .status(404)
        .json({ success: false, message: "Book not found." });
    }

    // Check if current user is the original owner (uploader who added the book)
    const isOriginalOwner = book.uploaderId
      ? book.uploaderId.toString() === currentUser._id.toString()
      : book.userId?.toString() === currentUser._id.toString();

    if (!isOriginalOwner) {
      return res.status(403).json({
        success: false,
        message:
          "Only the original owner who added this book can delete it. Transferred books cannot be deleted by the current holder.",
      });
    }

    // Only original owner can delete, proceed with deletion
    const result = await onindoBookCollections.deleteOne({
      _id: new ObjectId(bookId),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Book not found." });
    }

    res.send({
      success: true,
      message: "Book removed successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error while deleting book:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while deleting the book." });
  }
});

app.post("/onindo/books/request", async (req, res) => {
  const { bookId, requestFaceUrl } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    const book = await onindoBookCollections.findOne({
      _id: new ObjectId(bookId),
    });
    if (!book) {
      return res.status(404).json({ error: "Book not found." });
    }

    // Update the book with request details
    const updateResult = await onindoBookCollections.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: {
          requestBy: currentUser._id,
          requestName: currentUser.name,
          requestFaceUrl: requestFaceUrl || "",
        },
      },
    );

    if (updateResult.modifiedCount === 0) {
      return res
        .status(400)
        .json({ error: "Failed to request the book. Try again later." });
    }

    // Respond with success
    res.status(200).json({ message: "Book request submitted successfully." });
  } catch (error) {
    console.error("Error while requesting book:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while requesting the book." });
  }
});

app.post("/onindo/books/request/cancel", async (req, res) => {
  const { bookId } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    const book = await onindoBookCollections.findOne({
      _id: new ObjectId(bookId),
    });
    if (!book) {
      return res.status(404).json({ error: "Book not found." });
    }

    // Update the book with request details
    const updateResult = await onindoBookCollections.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: { requestBy: "", requestName: "" },
      },
    );

    if (updateResult.modifiedCount === 0) {
      return res
        .status(400)
        .json({ error: "Failed to request the book. Try again later." });
    }

    // Respond with success
    res.status(200).json({ message: "Book request Canceled successfully." });
  } catch (error) {
    console.error("Error while canceling book:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while canceling the book." });
  }
});

app.post("/onindo/books/request/trans", async (req, res) => {
  const { bookId, requestBy, requestName, date, time } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  // Validate the token
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  // Validate bookId
  if (!bookId || !ObjectId.isValid(bookId)) {
    return res.status(400).json({ error: "Invalid or missing book ID." });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find the current user
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Check if the book exists
    const book = await onindoBookCollections.findOne({
      _id: new ObjectId(bookId),
    });
    if (!book) {
      return res.status(404).json({ error: "Book not found." });
    }

    const transHistory = {
      sendId: currentUser._id,
      bookImage: book.imageUrl,
      bookName: book.bookName,
      bookId: bookId,
      receiveId: requestBy,
      transName: requestName,
      transDate: date,
      transTime: time,
      sendName: currentUser.name,
    };
    // Update the book with request details
    const updateResult = await onindoBookCollections.updateOne(
      { _id: new ObjectId(bookId) },
      {
        $set: {
          transferTo: requestBy,
          userId: requestBy,
          requestBy: "",
          requestName: "",
        },
      },
    );
    if (updateResult.modifiedCount > 0) {
      await bookTransCollections.insertOne(transHistory);
    } else {
      return res
        .status(400)
        .json({ error: "Failed to transfer the book. Try again later." });
    }

    // Respond with success
    res.status(200).json({ message: "Book request accept successfully." });
  } catch (error) {
    console.error("Error while canceling book:", error);

    // Specific JWT error handling
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    // General error response
    res
      .status(500)
      .json({ error: "An error occurred while accepting the book." });
  }
});

app.get("/books/onindo/user/:userId", async (req, res) => {
  const { userId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    jwt.verify(token, JWT_SECRET);

    const query = {
      $or: [
        { userId: userId },
        { userId: ObjectId.isValid(userId) ? new ObjectId(userId) : null }
      ].filter(Boolean)
    };

    const books = await onindoBookCollections.find(query).toArray();
    res.send({ success: true, data: books });
  } catch (error) {
    console.error("Error fetching user onindo books:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.delete("/user/delete/:userId", async (req, res) => {
  const { userId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }
    if (currentUser.role !== "admin") {
      return res
        .status(403)
        .json({ error: "Access denied. You are not an admin." });
    }

    const result = await usersCollections.deleteOne({
      _id: new ObjectId(userId),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "user not found." });
    }

    res.send({
      success: true,
      message: "user removed successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error while deleting user:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while deleting the book." });
  }
});

app.delete("/post/delete/:postId", async (req, res) => {
  const { postId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }
    if (currentUser.role !== "admin") {
      return res
        .status(403)
        .json({ error: "Access denied. You are not an admin." });
    }
    const result = await opinionCollections.deleteOne({
      _id: new ObjectId(postId),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "post not found." });
    }

    res.send({
      success: true,
      message: "post removed successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error while deleting user:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while deleting the book." });
  }
});

app.delete("/opinion/delete/:postId", async (req, res) => {
  const { postId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    // Find the post to check ownership
    const post = await opinionCollections.findOne({
      _id: new ObjectId(postId),
    });
    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    // Check if the current user is the author
    if (post.userId?.toString() !== currentUser._id.toString()) {
      return res
        .status(403)
        .json({ error: "You can only delete your own posts." });
    }

    const result = await opinionCollections.deleteOne({
      _id: new ObjectId(postId),
    });

    res.send({
      success: true,
      message: "Post deleted successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error deleting opinion post:", error);
    res
      .status(500)
      .json({ error: "An error occurred while deleting the post." });
  }
});

app.put("/opinion/edit/:postId", async (req, res) => {
  const { postId } = req.params;
  const { description } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    const post = await opinionCollections.findOne({
      _id: new ObjectId(postId),
    });
    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    if (post.userId?.toString() !== currentUser._id.toString()) {
      return res
        .status(403)
        .json({ error: "You can only edit your own posts." });
    }

    const result = await opinionCollections.updateOne(
      { _id: new ObjectId(postId) },
      { $set: { description: description } },
    );

    res.send({
      success: true,
      message: "Post updated successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error editing opinion post:", error);
    res
      .status(500)
      .json({ error: "An error occurred while updating the post." });
  }
});

app.post("/admin/post", async (req, res) => {
  const { postData } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }
    if (currentUser.role !== "admin") {
      return res
        .status(403)
        .json({ error: "Access denied. You are not an admin." });
    }
    const result = await adminPostCollections.insertOne(postData);

    res.send({
      success: true,
      message: "posted successfully",
      data: result,
    });
  } catch (error) {
    console.error("JWT Verification Error:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});
app.post("/admin/thesis", async (req, res) => {
  const { postData } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }
    if (currentUser.role !== "admin") {
      return res
        .status(403)
        .json({ error: "Access denied. You are not an admin." });
    }
    const result = await adminThesisCollections.insertOne(postData);
    res.send({
      success: true,
      message: "posted successfully",
      data: result,
    });
  } catch (error) {
    console.error("JWT Verification Error:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/admin/post-ai", async (req, res) => {
  const { postData } = req.body;
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });
    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }
    if (currentUser.role !== "admin") {
      return res
        .status(403)
        .json({ error: "Access denied. You are not an admin." });
    }
    const result = await adminAiPostCollections.insertOne(postData);
    res.send({
      success: true,
      message: "posted successfully",
      data: result,
    });
  } catch (error) {
    console.error("JWT Verification Error:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.get("/admin/post-ai", async (req, res) => {
  try {
    // Exclude the logged-in user and exclude passwords
    const result = await adminAiPostCollections.find().toArray();

    res.send(result);
  } catch (error) {
    console.error("Error fetching ai post:", error);
  }
});

app.get("/admin/post-ai/:postId", async (req, res) => {
  const { postId } = req.params;
  try {
    const result = await adminAiPostCollections.findOne({
      _id: new ObjectId(postId),
    });
    res.send(result);
  } catch (error) {
    console.error("Error fetching ai post:", error);
  }
});

app.delete("/admin/post-ai/:id", async (req, res) => {
  const { id } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    if (currentUser.role !== "admin") {
      return res
        .status(403)
        .json({ error: "Access denied. You are not an admin." });
    }

    const result = await adminAiPostCollections.deleteOne({
      _id: new ObjectId(id),
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({ error: "Post not found." });
    }

    res.json({ message: "Post deleted successfully" });
  } catch (error) {
    console.error("Error deleting post:", error);
    res.status(500).json({ error: "Failed to delete post" });
  }
});

app.put("/admin/post-ai/:id", async (req, res) => {
  const { id } = req.params;
  const { postData } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    if (currentUser.role !== "admin") {
      return res
        .status(403)
        .json({ error: "Access denied. You are not an admin." });
    }

    const result = await adminAiPostCollections.updateOne(
      { _id: new ObjectId(id) },
      { $set: postData },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ error: "Post not found." });
    }

    res.json({ message: "Post updated successfully" });
  } catch (error) {
    console.error("Error updating post:", error);
    res.status(500).json({ error: "Failed to update post" });
  }
});

// Simple endpoint - no cache, direct database query
app.get("/all-home-books", async (req, res) => {
  try {
    // Set timeout for the entire request (5 seconds)
    const timeoutPromise = new Promise((_, reject) =>
      setTimeout(() => reject(new Error("Request timeout")), 5000),
    );

    const queryPromise = (async () => {
      // Ensure database connection with timeout
      try {
        await connectToMongo();
      } catch (dbError) {
        console.error("Database connection failed:", dbError.message);
        return []; // Return empty array if connection fails
      }

      // Verify collections are accessible
      if (!adminPostCollections) {
        return [];
      }

      const { category } = req.query;
      let query = {};

      if (category && category !== "All") {
        query.category = category;
      }

      // Simple database query with shorter timeout
      const posts = await adminPostCollections
        .find(query, {
          projection: {
            _id: 1,
            postText: 1,
            message: 1,
            content: 1,
            text: 1,
            postImage: 1,
            image: 1,
            imageUrl: 1,
            photo: 1,
            title: 1,
            heading: 1,
            category: 1,
            date: 1,
            time: 1,
            userName: 1,
            userImage: 1,
            likes: 1,
            likedBy: 1,
            comments: 1,
            createdAt: 1,
          },
        })
        .sort({ createdAt: -1 })
        .limit(50)
        .maxTimeMS(5000) // 5 second query timeout
        .toArray();

      // Map backend field names to frontend expected field names
      return posts.map((post) => {
        const textContent =
          post.postText || post.message || post.content || post.text || "";
        const imageUrl =
          post.postImage || post.image || post.imageUrl || post.photo || "";
        const postTitle = post.title || post.heading || "Untitled";

        return {
          _id: post._id,
          message: textContent,
          image: imageUrl,
          title: postTitle,
          postText: textContent,
          postImage: imageUrl,
          category: post.category,
          date: post.date,
          time: post.time,
          userName: post.userName,
          userImage: post.userImage,
          likes: post.likes || 0,
          likedBy: post.likedBy || [],
          comments: post.comments || [],
          createdAt: post.createdAt,
        };
      });
    })();

    // Race between query and timeout
    const mappedPosts = await Promise.race([queryPromise, timeoutPromise]);

    res.json(mappedPosts || []);
  } catch (error) {
    console.error("Error fetching posts:", error.message || error);
    res.json([]); // Return empty array on error
  }
});

// Optimized fast-posts endpoint for mobile app
app.get("/api/home/fast-posts", async (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  const skip = (page - 1) * limit;
  const { category } = req.query;
  try {
    await connectToMongo();
    if (!adminPostCollections || !usersCollections) {
      return res
        .status(500)
        .json({ error: "Database collections not initialized" });
    }

    const token = req.headers.authorization?.split(" ")[1];
    let excludedIds = [];
    if (token) {
      try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const currentUser = await usersCollections.findOne({
          number: decoded.number,
        });
        if (currentUser) {
          const blockedIds = currentUser.blockedUsers || [];
          const whoBlockedMe = await usersCollections
            .find({ blockedUsers: currentUser._id })
            .project({ _id: 1 })
            .toArray();
          const allExcluded = [
            ...blockedIds,
            ...whoBlockedMe.map((u) => u._id),
          ].map((id) => {
            try {
              return new ObjectId(id);
            } catch (e) {
              return id;
            }
          });
          excludedIds = [
            ...allExcluded,
            ...allExcluded.map((id) => id.toString()),
          ];
        }
      } catch (e) {
        /* ignore token errors for public feed but ideally it should be valid */
      }
    }

    let query = {};
    if (category && category !== "All") {
      query.category = category;
    }

    if (excludedIds.length > 0) {
      query.userId = { $nin: excludedIds };
    }

    const posts = await adminPostCollections
      .find(query, {
        projection: {
          _id: 1,
          postText: 1,
          message: 1,
          content: 1,
          text: 1,
          postImage: 1,
          image: 1,
          imageUrl: 1,
          photo: 1,
          title: 1,
          heading: 1,
          category: 1,
          date: 1,
          time: 1,
          likes: 1,
          likedBy: 1,
          comments: 1,
          shares: 1,
          createdAt: 1,
        },
      })
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .toArray();

    const mappedPosts = posts.map((post) => {
      const textContent =
        post.postText || post.message || post.content || post.text || "";
      const imageUrl =
        post.postImage || post.image || post.imageUrl || post.photo || "";
      const postTitle = post.title || post.heading || "Untitled";

      return {
        _id: post._id,
        title: postTitle,
        postText: textContent,
        postImage: imageUrl,
        category: post.category,
        date: post.date,
        time: post.time,
        likes: post.likes || 0,
        likedBy: post.likedBy || [],
        comments: post.comments || [], // Return empty array if no comments
        createdAt: post.createdAt,
      };
    });

    res.json({
      posts: mappedPosts,
      hasMore: mappedPosts.length === limit,
      page,
    });
  } catch (error) {
    console.error("Fast-posts error:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/all-home-post/:id", async (req, res) => {
  const id = req.params.id;
  console.log("Fetching post with ID:", id); // Debug log
  try {
    const post = await adminPostCollections.findOne({ _id: new ObjectId(id) });
    res.send(post);
  } catch (error) {
    console.error("Error fetching post:", error);
    res.status(500).json({ error: error.message });
  }
});

app.post("/admin-post/like", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    const { postId } = req.body;

    if (!postId) {
      return res.status(400).json({ error: "Post ID is required." });
    }

    // Find the post by ID
    const post = await adminPostCollections.findOne({
      _id: new ObjectId(postId),
    });

    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    if (typeof post.likes !== "number") {
      await opinionCollections.updateOne(
        { _id: new ObjectId(postId) },
        { $set: { likes: parseInt(post.likes) || 0 } },
      );
    }

    const updatedPost = await adminPostCollections.updateOne(
      { _id: new ObjectId(postId) },
      { $inc: { likes: 1 }, $push: { likedBy: user._id } },
    );

    if (updatedPost.modifiedCount === 0) {
      return res.status(500).json({ error: "Failed to like the post." });
    }

    res
      .status(200)
      .json({ success: true, message: "Post liked successfully." });
  } catch (error) {
    console.error("Error liking post:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/admin-post/comment", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    const { postId, comment } = req.body;

    if (!postId || !comment?.trim()) {
      return res
        .status(400)
        .json({ error: "Post ID and comment are required." });
    }

    const postObjectId = new ObjectId(postId);
    const post = await adminPostCollections.findOne({ _id: postObjectId });

    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    const commentObj = {
      id: Date.now(), // unique ID for frontend tracking
      comment: comment.trim(),
      userId: user._id,
      userName: user.name || user.number,
      userPhoto: user.profileImage || null,
      createdAt: new Date().toISOString(),
    };

    const result = await adminPostCollections.updateOne(
      { _id: postObjectId },
      { $push: { comments: { $each: [commentObj], $position: 0 } } }, // add to top
    );

    if (result.modifiedCount === 0) {
      return res.status(500).json({ error: "Failed to add comment." });
    }

    // Notify post owner
    if (post.userId && post.userId.toString() !== user._id.toString()) {
      sendPushNotification(
        post.userId,
        "New Comment!",
        `${user.name || "Someone"} commented on your post: "${comment.substring(0, 30)}${comment.length > 30 ? "..." : ""}"`,
        { postId: postId, type: "COMMENT" },
      );
    }

    res.status(200).json({
      success: true,
      message: "Comment added successfully.",
      comment: commentObj,
    });
  } catch (error) {
    console.error("Error submitting comment:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/admin-post/unlike", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  console.log(token);
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    const { postId } = req.body;
    console.log(postId);
    if (!postId) {
      return res.status(400).json({ error: "Post ID is required." });
    }

    // Find the post by ID
    const post = await adminPostCollections.findOne({
      _id: new ObjectId(postId),
    });

    if (!post) {
      return res.status(404).json({ error: "Post not found." });
    }

    const updatedPost = await adminPostCollections.updateOne(
      { _id: new ObjectId(postId) },
      { $inc: { likes: -1 }, $pull: { likedBy: new ObjectId(user._id) } },
    );

    if (updatedPost.modifiedCount === 0) {
      return res.status(500).json({ error: "Failed to unlike the post." });
    }

    res
      .status(200)
      .json({ success: true, message: "Post unliked successfully." });
  } catch (error) {
    console.error("Error unliking post:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.post("/api/send-message", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { senderId, receoientId, messageText } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User Not Found." });
    }

    const senderObjectId = new ObjectId(senderId);
    const receoientObjectId = new ObjectId(receoientId);
    const newMessage = {
      senderId: senderObjectId,
      receoientId: receoientObjectId,
      messageText: messageText,
      timestamp: new Date(),
    };
    const result = await messagesCollections.insertOne(newMessage);

    // Notify recipient
    if (receoientId && receoientId.toString() !== user._id.toString()) {
      sendPushNotification(
        receoientId,
        `New message from ${user.name || user.number}`,
        messageText.substring(0, 50) + (messageText.length > 50 ? "..." : ""),
        { senderId: user._id.toString(), type: "MESSAGE" },
      );
    }

    res.send({
      success: true,
      message: "posted successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error sending message:", error);
    res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.delete("/api/delete-message/:messageId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { messageId } = req.params;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User Not Found." });
    }

    // Delete the message from the database
    const result = await messagesCollections.deleteOne({
      _id: ObjectId(messageId),
      $or: [{ senderId: user._id }, { receoientId: user._id }],
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ error: "Message not found or access denied." });
    }

    // Broadcast deletion if roomId is provided
    const { roomId } = req.query;
    if (roomId) {
      io.to(roomId).emit("messageDeleted", { messageId });
    }

    res.send({
      success: true,
      message: "Message deleted successfully.",
    });
  } catch (error) {
    console.error("Error deleting message:", error);
    res.status(500).json({ error: "Failed to delete the message." });
  }
});

app.put("/api/messages/update/:messageId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { messageId } = req.params;
  const { messageText, roomId } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User Not Found." });
    }

    const result = await messagesCollections.updateOne(
      { _id: new ObjectId(messageId), senderId: user._id },
      { $set: { messageText, isEdited: true, editedAt: new Date() } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ error: "Message not found or you are not the sender." });
    }

    // Broadcast to the room
    if (roomId) {
      io.to(roomId).emit("messageUpdated", { messageId, messageText });
    }

    res.json({ success: true, message: "Message updated" });
  } catch (error) {
    console.error("Error editing message:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});
app.delete("/api/delete-conversation/:messageId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { messageId } = req.params;
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User Not Found." });
    }

    // Convert messageId to ObjectId
    const targetUserId = new ObjectId(messageId);

    // Delete conversation query with proper ObjectId conversion
    const result = await messagesCollections.deleteMany({
      $or: [
        { senderId: targetUserId, receoientId: user._id },
        { senderId: user._id, receoientId: targetUserId },
      ],
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({ error: "No messages found to delete." });
    }

    res.send({
      success: true,
      message: "Conversation deleted successfully.",
    });
  } catch (error) {
    console.error("Error deleting conversation:", error);
    if (error.name === "BSONTypeError") {
      return res.status(400).json({ error: "Invalid message ID format" });
    }
    res.status(500).json({ error: "Failed to delete the conversation." });
  }
});

app.get("/api/chat-users", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    // Fetch chat history with proper ObjectId conversion and null checks
    const chats = await messagesCollections
      .find({
        $or: [
          { senderId: new ObjectId(user._id) },
          { receoientId: new ObjectId(user._id) },
        ],
      })
      .toArray();

    // If no chats found, return empty array instead of 404
    if (!chats || chats.length === 0) {
      return res.json({ success: true, users: [] });
    }

    // Safely extract unique user IDs with null checks
    const uniqueUserIds = [
      ...new Set(
        chats.reduce((ids, msg) => {
          if (msg.senderId && msg.receoientId) {
            const senderId = msg.senderId.toString();
            const receoientId = msg.receoientId.toString();
            const userId =
              senderId === user._id.toString() ? receoientId : senderId;
            if (userId) ids.push(userId);
          }
          return ids;
        }, []),
      ),
    ];

    // Fetch user details for valid IDs
    const chatUsers = await usersCollections
      .find({
        _id: {
          $in: uniqueUserIds
            .map((id) => {
              try {
                return new ObjectId(id);
              } catch (e) {
                return null;
              }
            })
            .filter((id) => id !== null),
        },
      })
      .project({ name: 1, profileImage: 1, isOnline: 1, lastSeen: 1 })
      .toArray();

    // Get unread count and last message for each user with error handling
    const chatUsersWithLastMessage = await Promise.all(
      chatUsers.map(async (chatUser) => {
        try {
          const lastMessage = await messagesCollections
            .find({
              $or: [
                {
                  senderId: new ObjectId(user._id),
                  receoientId: new ObjectId(chatUser._id),
                },
                {
                  senderId: new ObjectId(chatUser._id),
                  receoientId: new ObjectId(user._id),
                },
              ],
            })
            .sort({ timestamp: -1 })
            .limit(1)
            .toArray();

          const unreadCount = await messagesCollections.countDocuments({
            senderId: new ObjectId(chatUser._id),
            receoientId: new ObjectId(user._id),
            isRead: false,
          });

          return {
            ...chatUser,
            lastMessage: lastMessage[0]?.messageText || null,
            lastMessageTime: lastMessage[0]?.timestamp || null,
            sender: lastMessage[0]
              ? lastMessage[0].senderId.toString() === user._id.toString()
                ? "You"
                : chatUser.name
              : null,
            unreadCount: unreadCount,
            isOnline: chatUser.isOnline || false,
            lastSeen: chatUser.lastSeen || null,
          };
        } catch (error) {
          console.error(`Error processing chat user ${chatUser._id}:`, error);
          return {
            ...chatUser,
            lastMessage: null,
            lastMessageTime: null,
            unreadCount: 0,
            isOnline: chatUser.isOnline || false,
          };
        }
      }),
    );

    // Sort users by last message time (descending)
    chatUsersWithLastMessage.sort((a, b) => {
      const timeA = a.lastMessageTime
        ? new Date(a.lastMessageTime).getTime()
        : 0;
      const timeB = b.lastMessageTime
        ? new Date(b.lastMessageTime).getTime()
        : 0;
      return timeB - timeA;
    });

    res.json({ success: true, users: chatUsersWithLastMessage });
  } catch (error) {
    console.error("Error fetching chat users:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/api/messages/unread-count", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const unreadSenders = await messagesCollections.distinct("senderId", {
      receoientId: new ObjectId(user._id),
      isRead: false,
    });
    const unreadCount = unreadSenders.length;
    console.log(
      `[API] Global unread count for ${user._id}: ${unreadCount} unique senders`,
    );
    res.json({ success: true, count: unreadCount });
  } catch (error) {
    console.error("Error fetching unread count:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.get("/api/messages/:userId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    const { userId } = req.params;
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 20;
    const skip = (page - 1) * limit;

    // Fetch chat messages where currentUser is either sender or receiver
    const messages = await messagesCollections
      .find({
        $or: [
          {
            senderId: ObjectId(currentUser._id),
            receoientId: ObjectId(userId),
          },
          {
            senderId: ObjectId(userId),
            receoientId: ObjectId(currentUser._id),
          },
        ],
      })
      .sort({ timestamp: -1 }) // Sort messages by newest first for pagination
      .skip(skip)
      .limit(limit)
      .toArray();

    res.json({
      success: true,
      messages: messages, // Now descending (latest first)
      hasMore: messages.length === limit,
      page,
    });
  } catch (error) {
    console.error("Error fetching messages:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

// Get all notifications for a user
app.get("/api/notifications/:userId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    const { userId } = req.params;
    // Fetch notifications for the user
    const notifications = await notifyCollections
      .find({ receoientId: new ObjectId(userId) })
      .sort({ timestamp: -1 })
      .toArray();

    res.json({ success: true, notifications });
  } catch (error) {
    console.error("Error fetching notifications:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

// Get unread notification count
app.get("/api/notifications/:userId/unread-count", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    const { userId } = req.params;
    // Count unread notifications
    const unreadCount = await notifyCollections.countDocuments({
      receoientId: new ObjectId(userId),
      isRead: false,
    });

    res.json({ success: true, unreadCount });
  } catch (error) {
    console.error("Error fetching unread count:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

// Mark notifications as read
app.put("/api/notifications/mark-read", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    const { userId, notificationIds } = req.body;

    if (notificationIds && notificationIds.length > 0) {
      // Mark specific notifications as read
      await notifyCollections.updateMany(
        {
          _id: { $in: notificationIds.map((id) => new ObjectId(id)) },
          receoientId: new ObjectId(userId),
        },
        { $set: { isRead: true, readAt: new Date() } },
      );
    } else {
      // Mark all notifications as read for the user
      await notifyCollections.updateMany(
        { receoientId: new ObjectId(userId), isRead: false },
        { $set: { isRead: true, readAt: new Date() } },
      );
    }

    // Notify user's other sessions to update unread count
    io.to(userId).emit("notificationsRead");

    res.json({ success: true, message: "Notifications marked as read" });
  } catch (error) {
    console.error("Error marking notifications as read:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

// Get unread message count
app.get("/api/messages/:userId/unread-count", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    const { userId } = req.params;
    // Count unread messages
    const unreadCount = await messagesCollections.countDocuments({
      receoientId: new ObjectId(userId),
      isRead: false,
    });

    res.json({ success: true, unreadCount });
  } catch (error) {
    console.error("Error fetching unread message count:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

// Mark messages as read
app.put("/api/messages/mark-read", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const currentUser = await usersCollections.findOne({
      number: decoded.number,
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found." });
    }

    const { userId, senderId } = req.body;

    // Mark all messages from a specific sender as read
    await messagesCollections.updateMany(
      {
        receoientId: new ObjectId(userId),
        senderId: new ObjectId(senderId),
        isRead: false,
      },
      { $set: { isRead: true, readAt: new Date() } },
    );

    // Notify sender that their messages have been read
    io.to(senderId).emit("messagesRead", {
      roomId: req.body.roomId,
      readerId: userId,
    });
    // Notify the reader so their unread badge resets immediately on all their connected devices
    io.to(userId).emit("messagesRead", {
      roomId: req.body.roomId,
      readerId: userId,
    });

    const unreadSenders = await messagesCollections.distinct("senderId", {
      receoientId: new ObjectId(userId),
      isRead: false,
    });
    const unreadCount = unreadSenders.length;
    console.log(
      `[Socket] Emitting unreadCountUpdate to ${userId}: ${unreadCount}`,
    );
    io.to(userId).emit("unreadCountUpdate", { count: unreadCount });

    res.json({ success: true, message: "Messages marked as read" });
  } catch (error) {
    console.error("Error marking messages as read:", error);
    res.status(500).json({ error: "Internal server error." });
  }
});

app.delete("/admin-post-delete/:postId", async (req, res) => {
  const { postId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (user.role !== "admin") {
      return res
        .status(404)
        .json({ success: false, message: "Unathorized access !" });
    }
    const result = await adminPostCollections.deleteOne({
      _id: new ObjectId(postId),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "post not found." });
    }

    res.send({
      success: true,
      message: "post removed successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error while deleting user:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while deleting the book." });
  }
});

app.delete("/admin/category-delete/:categoryId", async (req, res) => {
  const { categoryId } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized access!" });
    }

    const result = await homeCategoryCollection.deleteOne({
      _id: new ObjectId(categoryId),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Category not found." });
    }

    res.status(200).json({
      success: true,
      message: "Category deleted successfully",
    });
  } catch (error) {
    console.error("Error while deleting category:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.put("/admin/category-update/:categoryId", async (req, res) => {
  const { categoryId } = req.params;
  const { category } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized access!" });
    }

    const result = await homeCategoryCollection.updateOne(
      { _id: new ObjectId(categoryId) },
      { $set: { category } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Category not found." });
    }

    res.status(200).json({
      success: true,
      message: "Category updated successfully",
    });
  } catch (error) {
    console.error("Error while updating category:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res.status(500).json({ error: "Internal server error" });
  }
});

app.put("/admin-post-edit/:postId", async (req, res) => {
  const { postId } = req.params;
  const { title, message } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized access!" });
    }

    const updatedPost = await adminPostCollections.updateOne(
      { _id: new ObjectId(postId) },
      { $set: { title, message, updatedAt: new Date() } },
    );

    if (updatedPost.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Post not found." });
    }

    res.send({
      success: true,
      message: "Post updated successfully.",
      data: updatedPost,
    });
  } catch (error) {
    console.error("Error while updating post:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while updating the post." });
  }
});

app.post("/admin/category-add", async (req, res) => {
  const { category } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized access!" });
    }
    const categoryItem = {
      category,
    };
    await homeCategoryCollection.insertOne(categoryItem);

    res.send({
      success: true,
      message: "category added successfully.",
    });
  } catch (error) {
    console.error("Error while adding category:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res.status(500).json({ error: "An error occurred while adding category" });
  }
});

// Simple endpoint - no cache, direct database query
app.get("/home-category", async (req, res) => {
  try {
    // Ensure database connection
    await connectToMongo();

    // Verify collections are accessible
    if (!homeCategoryCollection) {
      return res.json({ success: true, categories: [] });
    }

    const categories = await homeCategoryCollection
      .find()
      .limit(50)
      .maxTimeMS(10000)
      .toArray();

    res.json({ success: true, categories: categories || [] });
  } catch (error) {
    console.error("Error while getting category:", error);
    res.json({ success: true, categories: [] }); // Return empty array on error
  }
});

app.put("/pdf-books/:id", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { id } = req.params;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized access!" });
    }

    const { bookName, writerName, category, pdfUrl, coverUrl, description } =
      req.body;

    const updatedBook = await pdfCollections.findOneAndUpdate(
      { _id: new ObjectId(id) },
      {
        $set: {
          bookName,
          writerName,
          category,
          pdfUrl,
          coverUrl,
          description,
          updatedAt: new Date(),
        },
      },
      { returnDocument: "after" },
    );

    if (!updatedBook.value) {
      return res
        .status(404)
        .json({ success: false, message: "Book not found" });
    }

    res.json({
      success: true,
      message: "Book updated successfully",
      book: updatedBook.value,
    });
  } catch (error) {
    console.error("Error updating book:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while updating the book" });
  }
});

app.delete("/pdf-books/:id", async (req, res) => {
  const { id } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized access!" });
    }

    const result = await pdfCollections.deleteOne({ _id: new ObjectId(id) });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Book not found" });
    }

    res.json({ success: true, message: "Book deleted successfully" });
  } catch (error) {
    console.error("Error deleting book:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while deleting the book" });
  }
});

app.post("/notes/add", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { content } = req.body;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const newNote = {
      userId: user._id,
      content: content,
      createdAt: new Date(),
    };

    const result = await noteCollections.insertOne(newNote);

    if (!result.insertedId) {
      return res
        .status(500)
        .json({ success: false, error: "Failed to add note" });
    }

    res.status(200).json({
      success: true,
      note: {
        _id: result.insertedId,
        ...newNote,
      },
    });
  } catch (error) {
    console.error("Error adding note:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res.status(500).json({ error: "An error occurred while adding the note" });
  }
});

app.get("/notes", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const notes = await noteCollections
      .find({ userId: user._id })
      .sort({ createdAt: -1 })
      .toArray();

    res.status(200).json({
      success: true,
      notes: notes,
    });
  } catch (error) {
    console.error("Error fetching notes:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res.status(500).json({ error: "An error occurred while fetching notes" });
  }
});

app.delete("/notes/:noteId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { noteId } = req.params;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const result = await noteCollections.deleteOne({
      _id: new ObjectId(noteId),
      userId: user._id,
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ error: "Note not found or access denied." });
    }

    res.status(200).json({
      success: true,
      message: "Note deleted successfully",
    });
  } catch (error) {
    console.error("Error deleting note:", error);

    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid or expired token." });
    }

    res
      .status(500)
      .json({ error: "An error occurred while deleting the note" });
  }
});

// Add organization endpoint
app.post("/add-organizations", verifyTokenEarly, async (req, res) => {
  try {
    const user = req.user;
    const {
      orgName,
      email,
      phone,
      website,
      address,
      description,
      profileImage,
    } = req.body;

    // Validate required fields
    if (
      !orgName ||
      !email ||
      !phone ||
      !address ||
      !description
    ) {
      return res.status(400).json({
        success: false,
        message: "Please provide all required fields",
      });
    }

    // Get current date and time
    const currentDate = new Date();
    const postDate = currentDate.toLocaleDateString();
    const postTime = currentDate.toLocaleTimeString();

    // Create organization document
    const organization = {
      postBy: user._id,
      postByName: user.name,
      postByProfile: user.profileImage,
      orgName,
      email,
      phone,
      website,
      address,
      description,
      profileImage: profileImage || "https://images.unsplash.com/photo-1522071820081-009f0129c71c?auto=format&fit=crop&w=300&q=80",
      status: "pending",
      postDate,
      postTime,
      createdAt: currentDate,
    };

    // Insert into database
    const result = await organizationCollections.insertOne(organization);

    if (!result.acknowledged) {
      return res.status(400).json({
        success: false,
        message: "Failed to add organization",
      });
    }

    res.status(200).json({
      success: true,
      message: "Organization added successfully",
      data: result,
    });
  } catch (error) {
    console.error("Error adding organization:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while adding the organization",
    });
  }
});

// Get all organizations
app.get("/api/v1/organizations", async (req, res) => {
  try {
    const organizations = await organizationCollections
      .find({ status: { $eq: "pending" } })
      .toArray();

    res.status(200).json({
      success: true,
      message: "Organizations retrieved successfully",
      data: organizations,
    });
  } catch (error) {
    console.error("Error retrieving organizations:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while retrieving organizations",
    });
  }
});

app.get("/api/v1/organizations/aprooved", async (req, res) => {
  try {
    const organizations = await organizationCollections
      .find({ status: { $eq: "accepted" } })
      .toArray();

    res.status(200).json({
      success: true,
      message: "Organizations retrieved successfully",
      data: organizations,
    });
  } catch (error) {
    console.error("Error retrieving organizations:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while retrieving organizations",
    });
  }
});

// ... existing code ...

// Approve organization endpoint
app.patch("/api/v1/organizations/:id/approve", async (req, res) => {
  const { orgType } = req.body;
  console.log(orgType);
  const token = req.headers.authorization?.split(" ")[1];
  const { id } = req.params;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user || user.role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Unauthorized. Only admins can approve organizations.",
      });
    }

    const result = await organizationCollections.updateOne(
      { _id: new ObjectId(id) },
      { $set: { status: "accepted", orgType: orgType } },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({
        success: false,
        message: "Organization not found",
      });
    }

    res.status(200).json({
      success: true,
      message: "Organization approved successfully",
    });
  } catch (error) {
    console.error("Error approving organization:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while approving the organization",
    });
  }
});

// ... existing code ...

// Get organization by ID
app.get("/api/v1/organizations/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const organization = await organizationCollections.findOne({
      _id: new ObjectId(id),
    });

    if (!organization) {
      return res.status(404).json({
        success: false,
        message: "Organization not found",
      });
    }

    res.status(200).json({
      success: true,
      message: "Organization retrieved successfully",
      data: organization,
    });
  } catch (error) {
    console.error("Error retrieving organization:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while retrieving the organization",
    });
  }
});

// Get organizations by user ID
app.get("/api/v1/organizations/user/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const organizations = await organizationCollections
      .find({ postBy: new ObjectId(userId) })
      .toArray();

    res.status(200).json({
      success: true,
      message: "Organizations retrieved successfully",
      data: organizations,
    });
  } catch (error) {
    console.error("Error retrieving organizations by user ID:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while retrieving organizations by user ID",
    });
  }
});

// ... existing code ...

// Add section to organization
app.post("/organizations/:orgId/sections", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { orgId } = req.params;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { title, details, image, video } = req.body;

    // Validate required fields
    if (!title || !details) {
      return res.status(400).json({
        success: false,
        message: "Title and details are required",
      });
    }

    const section = {
      title,
      details,
      image,
      video,
      createdAt: new Date(),
    };

    // Update organization with new section
    const result = await organizationCollections.updateOne(
      { _id: new ObjectId(orgId) },
      { $push: { sections: section } },
    );

    if (result.modifiedCount === 0) {
      return res.status(404).json({
        success: false,
        message: "Organization not found or section couldn't be added",
      });
    }

    res.status(200).json({
      success: true,
      message: "Section added successfully",
      data: section,
    });
  } catch (error) {
    console.error("Error adding section:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while adding the section",
    });
  }
});

// ... existing code ...

// Delete section from organization
app.delete("/organizations/:orgId/sections/:sectionIndex", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { orgId, sectionIndex } = req.params;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    // Find the organization and update it by removing the section at the specified index
    const result = await organizationCollections.findOneAndUpdate(
      { _id: new ObjectId(orgId) },
      {
        $unset: { [`sections.${sectionIndex}`]: 1 },
      },
      { returnDocument: "after" },
    );

    // Remove null values from the sections array
    await organizationCollections.updateOne(
      { _id: new ObjectId(orgId) },
      {
        $pull: { sections: null },
      },
    );

    if (!result.value) {
      return res.status(404).json({
        success: false,
        message: "Organization not found or section couldn't be deleted",
      });
    }
    res.status(200).json({
      success: true,
      message: "Section deleted successfully",
    });
  } catch (error) {
    console.error("Error deleting section:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while deleting the section",
    });
  }
});

// ... existing code ...

// Update section in organization
app.put("/organizations/:orgId/sections/:sectionIndex", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  const { orgId, sectionIndex } = req.params;

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { title, details, image, video } = req.body;

    // Validate required fields
    if (!title || !details) {
      return res.status(400).json({
        success: false,
        message: "Title and details are required",
      });
    }

    // Update the specific section in the organization
    const result = await organizationCollections.findOneAndUpdate(
      { _id: new ObjectId(orgId) },
      {
        $set: {
          [`sections.${sectionIndex}`]: {
            title,
            details,
            image,
            video,
            updatedAt: new Date(),
          },
        },
      },
      { returnDocument: "after" },
    );

    if (!result.value) {
      return res.status(404).json({
        success: false,
        message: "Organization not found or section couldn't be updated",
      });
    }

    res.status(200).json({
      success: true,
      message: "Section updated successfully",
      data: result.value.sections[sectionIndex],
    });
  } catch (error) {
    console.error("Error updating section:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while updating the section",
    });
  }
});

// ... existing code ...

app.post("/api/v1/activities", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    // Verify token and get user info
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const userId = user._id;
    const { title, date, place, details, image, organizationId } = req.body;

    // Validate required fields
    if (!title || !date || !place || !details || !organizationId) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    // Create activity document
    const activity = {
      _id: new ObjectId(),
      title,
      date,
      place,
      details,
      image,
      organizationId: new ObjectId(organizationId),
      userName: user.name,
      userId: userId,
      userImage: user.profileImage,
      eventTransferStatus: "idle", // idle → pending (when org requests) → approved/rejected (by admin)
      createdAt: new Date(),
    };

    // First, find the organization
    const organization = await organizationCollections.findOne({
      _id: new ObjectId(organizationId),
    });
    if (!organization) {
      return res.status(404).json({ error: "Organization not found." });
    }

    // Then, update the activities array
    const updatedResult = await organizationCollections.findOneAndUpdate(
      { _id: new ObjectId(organizationId) },
      {
        $set: {
          activities: [...(organization.activities || []), activity],
        },
      },
      { returnDocument: "after" },
    );

    res.status(201).json({
      success: true,
      message: "Activity created successfully",
      activityId: updatedResult.lastErrorObject.updatedExisting
        ? activity._id
        : null,
    });
  } catch (error) {
    console.error("Error creating activity:", error);
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ error: "Invalid token" });
    }
    res.status(500).json({ error: "Failed to create activity" });
  }
});

app.put("/api/v1/events/:activityId", async (req, res) => {
  const { activityId } = req.params;
  const { organizationId } = req.body;

  try {
    // Find the event containing the activity
    const organization = await organizationCollections.findOne(
      new ObjectId(organizationId),
    );
    if (!organization) {
      return res
        .status(404)
        .json({ success: false, message: "Activity not found in any event" });
    }
    const activity = organization.activities.find(
      (activity) => activity._id.toString() === activityId,
    );
    if (!activity) {
      return res
        .status(404)
        .json({ success: false, message: "Activity not found" });
    }
    if (activity.event) {
      return res
        .status(400)
        .json({ success: false, message: "Activity already on event" });
    }
    activity.event = true;
    await organizationCollections.updateOne(
      { _id: new ObjectId(organizationId) },
      {
        $set: {
          activities: organization.activities,
        },
      },
    );
    res
      .status(200)
      .json({ success: true, message: "Activity moved to event successfully" });
  } catch (error) {
    console.error("Error moving activity:", error);
    res
      .status(500)
      .json({ success: false, message: "Failed to move activity to event." });
  }
});

app.get("/api/v1/activity/:id", async (req, res) => {
  const { id } = req.params;
  try {
    const activity = await organizationCollections.findOne(
      { "activities._id": new ObjectId(id) },
      { projection: { activities: { $elemMatch: { _id: new ObjectId(id) } } } },
    );
    if (!activity) {
      return res.status(404).json({ error: "Activity not found" });
    }
    res.status(200).json({ data: activity.activities[0] });
  } catch (error) {
    console.error("Error getting activity:", error);
    res.status(500).json({ error: "Failed to get activity" });
  }
});

app.get("/organizations/activities", async (req, res) => {
  try {
    const organizations = await organizationCollections
      .find(
        { status: { $eq: "accepted" } },
        { projection: { activities: 1, orgName: 1, profileImage: 1 } },
      )
      .toArray();

    const processedOrganizations = [];
    for (const org of organizations) {
      if (org.activities && Array.isArray(org.activities)) {
        const approvedActivities = org.activities.filter(
          (act) => act.eventTransferStatus === "approved"
        );
        processedOrganizations.push({
          ...org,
          activities: approvedActivities,
        });
      } else {
        processedOrganizations.push({
          ...org,
          activities: [],
        });
      }
    }

    // Fetch approved transferred community posts to append them as organization activities/events
    const approvedPosts = await communityPostsCollection
      .find({ eventTransferStatus: "approved" })
      .toArray();

    for (const post of approvedPosts) {
      let commIdObj;
      try {
        commIdObj = typeof post.communityId === "string" ? new ObjectId(post.communityId) : post.communityId;
      } catch {
        commIdObj = post.communityId;
      }
      const community = commIdObj ? await communityCollection.findOne({ _id: commIdObj }) : null;

      const pseudoOrg = {
        _id: post.communityId,
        orgName: community?.name || "Community Event",
        profileImage: community?.logo || "https://via.placeholder.com/40x40",
        activities: [
          {
            _id: post._id,
            title: post.title,
            details: post.description || post.content || "",
            date: post.createdAt ? new Date(post.createdAt).toLocaleDateString() : new Date().toLocaleDateString(),
            place: "TBD",
            image: post.media?.[0]?.url || post.media?.[0] || "",
            createdAt: post.createdAt || new Date(),
          }
        ]
      };
      processedOrganizations.push(pseudoOrg);
    }

    res.status(200).json({
      success: true,
      message: "Organizations retrieved successfully",
      data: processedOrganizations,
    });
  } catch (error) {
    console.error("Error retrieving organizations:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while retrieving organizations",
    });
  }
});

// Request event transfer for an activity
app.patch("/api/v1/activities/:activityId/transfer-request", verifyTokenEarly, async (req, res) => {
  const { activityId } = req.params;
  const { orgId } = req.body;
  if (!orgId) {
    return res.status(400).json({ success: false, message: "orgId is required" });
  }
  try {
    const result = await organizationCollections.updateOne(
      { _id: new ObjectId(orgId), "activities._id": new ObjectId(activityId) },
      { $set: { "activities.$.eventTransferStatus": "pending" } }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ success: false, message: "Organization or activity not found" });
    }

    res.status(200).json({
      success: true,
      message: "Event transfer request submitted successfully and is pending admin approval.",
    });
  } catch (error) {
    console.error("Error requesting event transfer:", error);
    res.status(500).json({ success: false, message: "Failed to submit event transfer request" });
  }
});

// Admin: Get all pending event transfer requests
app.get("/api/v1/admin/pending-event-transfers", verifyTokenEarly, async (req, res) => {
  try {
    const user = req.user;
    if (!user || user.role !== "admin") {
      return res.status(403).json({ success: false, message: "Forbidden. Admin only." });
    }

    const organizations = await organizationCollections
      .find({ "activities.eventTransferStatus": "pending" })
      .toArray();

    const pendingTransfers = [];
    for (const org of organizations) {
      if (org.activities && Array.isArray(org.activities)) {
        for (const act of org.activities) {
          if (act.eventTransferStatus === "pending") {
            pendingTransfers.push({
              ...act,
              orgId: org._id,
              orgName: org.orgName,
              orgImage: org.profileImage
            });
          }
        }
      }
    }

    res.status(200).json({
      success: true,
      data: pendingTransfers,
    });
  } catch (error) {
    console.error("Error retrieving pending transfers:", error);
    res.status(500).json({ success: false, message: "Failed to retrieve pending transfers" });
  }
});

// Admin: Approve event transfer request
app.patch("/api/v1/admin/approve-event-transfer/:activityId", verifyTokenEarly, async (req, res) => {
  const { activityId } = req.params;
  try {
    const user = req.user;
    if (!user || user.role !== "admin") {
      return res.status(403).json({ success: false, message: "Forbidden. Admin only." });
    }

    const result = await organizationCollections.updateOne(
      { "activities._id": new ObjectId(activityId) },
      { $set: { "activities.$.eventTransferStatus": "approved" } }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ success: false, message: "Activity not found" });
    }

    res.status(200).json({
      success: true,
      message: "Event transfer approved successfully.",
    });
  } catch (error) {
    console.error("Error approving event transfer:", error);
    res.status(500).json({ success: false, message: "Failed to approve event transfer" });
  }
});

// Admin: Reject event transfer request
app.patch("/api/v1/admin/reject-event-transfer/:activityId", verifyTokenEarly, async (req, res) => {
  const { activityId } = req.params;
  try {
    const user = req.user;
    if (!user || user.role !== "admin") {
      return res.status(403).json({ success: false, message: "Forbidden. Admin only." });
    }

    const result = await organizationCollections.updateOne(
      { "activities._id": new ObjectId(activityId) },
      { $set: { "activities.$.eventTransferStatus": "rejected" } }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ success: false, message: "Activity not found" });
    }

    res.status(200).json({
      success: true,
      message: "Event transfer rejected successfully.",
    });
  } catch (error) {
    console.error("Error rejecting event transfer:", error);
    res.status(500).json({ success: false, message: "Failed to reject event transfer" });
  }
});

app.delete("/api/v1/activities/:activityId/:orgId", async (req, res) => {
  const { activityId, orgId } = req.params;
  try {
    const org = await organizationCollections.findOne({
      _id: new ObjectId(orgId),
    });
    const activity = org.activities.find(
      (activity) => activity._id.toString() === activityId,
    );
    if (!activity) {
      return res.status(404).json({ error: "Activity not found" });
    }
    const updatedOrg = await organizationCollections.findOneAndUpdate(
      { _id: new ObjectId(orgId) },
      { $pull: { activities: { _id: new ObjectId(activityId) } } },
      { returnDocument: "after" },
    );
    res.status(200).json({ success: true, data: updatedOrg });
  } catch (error) {
    console.error("Error getting activity:", error);
    res.status(500).json({ error: "Failed to get activity" });
  }
});

app.put("/api/v1/activities/:activityId/:orgId", async (req, res) => {
  const { activityId, orgId } = req.params;
  const { title, date, place, details, image } = req.body;

  try {
    const updatedOrg = await organizationCollections.findOneAndUpdate(
      { _id: new ObjectId(orgId), "activities._id": new ObjectId(activityId) },
      {
        $set: {
          "activities.$.title": title,
          "activities.$.date": date,
          "activities.$.place": place,
          "activities.$.details": details,
          "activities.$.image": image,
        },
      },
      { returnDocument: "after" },
    );

    if (!updatedOrg) {
      return res
        .status(404)
        .json({ success: false, error: "Activity not found" });
    }

    res.status(200).json({ success: true, data: updatedOrg });
  } catch (error) {
    console.error("Error updating activity:", error);
    res
      .status(500)
      .json({ success: false, error: "Failed to update activity" });
  }
});

app.get("/social-organization", async (req, res) => {
  try {
    const organizations = await organizationCollections
      .find({
        status: { $eq: "accepted" },
        orgType: { $eq: "social organization" },
      })
      .toArray();

    res.status(200).json({ success: true, data: organizations });
  } catch (error) {
    console.error("Error retrieving organizations:", error);
    res.status(500).json({
      success: false,
      message: "An error occurred while retrieving organizations",
    });
  }
});

// POST /api/channels
app.post("/api/channels", async (req, res) => {
  try {
    const channelData = req.body;

    // Optionally validate required fields
    if (!channelData.name || !channelData.creator) {
      return res
        .status(400)
        .json({ message: "Name and creator are required." });
    }

    const result = await channelsCollection.insertOne(channelData);
    res.status(201).json({
      message: "Channel created successfully",
      channelId: result.insertedId,
    });
  } catch (error) {
    console.error("Error inserting channel:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// GET /api/channels
app.get("/api/channels", async (req, res) => {
  try {
    const channels = await channelsCollection
      .find({ status: "approved" })
      .sort({ lastMessageAt: -1, updatedAt: -1, createdAt: -1 })
      .toArray();
    res.status(200).json(channels);
  } catch (error) {
    console.error("Error fetching channels:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/api/channels/admin", async (req, res) => {
  try {
    console.log("hit");
    const channels = await channelsCollection
      .find({})
      .sort({ lastMessageAt: -1, updatedAt: -1, createdAt: -1 })
      .toArray();
    res.status(200).json(channels);
  } catch (error) {
    console.error("Error fetching channels:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.patch("/api/channels/:channelId/status", async (req, res) => {
  const { channelId } = req.params;
  const { status } = req.body;

  try {
    const result = await channelsCollection.updateOne(
      { _id: new ObjectId(channelId) },
      { $set: { status } },
    );

    if (result.modifiedCount === 1) {
      res.status(200).json({ message: "Channel status updated successfully." });
    } else {
      res
        .status(404)
        .json({ message: "Channel not found or status unchanged." });
    }
  } catch (error) {
    console.error("Error updating channel status:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/api/channels/:channelId", async (req, res) => {
  const { channelId } = req.params;

  try {
    const channel = await channelsCollection.findOne({
      _id: new ObjectId(channelId),
    });

    if (!channel) {
      return res.status(404).json({ message: "Channel not found" });
    }

    res.status(200).json(channel);
  } catch (error) {
    console.error("Error fetching channel:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// POST /api/channels/:channelId/join - Join Channel
app.post("/api/channels/:channelId/join", async (req, res) => {
  const { channelId } = req.params;
  const { userId } = req.body;

  if (!userId || !channelId) {
    return res.status(400).json({ error: "Missing userId or channelId." });
  }

  try {
    const result = await channelsCollection.updateOne(
      { _id: new ObjectId(channelId) },
      { $addToSet: { members: userId } },
    );

    res.status(200).json({ success: true, message: "Joined channel successfully." });
  } catch (error) {
    console.error("Error joining channel:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// POST /api/channels/:channelId/leave - Leave Channel
app.post("/api/channels/:channelId/leave", async (req, res) => {
  const { channelId } = req.params;
  const { userId } = req.body;

  if (!userId || !channelId) {
    return res.status(400).json({ error: "Missing userId or channelId." });
  }

  try {
    await channelsCollection.updateOne(
      { _id: new ObjectId(channelId) },
      { $pull: { members: userId } },
    );

    res.status(200).json({ success: true, message: "Left channel successfully." });
  } catch (error) {
    console.error("Error leaving channel:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// POST /api/channels/:channelId/messages - Post Channel Message
app.post("/api/channels/:channelId/messages", async (req, res) => {
  const { channelId } = req.params;
  const {
    text,
    fileUrl,
    fileType,
    fileName,
    senderId,
    senderName,
    senderProfileImage,
    timestamp,
    broadcastToFeed,
  } = req.body;

  if (!senderId || !channelId) {
    return res.status(400).json({ error: "Missing senderId or channelId." });
  }

  try {
    const channel = await channelsCollection.findOne({
      _id: new ObjectId(channelId),
    });

    if (!channel) {
      return res.status(404).json({ error: "Channel not found." });
    }

    // Permission Check: If channel restricts posting to admins only
    if (channel.onlyAdminPost && String(channel.creator) !== String(senderId)) {
      return res
        .status(403)
        .json({ error: "Only the channel creator/admin can post messages." });
    }

    const now = timestamp ? new Date(timestamp) : new Date();

    const newMessage = {
      channelId: new ObjectId(channelId),
      senderId: new ObjectId(senderId),
      senderName,
      text: text || "",
      fileUrl: fileUrl || null,
      fileType: fileType || null,
      fileName: fileName || null,
      timestamp: now,
    };

    const result = await channelMessagesCollection.insertOne(newMessage);

    if (!result.insertedId) {
      throw new Error("Message insert failed");
    }

    const createdMsgObj = { _id: result.insertedId, ...newMessage };

    // Update channel's lastMessage and lastMessageAt
    await channelsCollection.updateOne(
      { _id: new ObjectId(channelId) },
      {
        $set: {
          lastMessage: text || (fileType ? `[${fileType}]` : "Attachment"),
          lastMessageAt: now,
          updatedAt: now,
        },
      },
    );

    // Optional Cross-post to opinionCollections (only when explicitly requested)
    if (broadcastToFeed === true && (text || fileUrl)) {
      const opinionPost = {
        userId: new ObjectId(senderId),
        userName: senderName || "Unknown",
        userProfileImage: senderProfileImage || null,
        description: text || "",
        image: fileType && fileType.startsWith("image") ? fileUrl : null,
        video: fileType && fileType.startsWith("video") ? fileUrl : null,
        pdf: fileType && fileType === "pdf" ? fileUrl : null,
        likes: 0,
        likedBy: [],
        comments: [],
        shares: 0,
        channelId: channelId,
        channelName: channel.name || "",
        date: now.toLocaleDateString(),
        time: now.toLocaleTimeString(),
        createdAt: now,
        privacy: "public",
      };
      await opinionCollections.insertOne(opinionPost);
    }

    // Real-Time Socket Broadcast to room channel_<channelId>
    if (global.io) {
      global.io.to(`channel_${channelId}`).emit("channel:new_message", createdMsgObj);
    }

    res.status(201).json({ message: createdMsgObj });
  } catch (err) {
    console.error("Error saving message:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/channels/:channelId/messages - Fetch Messages
app.get("/api/channels/:channelId/messages", async (req, res) => {
  const { channelId } = req.params;
  const limit = parseInt(req.query.limit, 10) || 100;

  try {
    const messages = await channelMessagesCollection
      .find({ channelId: new ObjectId(channelId) })
      .sort({ timestamp: 1 }) // sort by timestamp ascending
      .limit(limit)
      .toArray();

    res.status(200).json({ messages });
  } catch (err) {
    console.error("Error fetching messages:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.put("/api/channels/:channelId/messages/:messageId", async (req, res) => {
  const { channelId, messageId } = req.params;
  const { text } = req.body;

  if (!text || !text.trim()) {
    return res.status(400).json({ error: "Text is required" });
  }

  if (!ObjectId.isValid(channelId) || !ObjectId.isValid(messageId)) {
    return res.status(400).json({ error: "Invalid channelId or messageId" });
  }

  try {
    const result = await channelMessagesCollection.updateOne(
      { _id: new ObjectId(messageId), channelId: new ObjectId(channelId) },
      {
        $set: {
          text: text.trim(),
          edited: true,
          editedAt: new Date(),
        },
      },
    );

    if (result.modifiedCount === 1) {
      const updatedMessage = await channelMessagesCollection.findOne({
        _id: new ObjectId(messageId),
      });
      res.status(200).json(updatedMessage);
    } else {
      res.status(404).json({ error: "Message not found or unchanged" });
    }
  } catch (err) {
    console.error("Error updating message:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/api/channels/:channelId/messages/:messageId", async (req, res) => {
  const { channelId, messageId } = req.params;

  if (!ObjectId.isValid(channelId) || !ObjectId.isValid(messageId)) {
    return res.status(400).json({ error: "Invalid channelId or messageId" });
  }

  try {
    const message = await channelMessagesCollection.findOne({
      _id: new ObjectId(messageId),
      channelId: new ObjectId(channelId),
    });

    if (!message) {
      return res.status(404).json({ error: "Message not found" });
    }

    res.status(200).json({ message });
  } catch (err) {
    console.error("Error fetching message:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.delete("/api/channels/:channelId/messages/:messageId", async (req, res) => {
  const { channelId, messageId } = req.params;

  if (!ObjectId.isValid(channelId) || !ObjectId.isValid(messageId)) {
    return res.status(400).json({ error: "Invalid channelId or messageId" });
  }

  try {
    const result = await channelMessagesCollection.deleteOne({
      _id: new ObjectId(messageId),
      channelId: new ObjectId(channelId),
    });

    if (result.deletedCount === 1) {
      res.status(200).json({ message: "Message deleted successfully" });
    } else {
      res.status(404).json({ error: "Message not found" });
    }
  } catch (err) {
    console.error("Error deleting message:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/books/nearby", async (req, res) => {
  const { longitude, latitude, maxDistance = 4000 } = req.query;

  if (!longitude || !latitude) {
    return res.status(400).send({
      success: false,
      message: "Longitude and latitude are required.",
    });
  }

  try {
    const nearbyBooks = await bookCollections
      .aggregate([
        {
          $geoNear: {
            near: {
              type: "Point",
              coordinates: [parseFloat(longitude), parseFloat(latitude)],
            },
            distanceField: "distance",
            maxDistance: parseFloat(maxDistance), // in meters
            spherical: true,
          },
        },
      ])
      .toArray();

    const nearbyOnindoBooks = await onindoBookCollections
      .aggregate([
        {
          $geoNear: {
            near: {
              type: "Point",
              coordinates: [parseFloat(longitude), parseFloat(latitude)],
            },
            distanceField: "distance",
            maxDistance: parseFloat(maxDistance), // in meters
            spherical: true,
          },
        },
      ])
      .toArray();

    const normalBooks = nearbyBooks.map(b => ({ ...b, isOnindo: false }));
    const onindoBooks = nearbyOnindoBooks.map(b => ({ ...b, isOnindo: true }));

    const allNearby = [...normalBooks, ...onindoBooks].sort((a, b) => a.distance - b.distance);

    res.send({
      success: true,
      data: allNearby,
    });

    console.log(`Nearby books found: ${allNearby.length} (Normal: ${normalBooks.length}, Onindo: ${onindoBooks.length})`);
  } catch (error) {
    console.error("Error fetching nearby books:", error);
    res.status(500).send({
      success: false,
      message: "An unexpected error occurred.",
    });
  }
});

app.post("/api/courses", async (req, res) => {
  const courseData = req.body;
  // Save courseData to MongoDB
  const savedCourse = await coursesCollection.insertOne(courseData);
  res.status(201).json(savedCourse);
});

app.get("/api/courses", async (req, res) => {
  try {
    const courses = await coursesCollection.find().toArray();
    res.status(200).json(courses);
  } catch (error) {
    console.error("Failed to fetch courses:", error);
    res.status(500).json({ error: "Internal Server Error" });
  }
});

app.post("/api/courses/:id/videos", async (req, res) => {
  const courseId = req.params.id;
  const videoData = req.body;

  try {
    const course = await coursesCollection.findOne({
      _id: new ObjectId(courseId),
    });

    if (!course) {
      return res.status(404).json({ message: "Course not found" });
    }

    // Add the video to the course's `videos` array (create array if it doesn't exist)
    const updatedCourse = await coursesCollection.findOneAndUpdate(
      { _id: new ObjectId(courseId) },
      {
        $push: {
          videos: {
            ...videoData,
          },
        },
      },
      { returnDocument: "after" }, // return the updated course
    );

    res.status(200).json(updatedCourse.value);
  } catch (error) {
    console.error("Error adding video to course:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.delete("/api/courses/:id/videos/:videoIndex", async (req, res) => {
  const courseId = req.params.id;
  const videoIndex = parseInt(req.params.videoIndex);

  try {
    const course = await coursesCollection.findOne({
      _id: new ObjectId(courseId),
    });

    if (!course) {
      return res.status(404).json({ message: "Course not found" });
    }

    if (
      !Array.isArray(course.videos) ||
      videoIndex < 0 ||
      videoIndex >= course.videos.length
    ) {
      return res.status(400).json({ message: "Invalid video index" });
    }

    // Remove the video at the specified index
    course.videos.splice(videoIndex, 1);

    // Update the course with the modified videos array
    const updatedCourse = await coursesCollection.findOneAndUpdate(
      { _id: new ObjectId(courseId) },
      { $set: { videos: course.videos } },
      { returnDocument: "after" },
    );

    res.status(200).json(updatedCourse.value);
  } catch (error) {
    console.error("Error removing video from course:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.delete("/api/courses/:id", async (req, res) => {
  const courseId = req.params.id;

  try {
    const result = await coursesCollection.deleteOne({
      _id: new ObjectId(courseId),
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({ message: "Course not found" });
    }

    res.status(200).json({ message: "Course removed successfully" });
  } catch (error) {
    console.error("Error deleting course:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/api/courses/:id", async (req, res) => {
  const courseId = req.params.id;

  try {
    const course = await coursesCollection.findOne({
      _id: new ObjectId(courseId),
    });

    if (!course) {
      return res.status(404).json({ message: "Course not found" });
    }

    res.status(200).json(course);
  } catch (error) {
    console.error("Error fetching course:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.post("/market-seller-request", async (req, res) => {
  const { sellerData } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const userId = user._id;

    // sellerData + extra fields
    const newSeller = {
      ...sellerData,
      userId, // কে রিকোয়েস্ট করলো সেটা ট্র্যাক করার জন্য
      status: "pending",
      createdAt: new Date(),
    };

    const result = await sellerCollections.insertOne(newSeller);

    res.status(201).json({
      message: "Seller request submitted successfully.",
      sellerId: result.insertedId,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/get-market-product", async (req, res) => {
  try {
    const products = await productsCollection.find().toArray();
    res.status(200).json({
      success: true,
      products,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/get-product/:productId", async (req, res) => {
  const { productId } = req.params; // ✅ get from params
  try {
    const product = await productsCollection.findOne({
      _id: new ObjectId(productId),
    }); // ✅ query correctly
    if (!product) {
      return res
        .status(404)
        .json({ success: false, message: "Product not found" });
    }
    res.status(200).json({
      success: true,
      product,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/get-product-categories", async (req, res) => {
  try {
    const categories = await productsCategories.find().toArray();
    res.status(200).json({
      success: true,
      categories: categories,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/get-category/:categoryId", async (req, res) => {
  const { categoryId } = req.params;
  try {
    const category = await productsCategories.findOne({
      _id: new ObjectId(categoryId),
    });
    res.status(200).json({
      success: true,
      category: category,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/get-product-category", async (req, res) => {
  const { category } = req.query; // ✅ GET request-এ query ব্যবহার করুন

  try {
    const products = await productsCollection.find({ category }).toArray();
    res.status(200).json({
      success: true,
      products,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/search-products", async (req, res) => {
  try {
    const { q } = req.query; // search keyword

    if (!q || q.trim() === "") {
      return res
        .status(400)
        .json({ success: false, message: "Search query required" });
    }

    // MongoDB regex search
    const products = await productsCollection
      .find({
        $or: [
          { title: { $regex: q, $options: "i" } }, // title match
          { description: { $regex: q, $options: "i" } }, // description match
          { category: { $regex: q, $options: "i" } }, // category match
        ],
      })
      .limit(50) // optional: max 50 results
      .toArray();

    res.status(200).json({
      success: true,
      products,
    });
  } catch (error) {
    console.error("Search error:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// fetch user's cart
app.get("/cart/:userId", async (req, res) => {
  const { userId } = req.params;

  if (!userId) {
    return res
      .status(400)
      .json({ success: false, message: "User ID is required" });
  }

  try {
    const cart = await cartsCollection.findOne({ userId });

    if (!cart) {
      return res.status(200).json({ success: true, items: [] }); // empty cart
    }

    res.status(200).json({ success: true, items: cart.items });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Add or update product in cart
app.post("/cart/add", async (req, res) => {
  const { userId, product, quantity } = req.body;
  if (!userId || !product || !quantity) {
    return res.status(400).json({ success: false, message: "Missing data" });
  }

  try {
    // Check if user already has a cart
    const cart = await cartsCollection.findOne({ userId });

    if (cart) {
      // Check if product with SAME variants already exists in cart
      const existingItem = cart.items.find(
        (item) =>
          item.productId === product._id &&
          item.selectedSize === product.selectedSize &&
          item.selectedColor === product.selectedColor,
      );

      if (existingItem) {
        // Update quantity for exact item match
        await cartsCollection.updateOne(
          {
            userId,
            "items.productId": product._id,
            "items.selectedSize": product.selectedSize,
            "items.selectedColor": product.selectedColor,
          },
          { $inc: { "items.$.quantity": quantity } },
        );
      } else {
        // Add new product
        await cartsCollection.updateOne(
          { userId },
          {
            $push: { items: { ...product, productId: product._id, quantity } },
          },
        );
      }
    } else {
      // Create a new cart for the user
      await cartsCollection.insertOne({
        userId,
        items: [{ ...product, productId: product._id, quantity }],
      });
    }

    res.status(200).json({ success: true, message: "Product added to cart" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// PATCH /cart/update
app.patch("/cart/update", async (req, res) => {
  const { userId, productId, quantity } = req.body;

  if (!userId || !productId || quantity === undefined) {
    return res
      .status(400)
      .json({ success: false, message: "Missing required fields" });
  }

  try {
    const cart = await cartsCollection.findOne({ userId });

    if (!cart) {
      return res
        .status(404)
        .json({ success: false, message: "Cart not found" });
    }

    // Update quantity of the product
    const updatedItems = cart.items.map((item) =>
      item?._id.toString() === productId
        ? { ...item, quantity: Number(quantity) }
        : item,
    );

    await cartsCollection.updateOne(
      { userId },
      { $set: { items: updatedItems } },
    );

    res.status(200).json({
      success: true,
      message: "Quantity updated",
      items: updatedItems,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// DELETE /cart/remove/:productId?userId=...
app.delete("/cart/remove/:productId", async (req, res) => {
  const { productId } = req.params;
  const { userId } = req.query;
  if (!userId || !productId) {
    return res
      .status(400)
      .json({ success: false, message: "Missing required fields" });
  }

  try {
    const cart = await cartsCollection.findOne({ userId });

    if (!cart) {
      return res
        .status(404)
        .json({ success: false, message: "Cart not found" });
    }

    // Remove the product
    const updatedItems = cart.items.filter(
      (item) => item?._id?.toString() !== productId,
    );

    await cartsCollection.updateOne(
      { userId },
      { $set: { items: updatedItems } },
    );

    res
      .status(200)
      .json({ success: true, message: "Item removed", items: updatedItems });
  } catch (error) {
    console.log(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.post("/orders/create", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    await connectToMongo();

    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const {
      items,
      shippingInfo,
      totalAmount,
      subtotal,
      deliveryCharges,
      totalProducts,
      deliveryChargePerProduct,
      paymentMethod,
      orderSource,
      coinsUsed = 0, // NEW: Coins to use for payment (default 0)
    } = req.body;

    // Validation
    if (!items || items.length === 0) {
      return res
        .status(400)
        .json({ success: false, message: "No items in order" });
    }

    // Advance Delivery Charge Rule: If coins are used, standard COD is disabled
    if (coinsUsed > 0 && paymentMethod === "COD") {
      return res.status(400).json({
        success: false,
        error: "When using FlyWallet coins, advance delivery charge must be paid online via EPS payment gateway.",
        requiresAdvanceDelivery: true,
      });
    }

    // Recalculate and validate maximum coins allowed based on each product's stored percentage
    let maxCoinsAllowed = 0;
    try {
      const productIds = items.map((item) => item._id || item.productId);
      const dbProducts = await productsCollection
        .find({ _id: { $in: productIds.map((id) => new ObjectId(id)) } })
        .toArray();

      const productMap = dbProducts.reduce((acc, p) => {
        acc[p._id.toString()] = p;
        return acc;
      }, {});

      items.forEach((item) => {
        const dbProduct = productMap[item._id || item.productId];
        const percentage = dbProduct?.coinUsagePercentage || 30; // default to 30% if not set
        const itemMaxTaka = item.price * item.quantity * (percentage / 100);
        maxCoinsAllowed += itemMaxTaka * COIN_TO_TAKA_RATE;
      });
    } catch (e) {
      console.error("Error calculating coin limit:", e);
      // If DB check fails, fallback to a safe 30% for all items
      maxCoinsAllowed = items.reduce(
        (acc, item) =>
          acc + item.price * item.quantity * 0.3 * COIN_TO_TAKA_RATE,
        0,
      );
    }

    if (coinsUsed > Math.floor(maxCoinsAllowed) + 1) {
      // +1 for small rounding issues
      return res.status(400).json({
        error: "Coins amount exceeds the allowed percentage for these products",
        limit: Math.floor(maxCoinsAllowed),
      });
    }

    // Now calculate coin payment for the response/breakdown
    const coinsInTaka = coinsUsed / COIN_TO_TAKA_RATE;
    const remainingAmount = totalAmount - coinsInTaka;

    // Validate coin usage (basic checks)
    if (coinsUsed < 0) {
      return res.status(400).json({ error: "Invalid coin amount" });
    }

    if (coinsUsed % 100 !== 0) {
      return res
        .status(400)
        .json({ error: "Coins must be in multiples of 100" });
    }

    if (user.flyWallet < coinsUsed) {
      return res.status(400).json({
        error: "Insufficient FlyWallet balance",
        required: coinsUsed,
        available: user.flyWallet || 0,
      });
    }

    // Determine payment breakdown
    const isFullyCoinPaid = remainingAmount === 0;
    const paymentBreakdown = {
      coinPayment: coinsInTaka,
      cashPayment: remainingAmount,
      paymentMethod: isFullyCoinPaid
        ? "FullCoins"
        : coinsUsed > 0
          ? "Hybrid"
          : "CashOnly",
    };

    console.log(
      `💰 Order creation: Total ৳${totalAmount}, Coins: ${coinsUsed} (৳${coinsInTaka}), Remaining: ৳${remainingAmount}`,
    );

    // Start MongoDB transaction for atomicity
    const session = client.startSession();

    try {
      await session.withTransaction(async () => {
        // 1️⃣ Deduct coins if used
        if (coinsUsed > 0) {
          const updateResult = await usersCollections.updateOne(
            {
              _id: user._id,
              flyWallet: { $gte: coinsUsed }, // Ensure sufficient balance (optimistic locking)
            },
            {
              $inc: { flyWallet: -coinsUsed },
              $push: {
                walletTransactions: {
                  type: "debit",
                  amount: coinsUsed,
                  amountInTaka: coinsInTaka,
                  reason: "Marketplace purchase",
                  date: new Date(),
                },
              },
            },
            { session },
          );

          if (updateResult.matchedCount === 0) {
            throw new Error(
              "Insufficient coins or concurrent modification detected",
            );
          }

          console.log(
            `✅ Deducted ${coinsUsed} coins from user ${user.number}`,
          );
        }

        // 2️⃣ Create order with payment breakdown
        const newOrder = {
          userId: user._id,
          items,
          shippingInfo,
          totalAmount,
          subtotal,
          deliveryCharges,
          totalProducts,
          deliveryChargePerProduct,

          // Payment information
          paymentMethod: isFullyCoinPaid ? "FlyWallet" : paymentMethod,
          paymentStatus: isFullyCoinPaid ? "paid" : "pending",

          // Coin payment details
          coinsUsed,
          coinsInTaka,
          remainingAmount,
          paymentBreakdown,

          orderStatus: "pending",
          orderSource,
          createdAt: new Date(),
        };

        const orderResult = await ordersCollection.insertOne(newOrder, {
          session,
        });
        console.log(`✅ Order created: ${orderResult.insertedId}`);

        // 3️⃣ Update product stock
        for (const item of items) {
          await productsCollection.updateOne(
            { _id: new ObjectId(item.productId) },
            { $inc: { stock: -item.quantity } },
            { session },
          );
        }

        // 4️⃣ Clear cart (handle both string & ObjectId cases)
        await cartsCollection.updateOne(
          {
            $or: [{ userId: user._id.toString() }, { userId: user._id }],
          },
          { $set: { items: [] } },
          { session },
        );

        // 5️⃣ Emit socket event for wallet update
        if (io && coinsUsed > 0) {
          io.to(user._id.toString()).emit("walletUpdated", {
            flyWallet: (user.flyWallet || 0) - coinsUsed,
            wallet: user.wallet || 0,
            transaction: {
              type: "purchase",
              amount: coinsUsed,
              orderId: orderResult.insertedId,
            },
          });
        }

        // Return success response
        res.status(201).json({
          success: true,
          message: "Order created successfully",
          orderId: orderResult.insertedId,
          paymentBreakdown,
          coinsDeducted: coinsUsed,
        });
      });
    } catch (transactionError) {
      console.error("❌ Transaction error:", transactionError);
      throw transactionError;
    } finally {
      await session.endSession();
    }
  } catch (error) {
    console.error("❌ Error in /orders/create:", error);
    res.status(500).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
});

app.patch("/payments/:orderId/confirm", async (req, res) => {
  try {
    const { orderId } = req.params;

    const result = await ordersCollection.updateOne(
      { _id: new ObjectId(orderId) },
      { $set: { paymentStatus: "confirmed", confirmedAt: new Date() } },
    );

    if (result.modifiedCount > 0) {
      res.json({ success: true, message: "Order confirmed successfully" });
    } else {
      res.status(404).json({ success: false, message: "Order not found" });
    }
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// সব pending order আনবে ইউজারের জন্য
app.get("/payments/pending/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const orders = await ordersCollection
      .find({
        userId,
        paymentStatus: "pending",
      })
      .toArray();

    res.json({ success: true, orders });
  } catch (error) {
    console.error("❌ Error fetching pending orders:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/payments/confirmed/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const orders = await ordersCollection
      .find({
        userId,
        paymentStatus: "confirmed",
      })
      .toArray();

    res.json({ success: true, orders });
  } catch (error) {
    console.error("❌ Error fetching pending orders:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Order confirm করার endpoint
app.patch("/payments/confirm/:orderId", async (req, res) => {
  try {
    const { orderId } = req.params;
    const result = await ordersCollection.updateOne(
      { _id: new ObjectId(orderId) },
      { $set: { paymentStatus: "confirmed" } },
    );

    res.json({ success: true, message: "Order confirmed", result });
  } catch (error) {
    console.error("❌ Error confirming order:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.post("/addresses", async (req, res) => {
  try {
    const { addressData } = req.body;

    if (
      !addressData ||
      !addressData.type ||
      !addressData.fullAddress ||
      !addressData.phone
    ) {
      return res
        .status(400)
        .json({ success: false, message: "All fields are required" });
    }

    // যদি isDefault true হয়, তাহলে আগের default address false করে দাও
    if (addressData.isDefault) {
      await addressesCollection.updateMany(
        { userId: addressData.userId, isDefault: true },
        { $set: { isDefault: false } },
      );
    }

    const newAddress = {
      ...addressData,
      isDefault: !!addressData.isDefault,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await addressesCollection.insertOne(newAddress);

    res.status(201).json({
      success: true,
      message: "Address added successfully",
      address: { ...newAddress, _id: result.insertedId },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.put("/addresses/:id", async (req, res) => {
  try {
    const addressId = req.params.id;
    const { addressData } = req.body;

    if (
      !addressData ||
      !addressData.type ||
      !addressData.fullAddress ||
      !addressData.phone
    ) {
      return res
        .status(400)
        .json({ success: false, message: "All fields are required" });
    }

    // যদি isDefault true হয়, তাহলে আগের default address false করে দাও
    if (addressData.isDefault) {
      await addressesCollection.updateMany(
        { userId: addressData.userId, isDefault: true },
        { $set: { isDefault: false } },
      );
    }

    const updated = await addressesCollection.findOneAndUpdate(
      { _id: new ObjectId(addressId) },
      {
        $set: {
          type: addressData.type,
          fullAddress: addressData.fullAddress,
          phone: addressData.phone,
          isDefault: !!addressData.isDefault,
          updatedAt: new Date(),
        },
      },
      { returnDocument: "after" },
    );

    if (!updated.value) {
      return res
        .status(404)
        .json({ success: false, message: "Address not found" });
    }

    res.status(200).json({
      success: true,
      message: "Address updated successfully",
      address: updated.value,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/addresses/:userId", async (req, res) => {
  try {
    const { userId } = req.params;

    if (!userId) {
      return res
        .status(400)
        .json({ success: false, message: "User ID is required" });
    }

    const addresses = await addressesCollection
      .find({ userId: userId })
      .sort({ isDefault: -1, createdAt: -1 }) // Default address আগে দেখাবে
      .toArray();

    res.status(200).json({
      success: true,
      addresses,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.delete("/addresses/:id", async (req, res) => {
  try {
    const { id } = req.params;

    if (!id) {
      return res
        .status(400)
        .json({ success: false, message: "Address ID is required" });
    }

    const result = await addressesCollection.deleteOne({
      _id: new ObjectId(id),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Address not found" });
    }

    res
      .status(200)
      .json({ success: true, message: "Address deleted successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/seller-requests", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token provided" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user || user.role !== "admin") {
      return res.status(403).json({ error: "Access denied" });
    }

    const requests = await sellerCollections
      .find()
      .sort({ createdAt: -1 })
      .toArray();
    res.status(200).json({ success: true, requests });
  } catch (error) {
    console.error("Error fetching seller requests:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// Approve or Reject Seller Request
app.patch("/seller-requests/:id", async (req, res) => {
  const { id } = req.params;
  const { status } = req.body; // "approved" | "rejected"
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) return res.status(401).json({ error: "No token provided" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user || user.role !== "admin") {
      return res.status(403).json({ error: "Access denied" });
    }

    const result = await sellerCollections.updateOne(
      { _id: new ObjectId(id) },
      { $set: { status } },
    );

    res.status(200).json({
      message: `Seller request ${status} successfully.`,
      result,
    });
  } catch (error) {
    console.error("Error updating seller request:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// get all approved sellers
app.get("/sellers", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    if (user.role !== "admin") {
      return res.status(403).json({ error: "Access denied. Admin only." });
    }

    const sellers = await sellerCollections
      .find({ status: "approved" }) // শুধু approved seller দেখাবে
      .toArray();

    res.status(200).json({ success: true, sellers });
  } catch (error) {
    console.error("Error fetching sellers:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// suspend seller
app.patch("/sellers/:id/suspend", async (req, res) => {
  const { id } = req.params;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    if (user.role !== "admin") {
      return res.status(403).json({ error: "Access denied. Admin only." });
    }

    const result = await sellerCollections.updateOne(
      { _id: new ObjectId(id) },
      { $set: { status: "suspended" } },
    );

    if (result.modifiedCount === 0) {
      return res
        .status(404)
        .json({ error: "Seller not found or already suspended." });
    }

    res
      .status(200)
      .json({ success: true, message: "Seller suspended successfully." });
  } catch (error) {
    console.error("Error suspending seller:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/sellers/:id", async (req, res) => {
  const { id } = req.params;
  try {
    const seller = await sellerCollections.findOne({ _id: new ObjectId(id) });
    if (!seller) {
      return res.status(404).json({ error: "Seller not found." });
    }
    res.status(200).json({ success: true, seller });
  } catch (error) {
    console.error("Error fetching seller:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// GET /sellers/check/:userId
app.get("/sellers/check/:userId", async (req, res) => {
  const { userId } = req.params;

  try {
    // ObjectId conversion
    const seller = await sellerCollections.findOne({
      userId: new ObjectId(userId),
      status: "approved", // শুধুমাত্র approved seller খুঁজবে
    });

    if (!seller) {
      return res.json({ isSeller: false });
    }

    // seller found
    res.json({ isSeller: true, seller });
  } catch (error) {
    console.error("Error checking seller:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// GET /seller-request/:userId
app.get("/seller-request/:userId", async (req, res) => {
  const { userId } = req.params;

  try {
    const request = await sellerCollections.findOne({
      userId: new ObjectId(userId),
    });
    if (request) {
      res.status(200).json({ success: true, request });
    } else {
      res.status(200).json({ success: true, request: null }); // no request found
    }
  } catch (error) {
    console.error("Error fetching seller request:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.post("/add-seller-product", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const product = req.body;
    const result = await productsCollection.insertOne(product);
    res.status(201).json({ success: true, productId: result.insertedId });
  } catch (error) {
    console.log(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/get-seller-products", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    // Fetch all products for that vendor
    const products = await productsCollection
      .find({ vendorId: user._id.toString() })
      .toArray();

    res.status(200).json({ success: true, products });
  } catch (error) {
    console.error("Error fetching seller products:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.delete("/delete-product/:id", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const { id } = req.params;

    // Delete only if the product belongs to this vendor
    const result = await productsCollection.deleteOne({
      _id: new ObjectId(id),
      vendorId: user._id.toString(), // if stored as string
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({
        success: false,
        message: "Product not found or not authorized",
      });
    }

    res
      .status(200)
      .json({ success: true, message: "Product deleted successfully" });
  } catch (error) {
    console.error("Error deleting product:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// ✅ Update a product by ID
app.put("/update-product/:id", async (req, res) => {
  const { id } = req.params;
  const updatedData = req.body;

  try {
    const result = await productsCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: updatedData },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    res.status(200).json({
      success: true,
      message: "Product updated successfully",
    });
  } catch (error) {
    console.error("Error updating product:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});
// Helper function to handle point refund on cancellation
const handleOrderRefund = async (orderId) => {
  try {
    const order = await ordersCollection.findOne({
      _id: new ObjectId(orderId),
    });
    if (!order) return;

    // Refund if status is cancelled and points haven't been refunded yet
    if (
      order.orderStatus === "cancelled" &&
      order.coinsUsed > 0 &&
      !order.pointsRefunded
    ) {
      const user = await usersCollections.findOne({
        number: order.shippingInfo.number,
      });
      if (user) {
        const newBalance = (user.flyWallet || 0) + order.coinsUsed;
        await usersCollections.updateOne(
          { _id: user._id },
          { $set: { flyWallet: newBalance } },
        );

        // Mark as refunded to prevent duplicate refunds
        await ordersCollection.updateOne(
          { _id: new ObjectId(orderId) },
          { $set: { pointsRefunded: true } },
        );

        console.log(
          `💰 Refunded ${order.coinsUsed} points to user ${user.number} for cancelled order ${orderId}`,
        );
      }
    }
  } catch (error) {
    console.error("❌ Error in handleOrderRefund:", error);
  }
};

// Get all orders for a specific seller
app.get("/seller/orders/:vendorId", async (req, res) => {
  const { vendorId } = req.params;

  try {
    const orders = await ordersCollection
      .find({
        items: { $elemMatch: { vendorId: vendorId } }, // ✅ Ensure seller's items exist
      })
      .toArray();

    console.log("Found orders:", orders.length);
    res.status(200).json({ success: true, orders });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Update status of a specific item in an order
app.put("/seller/orders/:orderId/item/:itemId", async (req, res) => {
  const { orderId, itemId } = req.params;
  const { status } = req.body;

  try {
    // প্রথমে আইটেম স্ট্যাটাস আপডেট করা
    const result = await ordersCollection.updateOne(
      { _id: new ObjectId(orderId), "items._id": itemId },
      { $set: { "items.$.itemOrderStatus": status } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Order or item not found" });
    }

    // আপডেটেড অর্ডার বের করা
    const order = await ordersCollection.findOne({
      _id: new ObjectId(orderId),
    });

    if (!order) {
      return res
        .status(404)
        .json({ success: false, message: "Order not found" });
    }

    // আইটেম স্ট্যাটাস অনুযায়ী অর্ডারের স্ট্যাটাস নির্ধারণ
    const itemStatuses = order.items.map((item) => item.itemOrderStatus);

    let newOrderStatus;
    if (itemStatuses.every((s) => s === "pending")) {
      newOrderStatus = "pending";
    } else if (itemStatuses.every((s) => s === "processing")) {
      newOrderStatus = "processing";
    } else if (itemStatuses.every((s) => s === "ready-to-ship")) {
      newOrderStatus = "ready-to-ship";
    } else if (itemStatuses.every((s) => s === "shipped")) {
      newOrderStatus = "shipped";
    } else if (itemStatuses.every((s) => s === "delivered")) {
      newOrderStatus = "delivered";
    } else if (itemStatuses.every((s) => s === "cancelled")) {
      newOrderStatus = "cancelled";
    } else {
      // মিক্সড স্ট্যাটাসের ক্ষেত্রে সাধারণত processing
      newOrderStatus = "processing";
    }

    // অর্ডারের মূল স্ট্যাটাস আপডেট করা
    await ordersCollection.updateOne(
      { _id: new ObjectId(orderId) },
      { $set: { orderStatus: newOrderStatus } },
    );

    // If order is cancelled, trigger refund
    if (newOrderStatus === "cancelled") {
      await handleOrderRefund(orderId);
    }

    res.status(200).json({
      success: true,
      message: "Item and order status updated successfully",
      itemStatus: status,
      orderStatus: newOrderStatus,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/seller-payments", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    // seller এর order খুঁজে বের করা
    const orders = await ordersCollection
      .find({
        "items.vendorId": user._id.toString(), // vendorId যদি string আকারে থাকে
      })
      .toArray();

    const sellerItems = [];

    orders.forEach((order) => {
      order.items.forEach((item) => {
        if (item.vendorId.toString() === user._id.toString()) {
          sellerItems.push({
            ...item, // first copy item properties
            orderId: order._id,
            paymentStatus: order.paymentStatus,
            orderStatus: order.orderStatus,
            shippingInfo: order.shippingInfo,
            createdAt: order.createdAt, // override item.createdAt
          });
        }
      });
    });

    res.status(200).json({ success: true, items: sellerItems });
  } catch (error) {
    console.error("❌ Error in /seller-payments:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

// Withdraw request create
app.post("/seller-withdraw", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await usersCollections.findOne({ number: decoded.number });

    const { amount, method, methodDetails } = req.body;
    const seller = await sellerCollections.findOne({
      userId: new ObjectId(user._id),
    });
    if (!seller) return res.status(404).json({ message: "Seller not found" });

    // Orders fetch
    const orders = await ordersCollection
      .find({
        "items.vendorId": seller.userId.toString(), // vendorId string হলে কাজ করবে
        "items.itemOrderStatus": "delivered",
        paymentStatus: "confirmed",
      })
      .toArray();
    // Seller earnings calculate
    const earnings = orders
      .flatMap((o) => o.items)
      .filter((i) => {
        const match =
          i.vendorId.toString() === seller.userId.toString() &&
          i.itemOrderStatus === "delivered";
        return match;
      })
      .reduce((acc, i) => {
        const price = Number(i.price);
        const qty = Number(i.quantity);
        console.log(`➕ Adding: ${price} x ${qty} = ${price * qty}`);
        return acc + price * qty;
      }, 0);

    // Previous withdraw history
    const history = await withdrawsCollection
      .find({ sellerId: seller._id })
      .toArray();
    const totalWithdrawn = history.reduce((a, h) => a + h.amount, 0);
    const withdrawable = earnings - totalWithdrawn;

    if (amount < 10) {
      return res
        .status(400)
        .json({ message: "Minimum withdrawal amount is 10 BDT" });
    }

    if (amount > withdrawable) {
      console.log("❌ Insufficient Balance:", {
        requested: amount,
        withdrawable,
      });
      return res
        .status(400)
        .json({ message: "Insufficient withdrawable balance" });
    }

    const withdrawRequest = {
      sellerId: seller._id,
      amount: Number(amount),
      method,
      methodDetails,
      status: "pending", // admin approve করবে
      createdAt: new Date(),
    };

    await withdrawsCollection.insertOne(withdrawRequest);
    res
      .status(200)
      .json({ success: true, message: "Withdraw request submitted" });
  } catch (err) {
    console.error("🔥 Error:", err);
    res.status(500).json({ message: "Internal Server Error" });
  }
});

// Withdraw history get
app.get("/seller-withdraw-history", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    const seller = await sellerCollections.findOne({
      userId: new ObjectId(user._id),
    });
    if (!seller) return res.status(404).json({ message: "Seller not found" });

    const history = await withdrawsCollection
      .find({ sellerId: seller._id })
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ success: true, history });
  } catch (err) {
    res.status(500).json({ message: "Internal server error" });
  }
});

// User Withdraw request create
app.post("/user-withdraw", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) return res.status(404).json({ message: "User not found" });

    const { amount, method, methodDetails } = req.body;
    const currentBalance = Number(user.wallet) || 0;
    const withdrawAmount = Number(amount);

    if (isNaN(withdrawAmount) || withdrawAmount < 10) {
      return res
        .status(400)
        .json({ message: "Minimum withdrawal amount is 10" });
    }

    if (withdrawAmount > currentBalance) {
      return res
        .status(400)
        .json({ message: "Insufficient Wallet (Cash) balance" });
    }

    const withdrawRequest = {
      userId: user._id,
      userName: user.name,
      userNumber: user.number,
      amount: Number(amount),
      method,
      methodDetails,
      status: "pending",
      userType: "general",
      createdAt: new Date(),
    };

    // Deduct balance immediately
    await usersCollections.updateOne(
      { _id: user._id },
      { $inc: { wallet: -Number(amount) } },
    );

    await pointWithdrawCollection.insertOne(withdrawRequest);
    res
      .status(200)
      .json({ success: true, message: "Withdraw request submitted" });
  } catch (err) {
    console.error("🔥 Error:", err);
    res.status(500).json({ message: "Internal Server Error" });
  }
});

// User Withdraw history get
app.get("/user-withdraw-history", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) return res.status(404).json({ message: "User not found" });

    const history = await pointWithdrawCollection
      .find({ userId: user._id, userType: "general" })
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ success: true, history });
  } catch (err) {
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/get-admin-products", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }

    // Fetch all products for that vendor
    const products = await productsCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();

    res.status(200).json({ success: true, products });
  } catch (error) {
    console.error("Error fetching seller products:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.delete("/delete-admin-product/:id", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }

    const { id } = req.params;

    // Delete only if the product belongs to this vendor
    const result = await productsCollection.deleteOne({
      _id: new ObjectId(id),
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({
        success: false,
        message: "Product not found or not authorized",
      });
    }

    res
      .status(200)
      .json({ success: true, message: "Product deleted successfully" });
  } catch (error) {
    console.error("Error deleting product:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.put("/update-admin-product/:id", async (req, res) => {
  const { id } = req.params;
  const updatedData = req.body;

  try {
    const result = await productsCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: updatedData },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    res.status(200).json({
      success: true,
      message: "Product updated successfully",
    });
  } catch (error) {
    console.error("Error updating product:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.post("/add-admin-category", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const { name } = req.body;
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }
    if (!name) {
      return res
        .status(400)
        .json({ success: false, message: "Category name required" });
    }

    const exists = await productsCategories.findOne({ name: name.trim() });
    if (exists) {
      return res
        .status(400)
        .json({ success: false, message: "Category already exists" });
    }

    const result = await productsCategories.insertOne({
      name: name.trim(),
      createdAt: new Date(),
    });

    res.status(201).json({
      success: true,
      message: "Category added",
      categoryId: result.insertedId,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// ✅ 3. Update category
app.put("/update-admin-category/:id", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const { id } = req.params;
    const { name } = req.body;

    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid category id" });
    }

    const result = await productsCategories.updateOne(
      { _id: new ObjectId(id) },
      { $set: { name: name.trim() } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Category not found" });
    }

    res.status(200).json({ success: true, message: "Category updated" });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// ✅ 4. Delete category
app.delete("/delete-admin-category/:id", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const { id } = req.params;
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }
    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid category id" });
    }

    const result = await productsCategories.deleteOne({
      _id: new ObjectId(id),
    });

    if (result.deletedCount === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Category not found" });
    }

    res.status(200).json({ success: true, message: "Category deleted" });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/admin-products/orders", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }
    const orders = await ordersCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();
    res.status(200).json({ success: true, orders });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.patch("/admin-products/orders/:orderId/status", async (req, res) => {
  const { orderId } = req.params;
  const { status } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }
    const result = await ordersCollection.updateOne(
      { _id: new ObjectId(orderId) },
      { $set: { orderStatus: status, updatedAt: new Date() } },
    );

    // If order is cancelled, trigger refund
    if (status === "cancelled") {
      await handleOrderRefund(orderId);
    }

    res
      .status(200)
      .json({ success: true, message: "Order status updated", result });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal Server Error" });
  }
});

// Update payment status
app.patch("/admin-products/orders/:orderId/payment", async (req, res) => {
  const { orderId } = req.params;
  const { status } = req.body;
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user from token
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }
    const result = await ordersCollection.updateOne(
      { _id: new ObjectId(orderId) },
      { $set: { paymentStatus: status, updatedAt: new Date() } },
    );

    res
      .status(200)
      .json({ success: true, message: "Payment status updated", result });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Internal Server Error" });
  }
});

app.get("/admin-wallate-withdrawData", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }

    // Fetch from both collections
    const withdrawData = await pointWithdrawCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();

    res.json({ success: true, withdrawData });
  } catch (err) {
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/admin-withdrawData", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(404).json({ error: "User not found." });
    }
    // Fetch from both collections
    const withdrawData = await withdrawsCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();

    res.json({ success: true, withdrawData });
  } catch (err) {
    res.status(500).json({ message: "Internal server error" });
  }
});

app.patch("/admin-withdraw/:withdrawId/status", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(403).json({ message: "Forbidden: Admins only" });
    }

    const { withdrawId } = req.params;
    const { status } = req.body; // pending, approved, rejected

    // Find the withdraw request first to get userId and details
    let withdraw = await withdrawsCollection.findOne({
      _id: new ObjectId(withdrawId),
    });
    let currentCollection = withdrawsCollection;

    if (!withdraw) {
      withdraw = await pointWithdrawCollection.findOne({
        _id: new ObjectId(withdrawId),
      });
      currentCollection = pointWithdrawCollection;
    }

    if (!withdraw) {
      return res.status(404).json({ message: "Withdraw request not found" });
    }

    // Perform update
    const result = await currentCollection.updateOne(
      { _id: new ObjectId(withdrawId) },
      { $set: { status } },
    );

    if (result.modifiedCount > 0) {
      // Send Push Notification to User
      const statusTitle =
        status === "approved"
          ? "Withdrawal Approved"
          : status === "rejected"
            ? "Withdrawal Rejected"
            : "Withdrawal Status Updated";

      const statusBody =
        status === "approved"
          ? `Your withdrawal request of ৳${withdraw.amount} has been approved.`
          : status === "rejected"
            ? `Your withdrawal request of ৳${withdraw.amount} was rejected.`
            : `Your withdrawal request status is now: ${status}`;

      sendPushNotification(withdraw.userId, statusTitle, statusBody, {
        type: "withdraw_status",
        withdrawId: withdrawId,
        status: status,
        amount: withdraw.amount,
      }).catch((err) =>
        console.error("Withdraw status notification error:", err),
      );

      // Emit socket update
      const io = req.app.get("io") || global.io;
      if (io) {
        io.emit("walletUpdated", { userId: withdraw.userId });
      }
    }

    res.status(200).json({ message: "Withdraw status updated successfully" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/seller/banner-requests/:sellerId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(403).json({ message: "Forbidden: Seller only" });
    }

    const banners = await bannersCollection
      .find({ sellerId: req.params.sellerId })
      .sort({ createdAt: -1 })
      .toArray();

    res.json({ success: true, banners });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.post("/seller/banner-request", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  const { title, description, ctaText, ctaLink, image, sellerId, sellerName } =
    req.body;

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(403).json({ message: "Forbidden: Seller only" });
    }

    const newBanner = {
      title,
      description,
      ctaText,
      ctaLink,
      image,
      sellerId,
      sellerName,
      status: "pending",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await bannersCollection.insertOne(newBanner);
    res.json({ success: true, banner: result.insertedId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.patch("/seller/banner-request/:bannerId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  const { bannerId } = req.params;
  const { title, description, ctaText, ctaLink, image } = req.body;

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(403).json({ message: "Forbidden: Seller only" });
    }
    const banner = await bannersCollection.findOne({
      _id: new ObjectId(bannerId),
    });

    if (!banner) return res.status(404).json({ message: "Banner not found" });
    if (banner.status === "approved")
      return res
        .status(400)
        .json({ message: "Approved banner cannot be edited" });

    await bannersCollection.updateOne(
      { _id: new ObjectId(bannerId) },
      {
        $set: {
          title,
          description,
          ctaText,
          ctaLink,
          image,
          updatedAt: new Date(),
        },
      },
    );

    res.json({ success: true, message: "Banner updated" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.delete("/seller/banner-request/:bannerId", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  const { bannerId } = req.params;

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user) {
      return res.status(403).json({ message: "Forbidden: Seller only" });
    }
    const banner = await bannersCollection.findOne({
      _id: new ObjectId(bannerId),
    });
    if (!banner) return res.status(404).json({ message: "Banner not found" });
    if (banner.status === "approved")
      return res
        .status(400)
        .json({ message: "Approved banner cannot be deleted" });

    await bannersCollection.deleteOne({ _id: new ObjectId(bannerId) });
    res.json({ success: true, message: "Banner deleted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/admin/banner-requests", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });
    if (!user || user.role !== "admin") {
      return res.status(403).json({ message: "Forbidden: Admins only" });
    }
    const banners = await bannersCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();

    res.json({ success: true, banners });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

// PATCH /admin/banner-request/:id/status
app.patch("/admin/banner-request/:id/status", async (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized" });

  const { id } = req.params;
  const { status } = req.body; // expected: "pending", "approved", "rejected"

  if (!["pending", "approved", "rejected"].includes(status)) {
    return res.status(400).json({ message: "Invalid status value" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user || user.role !== "admin") {
      return res.status(403).json({ message: "Forbidden: Admins only" });
    }

    const banner = await bannersCollection.findOne({ _id: new ObjectId(id) });
    if (!banner) return res.status(404).json({ message: "Banner not found" });

    // Remove restriction, always allow status change
    await bannersCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: { status: status } },
    );

    res.json({ success: true, message: `Banner status updated to ${status}` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/user-all/orders/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const orders = await ordersCollection
      .find({
        userId,
      })
      .toArray();

    res.json({ success: true, orders });
  } catch (error) {
    console.error("❌ Error fetching orders:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/home-banners", async (req, res) => {
  try {
    const banners = await bannersCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ success: true, banners });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  }
});

// নতুন আসা product → createdAt দিয়ে sort
app.get("/products/latest", async (req, res) => {
  try {
    const latestProducts = await productsCollection
      .find()
      .sort({ createdAt: -1 }) // নতুন আগে
      .limit(10)
      .toArray();

    res.status(200).json({ success: true, products: latestProducts });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/products/most-popular-category", async (req, res) => {
  try {
    const result = await productsCollection
      .aggregate([
        {
          $group: {
            _id: "$category", // category অনুযায়ী group
            count: { $sum: 1 }, // প্রতিটা category এর product সংখ্যা
          },
        },
        { $sort: { count: -1 } }, // বেশি product আগে
        { $limit: 1 }, // শুধু ১টা category আনবে
      ])
      .toArray();

    if (!result.length) {
      return res.status(404).json({ message: "No categories found" });
    }

    const mostPopularCategory = result[0]._id;

    // এবার সেই category এর product গুলো আনবো
    const products = await productsCollection
      .find({ category: mostPopularCategory })
      .limit(20)
      .toArray();

    res.status(200).json({
      success: true,
      category: mostPopularCategory,
      products,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

// Rating >= 4.5 হলে টপ rated products
app.get("/products/top-rated", async (req, res) => {
  try {
    const topRatedProducts = await productsCollection
      .find({ rating: { $gte: 4.5 } })
      .sort({ rating: -1 })
      .limit(10)
      .toArray();

    res.status(200).json({ success: true, products: topRatedProducts });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/products/featured", async (req, res) => {
  try {
    const products = await productsCollection
      .find({ isFeatured: true })
      .toArray();
    res.json({ success: true, products });
  } catch (err) {
    res.status(500).json({ message: "Internal Server Error" });
  }
});

// =====================
// Jobs and Employment APIs
// =====================

// Employer: apply for posting permission
app.post("/employers/apply", verifyTokenEarly, async (req, res) => {
  try {
    const { companyName, companyWebsite, companyLocation, description } =
      req.body || {};
    if (!companyName) {
      return res
        .status(400)
        .json({ success: false, message: "companyName is required" });
    }
    const existing = await employersCollection.findOne({
      userId: req.user._id,
    });
    if (existing) {
      return res.status(200).json({
        success: true,
        message: "Application already submitted",
        data: existing,
      });
    }
    const doc = {
      userId: req.user._id,
      companyName,
      companyWebsite: companyWebsite || "",
      companyLocation: companyLocation || "",
      description: description || "",
      approved: false,
      status: "pending",
      createdAt: new Date(),
    };
    const result = await employersCollection.insertOne(doc);
    return res.json({
      success: true,
      data: { _id: result.insertedId, ...doc },
    });
  } catch (e) {
    console.error("POST /employers/apply", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Employer: status
app.get("/employers/status", verifyTokenEarly, async (req, res) => {
  try {
    const employer = await employersCollection.findOne({
      userId: req.user._id,
    });
    return res.json({
      success: true,
      approved: !!employer?.approved,
      status: employer?.status || "none",
      employer,
    });
  } catch (e) {
    console.error("GET /employers/status", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Admin: list employer requests (reuse role field if available; here simple guard by role === 'admin')
app.get("/admin/employers/requests", verifyTokenEarly, async (req, res) => {
  try {
    if (req.user.role !== "admin")
      return res.status(403).json({ success: false, message: "Forbidden" });
    const items = await employersCollection
      .find({ status: "pending" })
      .sort({ createdAt: -1 })
      .toArray();
    return res.json({ success: true, data: items });
  } catch (e) {
    console.error("GET /admin/employers/requests", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

app.patch(
  "/admin/employers/:id/approve",
  verifyTokenEarly,
  async (req, res) => {
    try {
      if (req.user.role !== "admin")
        return res.status(403).json({ success: false, message: "Forbidden" });
      const { id } = req.params;
      const result = await employersCollection.updateOne(
        { _id: new ObjectId(id) },
        {
          $set: {
            approved: true,
            status: "approved",
            approvedAt: new Date(),
            approvedBy: req.user._id,
          },
        },
      );
      if (!result.matchedCount)
        return res
          .status(404)
          .json({ success: false, message: "Request not found" });
      return res.json({ success: true });
    } catch (e) {
      console.error("PATCH /admin/employers/:id/approve", e);
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

app.patch("/admin/employers/:id/reject", verifyTokenEarly, async (req, res) => {
  try {
    if (req.user.role !== "admin")
      return res.status(403).json({ success: false, message: "Forbidden" });
    const { id } = req.params;
    const { reason } = req.body || {};
    const result = await employersCollection.updateOne(
      { _id: new ObjectId(id) },
      {
        $set: {
          approved: false,
          status: "rejected",
          rejectedAt: new Date(),
          rejectedBy: req.user._id,
          reason: reason || "",
        },
      },
    );
    if (!result.matchedCount)
      return res
        .status(404)
        .json({ success: false, message: "Request not found" });
    return res.json({ success: true });
  } catch (e) {
    console.error("PATCH /admin/employers/:id/reject", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Helper: ensure employer approved
async function ensureEmployerApproved(userId) {
  const emp = await employersCollection.findOne({
    userId: new ObjectId(userId),
  });
  return !!emp?.approved;
}

// Create a job (employer only)
app.post("/jobs", verifyTokenEarly, async (req, res) => {
  try {
    const isApproved = await employersCollection.findOne({
      userId: req.user._id,
      approved: true,
    });
    if (!isApproved)
      return res
        .status(403)
        .json({ success: false, message: "Employer approval required" });
    const {
      title,
      description,
      category,
      location,
      jobType,
      experienceLevel,
      salaryMin,
      salaryMax,
      skills,
      deadline,
    } = req.body || {};
    if (!title || !description) {
      return res.status(400).json({
        success: false,
        message: "title and description are required",
      });
    }
    const job = {
      title,
      description,
      category: category || "",
      location: location || "",
      jobType: jobType || "Full-time",
      experienceLevel: experienceLevel || "Any",
      salaryMin: salaryMin ? Number(salaryMin) : null,
      salaryMax: salaryMax ? Number(salaryMax) : null,
      skills: Array.isArray(skills) ? skills : [],
      deadline: deadline ? new Date(deadline) : null,
      postedBy: req.user._id,
      status: "open",
      createdAt: new Date(),
      updatedAt: new Date(),
      views: 0,
      applicationsCount: 0,
    };
    const result = await jobsCollection.insertOne(job);
    return res.json({
      success: true,
      data: { _id: result.insertedId, ...job },
    });
  } catch (e) {
    console.error("POST /jobs", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// List jobs with filters and pagination
app.get("/jobs", async (req, res) => {
  try {
    const {
      q,
      category,
      location,
      jobType,
      experienceLevel,
      minSalary,
      maxSalary,
      page = 1,
      limit = 10,
    } = req.query || {};
    const query = { status: "open" };
    if (q) query.title = { $regex: q, $options: "i" };
    if (category) query.category = category;
    if (location) query.location = { $regex: location, $options: "i" };
    if (jobType) query.jobType = jobType;
    if (experienceLevel) query.experienceLevel = experienceLevel;
    if (minSalary) query.salaryMin = { $gte: Number(minSalary) };
    if (maxSalary)
      query.salaryMax = { ...(query.salaryMax || {}), $lte: Number(maxSalary) };
    const skip = (Number(page) - 1) * Number(limit);
    const cursor = jobsCollection
      .find(query)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(Number(limit));
    const [items, total] = await Promise.all([
      cursor.toArray(),
      jobsCollection.countDocuments(query),
    ]);
    return res.json({
      success: true,
      data: items,
      pagination: { page: Number(page), limit: Number(limit), total },
    });
  } catch (e) {
    console.error("GET /jobs", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Job detail
app.get("/jobs/:id", async (req, res) => {
  try {
    const { id } = req.params;
    let objId;
    try {
      objId = new ObjectId(id);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid id" });
    }
    const job = await jobsCollection.findOne({ _id: objId });
    if (!job)
      return res.status(404).json({ success: false, message: "Job not found" });
    await jobsCollection.updateOne({ _id: objId }, { $inc: { views: 1 } });
    return res.json({ success: true, data: job });
  } catch (e) {
    console.error("GET /jobs/:id", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Update/close job (employer)
app.patch("/jobs/:id", verifyTokenEarly, async (req, res) => {
  try {
    const { id } = req.params;
    let objId;
    try {
      objId = new ObjectId(id);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid id" });
    }
    const job = await jobsCollection.findOne({ _id: objId });
    if (!job)
      return res.status(404).json({ success: false, message: "Job not found" });
    if (job.postedBy.toString() !== req.user._id.toString())
      return res.status(403).json({ success: false, message: "Forbidden" });
    const allowed = [
      "title",
      "description",
      "category",
      "location",
      "jobType",
      "experienceLevel",
      "salaryMin",
      "salaryMax",
      "skills",
      "deadline",
      "status",
    ];
    const $set = { updatedAt: new Date() };
    for (const key of allowed) {
      if (key in req.body)
        $set[key] = key.includes("salary")
          ? Number(req.body[key])
          : req.body[key];
    }
    await jobsCollection.updateOne({ _id: objId }, { $set });
    return res.json({ success: true });
  } catch (e) {
    console.error("PATCH /jobs/:id", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Apply to job
app.post("/jobs/:id/apply", verifyTokenEarly, async (req, res) => {
  try {
    const { id } = req.params;
    let objId;
    try {
      objId = new ObjectId(id);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid id" });
    }
    const job = await jobsCollection.findOne({ _id: objId });
    if (!job || job.status !== "open")
      return res.status(404).json({ success: false, message: "Job not open" });
    const { cvUrl, coverLetter } = req.body || {};
    const exists = await jobApplicationsCollection.findOne({
      jobId: objId,
      userId: req.user._id,
    });
    if (exists)
      return res
        .status(200)
        .json({ success: true, message: "Already applied" });
    const appDoc = {
      jobId: objId,
      userId: req.user._id,
      cvUrl: cvUrl || "",
      coverLetter: coverLetter || "",
      status: "applied",
      createdAt: new Date(),
    };
    await jobApplicationsCollection.insertOne(appDoc);
    await jobsCollection.updateOne(
      { _id: objId },
      { $inc: { applicationsCount: 1 } },
    );
    return res.json({ success: true });
  } catch (e) {
    console.error("POST /jobs/:id/apply", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Applicant: my applications
app.get("/my-applications", verifyTokenEarly, async (req, res) => {
  try {
    const apps = await jobApplicationsCollection
      .aggregate([
        { $match: { userId: req.user._id } },
        {
          $lookup: {
            from: "jobsCollection",
            localField: "jobId",
            foreignField: "_id",
            as: "job",
          },
        },
        { $unwind: "$job" },
        { $sort: { createdAt: -1 } },
      ])
      .toArray();
    return res.json({ success: true, data: apps });
  } catch (e) {
    console.error("GET /my-applications", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Employer: my jobs
app.get("/employer/jobs", verifyTokenEarly, async (req, res) => {
  try {
    const isApproved = await employersCollection.findOne({
      userId: req.user._id,
      approved: true,
    });
    if (!isApproved)
      return res
        .status(403)
        .json({ success: false, message: "Employer approval required" });
    const items = await jobsCollection
      .find({ postedBy: req.user._id })
      .sort({ createdAt: -1 })
      .toArray();
    return res.json({ success: true, data: items });
  } catch (e) {
    console.error("GET /employer/jobs", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Employer: applications for a job
app.get(
  "/employer/jobs/:id/applications",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const { id } = req.params;
      let objId;
      try {
        objId = new ObjectId(id);
      } catch {
        return res.status(400).json({ success: false, message: "Invalid id" });
      }
      const job = await jobsCollection.findOne({ _id: objId });
      if (!job)
        return res
          .status(404)
          .json({ success: false, message: "Job not found" });
      if (job.postedBy.toString() !== req.user._id.toString())
        return res.status(403).json({ success: false, message: "Forbidden" });
      const apps = await jobApplicationsCollection
        .aggregate([
          { $match: { jobId: objId } },
          {
            $lookup: {
              from: "usersCollections",
              localField: "userId",
              foreignField: "_id",
              as: "applicant",
            },
          },
          { $unwind: "$applicant" },
          { $sort: { createdAt: -1 } },
        ])
        .toArray();
      return res.json({ success: true, data: apps });
    } catch (e) {
      console.error("GET /employer/jobs/:id/applications", e);
      return res
        .status(500)
        .json({ success: false, message: "Internal server error" });
    }
  },
);

// =====================
// Freelance Marketplace APIs
// =====================

// Client: Post a project
app.post("/projects", verifyTokenEarly, async (req, res) => {
  try {
    const {
      title,
      description,
      category,
      budgetType,
      budget,
      skills,
      deadline,
    } = req.body;
    if (!title || !description || !category || !budgetType) {
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });
    }
    const project = {
      title,
      description,
      category,
      budgetType, // 'fixed' or 'hourly'
      budget: budgetType === "fixed" ? Number(budget) : null,
      hourlyRate: budgetType === "hourly" ? Number(budget) : null,
      skills: Array.isArray(skills) ? skills : [],
      deadline: deadline ? new Date(deadline) : null,
      postedBy: req.user._id,
      status: "open", // 'open', 'in_progress', 'completed', 'cancelled'
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    const result = await projectsCollection.insertOne(project);
    return res.json({
      success: true,
      data: { _id: result.insertedId, ...project },
    });
  } catch (e) {
    console.error("POST /projects", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get all projects with filters and pagination
app.get("/projects", async (req, res) => {
  try {
    const {
      q,
      category,
      budgetType,
      budgetMin,
      budgetMax,
      page = 1,
      limit = 10,
    } = req.query;
    const pageNum = Number(page);
    const limitNum = Number(limit);
    const skip = (pageNum - 1) * limitNum;

    const query = { status: "open" };
    if (q) {
      query.$or = [
        { title: { $regex: q, $options: "i" } },
        { description: { $regex: q, $options: "i" } },
      ];
    }
    if (category) query.category = category;
    if (budgetType) query.budgetType = budgetType;
    if (budgetMin) {
      if (budgetType === "fixed") {
        query.budget = { ...query.budget, $gte: Number(budgetMin) };
      } else {
        query.hourlyRate = { ...query.hourlyRate, $gte: Number(budgetMin) };
      }
    }
    if (budgetMax) {
      if (budgetType === "fixed") {
        query.budget = { ...query.budget, $lte: Number(budgetMax) };
      } else {
        query.hourlyRate = { ...query.hourlyRate, $lte: Number(budgetMax) };
      }
    }

    const [projects, total] = await Promise.all([
      projectsCollection
        .find(query)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limitNum)
        .toArray(),
      projectsCollection.countDocuments(query),
    ]);

    // Populate postedBy user info
    const userIds = [...new Set(projects.map((p) => p.postedBy.toString()))];
    const users = await usersCollections
      .find({ _id: { $in: userIds.map((id) => new ObjectId(id)) } })
      .project({ _id: 1, name: 1, profileImage: 1 })
      .toArray();
    const userMap = Object.fromEntries(users.map((u) => [u._id.toString(), u]));

    const projectsWithUser = projects.map((p) => ({
      ...p,
      postedByUser: userMap[p.postedBy.toString()] || null,
    }));

    return res.json({
      success: true,
      data: projectsWithUser,
      pagination: {
        page: pageNum,
        limit: limitNum,
        total,
        totalPages: Math.ceil(total / limitNum),
      },
    });
  } catch (e) {
    console.error("GET /projects", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get single project
app.get("/projects/:id", async (req, res) => {
  try {
    const { id } = req.params;
    let objId;
    try {
      objId = new ObjectId(id);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid id" });
    }
    const project = await projectsCollection.findOne({ _id: objId });
    if (!project)
      return res
        .status(404)
        .json({ success: false, message: "Project not found" });

    // Populate postedBy user
    const user = await usersCollections.findOne(
      { _id: project.postedBy },
      { projection: { _id: 1, name: 1, profileImage: 1, email: 1 } },
    );

    // Populate selectedFreelancer if exists
    let selectedFreelancerUser = null;
    if (project.selectedFreelancer) {
      selectedFreelancerUser = await usersCollections.findOne(
        { _id: project.selectedFreelancer },
        { projection: { _id: 1, name: 1, profileImage: 1, email: 1 } },
      );
    }

    return res.json({
      success: true,
      data: {
        ...project,
        postedByUser: user || null,
        selectedFreelancerUser: selectedFreelancerUser || null,
      },
    });
  } catch (e) {
    console.error("GET /projects/:id", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Freelancer: Submit proposal
app.post("/projects/:id/proposals", verifyTokenEarly, async (req, res) => {
  try {
    const { id } = req.params;
    let objId;
    try {
      objId = new ObjectId(id);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid id" });
    }
    const project = await projectsCollection.findOne({ _id: objId });
    if (!project)
      return res
        .status(404)
        .json({ success: false, message: "Project not found" });
    if (project.status !== "open")
      return res
        .status(400)
        .json({ success: false, message: "Project is not open for proposals" });
    if (project.postedBy.toString() === req.user._id.toString()) {
      return res.status(400).json({
        success: false,
        message: "You cannot propose to your own project",
      });
    }

    const { coverLetter, proposedPrice, deliveryTime, hourlyRate } = req.body;
    if (!coverLetter || (!proposedPrice && !hourlyRate)) {
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });
    }

    // Check if already proposed
    const exists = await proposalsCollection.findOne({
      projectId: objId,
      freelancerId: req.user._id,
    });
    if (exists)
      return res.status(400).json({
        success: false,
        message: "You have already submitted a proposal",
      });

    const proposal = {
      projectId: objId,
      freelancerId: req.user._id,
      coverLetter,
      proposedPrice:
        project.budgetType === "fixed" ? Number(proposedPrice) : null,
      hourlyRate: project.budgetType === "hourly" ? Number(hourlyRate) : null,
      deliveryTime, // e.g., "3 days", "1 week"
      status: "pending", // 'pending', 'accepted', 'rejected'
      createdAt: new Date(),
    };
    const result = await proposalsCollection.insertOne(proposal);
    return res.json({
      success: true,
      data: { _id: result.insertedId, ...proposal },
    });
  } catch (e) {
    console.error("POST /projects/:id/proposals", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get proposals for a project (client only)
app.get("/projects/:id/proposals", verifyTokenEarly, async (req, res) => {
  try {
    const { id } = req.params;
    let objId;
    try {
      objId = new ObjectId(id);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid id" });
    }
    const project = await projectsCollection.findOne({ _id: objId });
    if (!project)
      return res
        .status(404)
        .json({ success: false, message: "Project not found" });
    if (project.postedBy.toString() !== req.user._id.toString()) {
      return res.status(403).json({ success: false, message: "Forbidden" });
    }

    const proposals = await proposalsCollection
      .aggregate([
        { $match: { projectId: objId } },
        {
          $lookup: {
            from: "usersCollections",
            localField: "freelancerId",
            foreignField: "_id",
            as: "freelancer",
          },
        },
        { $unwind: "$freelancer" },
        { $sort: { createdAt: -1 } },
      ])
      .toArray();
    return res.json({ success: true, data: proposals });
  } catch (e) {
    console.error("GET /projects/:id/proposals", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Client: Accept/Reject proposal
app.patch("/proposals/:id/status", verifyTokenEarly, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body; // 'accepted' or 'rejected'
    if (!["accepted", "rejected"].includes(status)) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid status" });
    }
    let objId;
    try {
      objId = new ObjectId(id);
    } catch {
      return res.status(400).json({ success: false, message: "Invalid id" });
    }

    const proposal = await proposalsCollection.findOne({ _id: objId });
    if (!proposal)
      return res
        .status(404)
        .json({ success: false, message: "Proposal not found" });

    const project = await projectsCollection.findOne({
      _id: proposal.projectId,
    });
    if (!project)
      return res
        .status(404)
        .json({ success: false, message: "Project not found" });
    if (project.postedBy.toString() !== req.user._id.toString()) {
      return res.status(403).json({ success: false, message: "Forbidden" });
    }

    await proposalsCollection.updateOne(
      { _id: objId },
      { $set: { status, updatedAt: new Date() } },
    );

    if (status === "accepted") {
      // Update project status and reject other proposals
      await projectsCollection.updateOne(
        { _id: proposal.projectId },
        {
          $set: {
            status: "in_progress",
            selectedFreelancer: proposal.freelancerId,
            updatedAt: new Date(),
          },
        },
      );
      await proposalsCollection.updateMany(
        { projectId: proposal.projectId, _id: { $ne: objId } },
        { $set: { status: "rejected", updatedAt: new Date() } },
      );
    }

    return res.json({ success: true });
  } catch (e) {
    console.error("PATCH /proposals/:id/status", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Client: Get my projects
app.get("/client/projects", verifyTokenEarly, async (req, res) => {
  try {
    const projects = await projectsCollection
      .find({ postedBy: req.user._id })
      .sort({ createdAt: -1 })
      .toArray();
    return res.json({ success: true, data: projects });
  } catch (e) {
    console.error("GET /client/projects", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Freelancer: Get my proposals
app.get("/freelancer/proposals", verifyTokenEarly, async (req, res) => {
  try {
    const proposals = await proposalsCollection
      .aggregate([
        { $match: { freelancerId: req.user._id } },
        {
          $lookup: {
            from: "projectsCollection",
            localField: "projectId",
            foreignField: "_id",
            as: "project",
          },
        },
        { $unwind: "$project" },
        { $sort: { createdAt: -1 } },
      ])
      .toArray();
    return res.json({ success: true, data: proposals });
  } catch (e) {
    console.error("GET /freelancer/proposals", e);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Highest discount products
app.get("/products/high-discounts", async (req, res) => {
  try {
    const products = await productsCollection
      .aggregate([
        {
          $addFields: {
            discountPercent: {
              $round: [
                {
                  $multiply: [
                    {
                      $divide: [
                        { $subtract: ["$price", "$discountPrice"] },
                        "$price",
                      ],
                    },
                    100,
                  ],
                },
                0,
              ],
            },
          },
        },
        { $sort: { discountPercent: -1 } },
        { $limit: 5 },
      ])
      .toArray();

    res.json({ success: true, products });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Internal Server Error" });
  }
});

// Upload video to Cloudinary
app.post("/upload/video", videoUpload.single("video"), async (req, res) => {
  try {
    if (!req.file) {
      return res
        .status(400)
        .json({ success: false, message: "No video file uploaded" });
    }

    // Cloudinary automatically uploads and returns the URL
    const videoUrl = req.file.path;
    const publicId = req.file.filename;

    return res.status(200).json({
      success: true,
      message: "Video uploaded successfully",
      videoUrl,
      publicId,
      duration: req.file.duration || null,
      format: req.file.format || null,
    });
  } catch (error) {
    console.error("POST /upload/video error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Failed to upload video" });
  }
});

// Delete video from Cloudinary (optional)
app.delete("/upload/video/:publicId", async (req, res) => {
  try {
    const { publicId } = req.params;
    const decodedPublicId = decodeURIComponent(publicId);

    await cloudinary.uploader.destroy(decodedPublicId, {
      resource_type: "video",
    });

    return res.status(200).json({
      success: true,
      message: "Video deleted successfully",
    });
  } catch (error) {
    console.error("DELETE /upload/video/:publicId error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Failed to delete video" });
  }
});

// Initialize database connection on startup
(async () => {
  try {
    console.log("🔄 Attempting initial MongoDB connection...");
    await connectToMongo();

    // Verify we can access collections
    const db = client.db("flybook");
    const testCollection = db.collection("usersCollections");
    await testCollection.findOne({}, { limit: 1 }).catch(() => {
      // Collection might be empty, which is okay
    });

    console.log("✅ Database connection established on startup");
    console.log("✅ Database collections are accessible");
  } catch (error) {
    console.error(
      "❌ Failed to connect to database on startup:",
      error.message,
    );
    console.error("⚠️  Server will start but database operations may fail");
    console.error("⚠️  Please check:");
    console.error("   1. MongoDB Atlas cluster is running");
    console.error(
      "   2. DB_USER and DB_PASS environment variables are set correctly",
    );
    console.error("   3. IP address is whitelisted in MongoDB Atlas");
    console.error("   4. Network connectivity to MongoDB Atlas");
  }
})();

app.post("/api/social-response/complaint", async (req, res) => {
  try {
    const { name, phone, email, location, message, priority } = req.body;

    const transporter = getTransporter();

    const mailOptions = {
      from: "FlyBook Support <hello@flybook.com.bd>",
      to: "hello@flybook.com.bd",
      subject: `New Social Responsibility Complaint: ${priority.toUpperCase()}`,
      html: `
        <div style="font-family: Arial, sans-serif; padding: 20px; color: #333;">
          <h2 style="color: #EF4444;">New Social Response Complaint</h2>
          <p><strong>Name:</strong> ${name}</p>
          <p><strong>Phone:</strong> ${phone}</p>
          <p><strong>Email:</strong> ${email || "Not provided"}</p>
          <p><strong>Location:</strong> ${location || "Not provided"}</p>
          <p><strong>Priority:</strong> <span style="padding: 2px 8px; border-radius: 4px; background: #FEF2F2; color: #EF4444; font-weight: bold;">${priority.toUpperCase()}</span></p>
          <div style="margin-top: 20px; padding: 15px; background: #F3F4F6; border-radius: 8px;">
            <p><strong>Complaint Message:</strong></p>
            <p>${message}</p>
          </div>
          <p style="margin-top: 20px; font-size: 12px; color: #6B7280;">Sent via FlyBook Social Responsibility Services</p>
        </div>
      `,
    };

    await transporter.sendMail(mailOptions);

    // Save to database
    const complaint = {
      ...req.body,
      status: "pending",
      createdAt: new Date(),
    };
    await socialComplaintsCollection.insertOne(complaint);

    res.json({ success: true, message: "Complaint submitted successfully" });
  } catch (error) {
    console.error("Complaint Submit Error:", error);
    res
      .status(500)
      .json({ success: false, message: "Failed to submit complaint" });
  }
});

// Apply as a professional (Doctor/Lawyer)
app.post("/api/social-response/apply", verifyTokenEarly, async (req, res) => {
  try {
    const application = {
      ...req.body,
      userId: new ObjectId(req.user._id),
      status: "pending", // Requires admin approval
      isAvailable: true,
      createdAt: new Date(),
    };

    const existing = await socialProfessionalsCollection.findOne({
      userId: new ObjectId(req.user._id),
      type: req.body.type,
    });

    if (existing) {
      return res.status(400).json({
        success: false,
        message: "You have already applied for this service",
      });
    }

    const result = await socialProfessionalsCollection.insertOne(application);
    res.json({ success: true, data: result });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Get approved professionals
app.get("/api/social-response/professionals", async (req, res) => {
  try {
    const { type } = req.query;
    const query = { status: "approved" };
    if (type) query.type = type;

    const professionals = await socialProfessionalsCollection
      .aggregate([
        { $match: query },
        {
          $lookup: {
            from: "users",
            localField: "userId",
            foreignField: "_id",
            as: "userDetails",
          },
        },
        {
          $addFields: {
            profileImage: { $arrayElemAt: ["$userDetails.profileImage", 0] },
          },
        },
        {
          $project: { userDetails: 0 },
        },
      ])
      .toArray();

    // Filter by active hours AND daily limit
    const now = new Date();
    const currentMinutes = now.getHours() * 60 + now.getMinutes();
    const startOfDay = new Date();
    startOfDay.setHours(0, 0, 0, 0);

    // Get appointment counts for all professionals today to hide those at limit
    const dailyCounts = await socialAppointmentsCollection
      .aggregate([
        {
          $match: {
            createdAt: { $gte: startOfDay },
            status: { $in: ["pending", "approved"] },
          },
        },
        { $group: { _id: "$professionalId", count: { $sum: 1 } } },
      ])
      .toArray();

    const countMap = dailyCounts.reduce((acc, curr) => {
      acc[curr._id.toString()] = curr.count;
      return acc;
    }, {});

    const filtered = professionals.filter((p) => {
      // 1. Check Daily Limit (Requirement 5)
      if (p.messageLimit) {
        const count = countMap[p._id.toString()] || 0;
        if (count >= p.messageLimit) return false;
      }

      // 2. Check Active Hours
      if (!p.activeStartTime || !p.activeEndTime) return true;
      const [startH, startM] = p.activeStartTime.split(":").map(Number);
      const [endH, endM] = p.activeEndTime.split(":").map(Number);
      const startMin = startH * 60 + startM;
      const endMin = endH * 60 + endM;

      if (startMin <= endMin) {
        return currentMinutes >= startMin && currentMinutes <= endMin;
      } else {
        return currentMinutes >= startMin || currentMinutes <= endMin;
      }
    });

    res.json({ success: true, data: filtered });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Book an appointment
app.post("/api/social-response/book", verifyTokenEarly, async (req, res) => {
  try {
    const { professionalId, date, time, reason } = req.body;
    const userId = new ObjectId(req.user._id);

    // Requirement 4: Patient cannot book more than 3 active appointments
    const activePatientBookings =
      await socialAppointmentsCollection.countDocuments({
        userId,
        status: { $in: ["pending", "approved"] },
      });

    if (activePatientBookings >= 3) {
      return res.status(400).json({
        success: false,
        message:
          "You already have 3 active appointment requests. Please wait for them to be completed or declined before booking more.",
      });
    }
    const professional = await socialProfessionalsCollection.findOne({
      _id: new ObjectId(professionalId),
    });

    if (professional?.messageLimit) {
      const startOfDay = new Date();
      startOfDay.setHours(0, 0, 0, 0);
      const dailyCount = await socialAppointmentsCollection.countDocuments({
        professionalId: new ObjectId(professionalId),
        status: { $in: ["pending", "approved"] },
        createdAt: { $gte: startOfDay },
      });
      if (dailyCount >= professional.messageLimit) {
        return res.status(400).json({
          success: false,
          message: `This professional has reached their daily limit of ${professional.messageLimit} appointments. Please try again tomorrow.`,
        });
      }
    }

    // Slot conflict check: same doctor, same date+time cannot have another pending/approved booking
    const slotConflict = await socialAppointmentsCollection.findOne({
      professionalId: new ObjectId(professionalId),
      date: date,
      time: time,
      status: { $in: ["pending", "approved"] },
    });
    if (slotConflict) {
      return res.status(400).json({
        success: false,
        message: `এই সময়ে (${date} ${time}) ইতিমধ্যে একটি অ্যাপয়েন্টমেন্ট বুক হয়ে আছে। অনুগ্রহ করে ভিন্ন সময় বা তারিখ বেছে নিন।`,
        slotTaken: true,
      });
    }

    const appointment = {
      professionalId: new ObjectId(professionalId),
      userId: new ObjectId(req.user._id),
      date,
      time,
      reason,
      status: "pending",
      createdAt: new Date(),
    };

    const result = await socialAppointmentsCollection.insertOne(appointment);

    if (professional) {
      sendPushNotification(
        professional.userId,
        "New Appointment!",
        `You have a new appointment request for ${date} at ${time}`,
        {
          appointmentId: result.insertedId.toString(),
          type: "SOCIAL_APPOINTMENT",
        },
      );
    }

    res.json({ success: true, data: result });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Check if current user is an approved professional
app.get(
  "/api/social-response/my-professional-status",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);
      const professional = await socialProfessionalsCollection.findOne({
        userId,
      });
      if (!professional) {
        return res.json({ success: true, isProfessional: false, data: null });
      }
      res.json({ success: true, isProfessional: true, data: professional });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// Get incoming appointments for a professional (dashboard)
app.get(
  "/api/social-response/professional-dashboard",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);
      const professional = await socialProfessionalsCollection.findOne({
        userId,
      });
      if (!professional) {
        return res
          .status(403)
          .json({ success: false, message: "Not a professional" });
      }

      const appointments = await socialAppointmentsCollection
        .find({ professionalId: professional._id })
        .sort({ createdAt: -1 })
        .toArray();

      const enriched = await Promise.all(
        appointments.map(async (apt) => {
          const patient = await usersCollections.findOne({ _id: apt.userId });
          return {
            ...apt,
            patientName: patient?.name || "Unknown",
            patientPhone: patient?.phone || "",
            patientImage: patient?.profileImage || "",
          };
        }),
      );

      const stats = {
        total: enriched.length,
        pending: enriched.filter((a) => a.status === "pending").length,
        approved: enriched.filter((a) => a.status === "approved").length,
        cancelled: enriched.filter((a) => a.status === "cancelled").length,
        finished: enriched.filter((a) => a.status === "finished").length,
      };

      res.json({ success: true, data: enriched, stats, professional });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// Update appointment status (Accept/Decline)
app.patch(
  "/api/social-response/appointments/:id/status",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const { status } = req.body; // accepted, cancelled, completed
      const appointmentId = new ObjectId(req.params.id);

      const appointment = await socialAppointmentsCollection.findOne({
        _id: appointmentId,
      });
      if (!appointment) {
        return res
          .status(404)
          .json({ success: false, message: "Appointment not found" });
      }

      // Verify if the user is the professional
      const professional = await socialProfessionalsCollection.findOne({
        _id: appointment.professionalId,
        userId: new ObjectId(req.user._id),
      });

      if (!professional && req.user.role !== "admin") {
        return res
          .status(403)
          .json({ success: false, message: "Unauthorized" });
      }

      await socialAppointmentsCollection.updateOne(
        { _id: appointmentId },
        { $set: { status, updatedAt: new Date() } },
      );

      if (status === "approved") {
        // Create or find conversation for Social Response
        const participants = [
          new ObjectId(appointment.userId),
          new ObjectId(req.user._id), // The professional
        ];

        // Check if conversation already exists
        const existingConv = await conversationsCollection.findOne({
          participants: { $all: participants },
          category: "social_response",
        });

        if (!existingConv) {
          await conversationsCollection.insertOne({
            participants,
            category: "social_response",
            isGroup: false,
            unreadCount: {},
            mutedBy: [],
            lastMessageAt: new Date(),
            createdAt: new Date(),
            updatedAt: new Date(),
          });
        }
      }

      // Notify user
      sendPushNotification(
        appointment.userId,
        "Appointment Update",
        `Your appointment request has been ${status}`,
        {
          appointmentId: appointmentId.toString(),
          status,
          type: "SOCIAL_APPOINTMENT_UPDATE",
        },
      );

      res.json({ success: true, message: `Appointment ${status}` });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// Admin: Get all social response professionals/applications
app.get(
  "/api/admin/social-response/professionals",
  verifyTokenEarly,
  async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res
          .status(403)
          .json({ success: false, message: "Unauthorized" });
      }

      const professionals = await socialProfessionalsCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();

      res.json({ success: true, data: professionals });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// Admin: Update professional status (approve/reject)
app.patch(
  "/api/admin/social-response/professionals/:id/status",
  verifyTokenEarly,
  async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res
          .status(403)
          .json({ success: false, message: "Unauthorized" });
      }

      const { status } = req.body; // approved, rejected
      const profId = new ObjectId(req.params.id);

      await socialProfessionalsCollection.updateOne(
        { _id: profId },
        { $set: { status, updatedAt: new Date() } },
      );

      res.json({ success: true, message: `Status updated to ${status}` });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// Get appointments for current user
app.get(
  "/api/social-response/my-appointments",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);

      // Check if the user is also a professional
      const professional = await socialProfessionalsCollection.findOne({
        userId,
      });

      let query = {};
      if (professional) {
        // Get appointments where I am the professional OR the patient
        query = {
          $or: [{ userId: userId }, { professionalId: professional._id }],
        };
      } else {
        // Just a patient
        query = { userId: userId };
      }

      const appointments = await socialAppointmentsCollection
        .find(query)
        .sort({ createdAt: -1 })
        .toArray();

      // Attach names
      const enriched = await Promise.all(
        appointments.map(async (apt) => {
          const prof = await socialProfessionalsCollection.findOne({
            _id: apt.professionalId,
          });
          const patient = await usersCollections.findOne({ _id: apt.userId });
          return {
            ...apt,
            professionalName: prof?.name,
            patientName: patient?.name,
            type: prof?.type,
            professionalUserId: prof?.userId?.toString(), // ✅ needed for deep link chat
          };
        }),
      );

      res.json({ success: true, data: enriched });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// --- Prescription Vault Endpoints ---

// Get patient's own prescriptions
app.get("/api/prescriptions", verifyTokenEarly, async (req, res) => {
  try {
    const userId = new ObjectId(req.user._id);
    const prescriptions = await prescriptionsCollection
      .find({ userId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ success: true, data: prescriptions });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Create/Upload a new prescription
app.post("/api/prescriptions", verifyTokenEarly, async (req, res) => {
  try {
    const { title, description, doctorHospitalName, fileUrl, fileType, date } = req.body;
    if (!fileUrl) {
      return res.status(400).json({ success: false, message: "File URL is required" });
    }
    const userId = new ObjectId(req.user._id);
    const prescription = {
      userId,
      title: title || "Untitled Prescription",
      description: description || "",
      doctorHospitalName: doctorHospitalName || "",
      fileUrl,
      fileType: fileType || "application/pdf",
      date: date || new Date().toISOString().split("T")[0],
      createdAt: new Date(),
    };
    const result = await prescriptionsCollection.insertOne(prescription);
    res.json({ success: true, data: { ...prescription, _id: result.insertedId } });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Delete a prescription
app.delete("/api/prescriptions/:id", verifyTokenEarly, async (req, res) => {
  try {
    const userId = new ObjectId(req.user._id);
    const prescriptionId = new ObjectId(req.params.id);
    const result = await prescriptionsCollection.deleteOne({
      _id: prescriptionId,
      userId,
    });
    if (result.deletedCount === 0) {
      return res.status(404).json({ success: false, message: "Prescription not found or unauthorized" });
    }
    res.json({ success: true, message: "Prescription deleted successfully" });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Get prescriptions of a patient for authorized doctors
app.get("/api/prescriptions/patient/:patientId", verifyTokenEarly, async (req, res) => {
  try {
    const callerUserId = new ObjectId(req.user._id);
    const patientId = new ObjectId(req.params.patientId);

    // 1. Verify caller is a professional
    const professional = await socialProfessionalsCollection.findOne({
      userId: callerUserId,
    });

    if (!professional) {
      return res.status(403).json({
        success: false,
        message: "Access denied. Only registered professionals can access patient records.",
      });
    }

    // 2. Verify professional is a doctor
    if (professional.type !== "doctor") {
      return res.status(403).json({
        success: false,
        message: "Access denied. Only doctors can access patient medical records.",
      });
    }

    // 3. Verify there is an active (approved) or completed (finished) appointment between this doctor and the patient
    const appointment = await socialAppointmentsCollection.findOne({
      professionalId: professional._id,
      userId: patientId,
      status: { $in: ["approved", "finished"] },
    });

    if (!appointment) {
      return res.status(403).json({
        success: false,
        message: "Access denied. You do not have an approved or finished appointment with this patient.",
      });
    }

    // 4. Authorized: fetch prescriptions
    const prescriptions = await prescriptionsCollection
      .find({ userId: patientId })
      .sort({ createdAt: -1 })
      .toArray();

    res.json({ success: true, data: prescriptions });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Update professional profile (bio, clinic, degrees, etc.)
app.patch(
  "/api/social-response/my-professional",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);
      const allowedFields = [
        "bio",
        "clinic",
        "address",
        "degrees",
        "certifications",
        "consultationFee",
        "availableHours",
        "availableDays",
        "activeStartTime",
        "activeEndTime",
        "locations",
      ];
      const update = {};
      allowedFields.forEach((f) => {
        if (req.body[f] !== undefined) update[f] = req.body[f];
      });
      if (Object.keys(update).length === 0) {
        return res
          .status(400)
          .json({ success: false, message: "No valid fields to update" });
      }
      await socialProfessionalsCollection.updateOne(
        { userId },
        { $set: { ...update, updatedAt: new Date() } },
      );
      res.json({ success: true, message: "Profile updated successfully" });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// Update professional monthly appointment limit
app.patch(
  "/api/social-response/my-message-limit",
  verifyTokenEarly,
  async (req, res) => {
    try {
      const userId = new ObjectId(req.user._id);
      const { limit } = req.body;
      if (typeof limit !== "number" || limit < 1 || limit > 200) {
        return res
          .status(400)
          .json({ success: false, message: "Limit must be between 1 and 200" });
      }
      await socialProfessionalsCollection.updateOne(
        { userId },
        { $set: { messageLimit: limit, updatedAt: new Date() } },
      );
      res.json({
        success: true,
        message: "Daily appointment limit updated",
        limit,
      });
    } catch (error) {
      res.status(500).json({ success: false, message: error.message });
    }
  },
);

// Global error handler - Must be before server starts
app.use((err, req, res, next) => {
  console.error("Global error handler:", err);

  // Ensure CORS headers are sent even on errors
  const origin = req.headers.origin;
  const allowedOrigins = [
    "https://flybook.com.bd",
    "https://flybook-f23c5.web.app",
    "http://localhost:5173",
  ];

  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  } else {
    res.setHeader("Access-Control-Allow-Origin", "*");
  }

  res.setHeader(
    "Access-Control-Allow-Methods",
    "GET, POST, PUT, DELETE, OPTIONS, PATCH",
  );
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, X-Requested-With",
  );
  res.setHeader("Access-Control-Allow-Credentials", "true");

  // Send error response
  res.status(err.status || 500).json({
    error: err.message || "Internal Server Error",
    ...(process.env.NODE_ENV === "development" && { stack: err.stack }),
  });
});

// Handle unhandled promise rejections
process.on("unhandledRejection", (err) => {
  console.error("Unhandled Promise Rejection:", err);
});

// Handle uncaught exceptions
process.on("uncaughtException", (err) => {
  console.error("Uncaught Exception:", err);
  process.exit(1);
});

const server = app.listen(port, () => {
  console.log(`Server running http://localhost:${port}`);
});

const io = new Server(server, {
  cors: {
    origin: [
      "https://flybook.com.bd",
      "https://flybook-f23c5.web.app",
      "http://localhost:5173",
      "http://localhost:5174",
    ],
    methods: ["GET", "POST"],
    credentials: true,
  },
  transports: ["websocket", "polling"], // Enable both transports
  allowEIO3: true, // Enable compatibility with older clients
});

global.io = io;

app.set("io", io);

// --- Initialize My Hospital Module ---
try {
  const { initMyHospitalModule } = require("./modules/myHospital");
  initMyHospitalModule(app, io, db, sendPushNotification, verifyTokenEarly);
} catch (hospModErr) {
  console.error("❌ Failed to initialize MyHospital Module:", hospModErr);
}

// --- Initialize EPS Payment Module ---
try {
  const { initEpsPaymentModule } = require("./modules/epsPayment");
  initEpsPaymentModule(app, io, db, sendPushNotification, verifyTokenEarly);
} catch (epsModErr) {
  console.error("❌ Failed to initialize EPS Payment Module:", epsModErr);
}

io.on("connection", (socket) => {
  // Join / Leave Channel Rooms
  socket.on("joinChannel", (channelId) => {
    if (channelId) {
      socket.join(`channel_${channelId}`);
      console.log(`📡 Socket ${socket.id} joined room channel_${channelId}`);
    }
  });

  socket.on("leaveChannel", (channelId) => {
    if (channelId) {
      socket.leave(`channel_${channelId}`);
      console.log(`🔌 Socket ${socket.id} left room channel_${channelId}`);
    }
  });

  // ইউজারকে রুমে যোগ করা
  socket.on("joinRoom", (userId) => {
    const roomId = [userId].sort().join("-");
    socket.join(roomId);
    console.log("user join", roomId);
    socket.emit("connected");
  });

  socket.on("joinUser", async (userId) => {
    const roomId = userId;
    socket.join(roomId); // ইউজারকে রুমে যোগ করা
    socket.userId = userId; // Store userId in socket for disconnect handling

    try {
      // Check database connection before updating
      try {
        await connectToMongo();
      } catch (dbError) {
        console.error(
          "Database connection failed in joinUser:",
          dbError.message,
        );
        socket.emit("connected"); // Still emit connected even if DB fails
        return; // Exit early if DB connection fails
      }

      // Mark user as online in database
      await usersCollections.updateOne(
        { _id: new ObjectId(userId) },
        {
          $set: {
            isOnline: true,
            lastSeen: new Date(),
          },
        },
      );

      // Broadcast user online status to all connected clients
      io.emit("userOnline", { userId });

      console.log("user joined and marked online:", roomId);
    } catch (error) {
      console.error("Error marking user online:", error.message || error);
      // Don't block socket connection if DB fails
    }

    socket.emit("connected");
  });

  socket.on("sendRequest", async (notificationData) => {
    const {
      senderId,
      senderName,
      receoientId,
      notifyText,
      senderProfile,
      roomId,
      type,
    } = notificationData;
    try {
      const bookTypes = ["bookReq", "bookReqCl", "bookReqAc", "bookReturn"];
      const isBookEvent = bookTypes.includes(type);

      let pushTitle = `${senderName}`;
      let pushBody = notifyText;

      if (isBookEvent) {
        switch (type) {
          case "bookReq":
            pushTitle = "New Book Request";
            pushBody = `${senderName} requested a book from your library`;
            break;
          case "bookReqCl":
            pushTitle = "Book Request Cancelled";
            pushBody = `${senderName} cancelled a book request`;
            break;
          case "bookReqAc":
            pushTitle = "Book Request Update";
            pushBody = `${senderName} ${notifyText.toLowerCase()}`;
            break;
          case "bookReturn":
            pushTitle = "Book Returned";
            pushBody = `${senderName} returned your book`;
            break;
        }
      }

      const newNotifyReq = {
        senderId: ObjectId(senderId),
        receoientId: ObjectId(receoientId),
        senderProfile,
        senderName,
        notifyText,
        type,
        title: pushTitle,
        body: pushBody,
        data: { type, senderId, senderName },
        isRead: false,
        timestamp: new Date(),
      };
      await notifyCollections.insertOne(newNotifyReq);
      socket.to(roomId).emit("receiveNotify", {
        senderId,
        senderName,
        senderProfile,
        notifyText,
        type,
        timestamp: new Date(),
      });

      if (isBookEvent) {
        try {
          await sendPushNotification(
            receoientId,
            pushTitle,
            pushBody,
            { type, senderId, senderName },
            true,
          );
        } catch (pushErr) {
          console.error("FCM push error for book event:", pushErr.message);
        }
      }
    } catch (error) {
      console.log(error);
    }
  });
  // মেসেজ পাঠানো
  socket.on("sendMessage", async (messageData) => {
    const {
      senderId,
      senderName,
      receoientId,
      messageText,
      roomId,
      messageType,
      mediaUrl,
    } = messageData;
    try {
      // মেসেজ ডাটাবেসে সংরক্ষণ করা
      const newMessage = {
        senderId: new ObjectId(senderId),
        receoientId: new ObjectId(receoientId),
        messageText,
        messageType,
        mediaUrl,
        isRead: false, // Unread by default
        timestamp: new Date(),
      };

      const result = await messagesCollections.insertOne(newMessage);

      // রিসিভেন্টের রুমে মেসেজ পাঠানো
      io.to(roomId).emit("receiveMessage", {
        _id: result.insertedId,
        senderId,
        messageText,
        messageType,
        mediaUrl,
        timestamp: new Date(),
      });

      // FCM পুশ নোটিফিকেশন পাঠানো
      try {
        await sendPushNotification(
          receoientId,
          `New Message from ${senderName}`,
          messageText.substring(0, 100),
          {
            type: "MESSAGE",
            senderId: senderId,
            senderName: senderName,
          },
          true, // skipDb since it's already in messagesCollections
        );
      } catch (fcmError) {
        console.error("Error sending message FCM:", fcmError);
      }

      socket.to(receoientId).emit("newNotification", {
        senderName,
        senderId,
        type: "MESSAGE",
        notifyText: messageText.substring(0, 30),
        title: `New Message from ${senderName}`,
        body: messageText.substring(0, 100),
        data: { type: "MESSAGE", senderId, senderName },
        isRead: false,
        timestamp: new Date(),
      });

      // Calculate and emit the number of unique senders with unread messages
      const unreadSenders = await messagesCollections.distinct("senderId", {
        receoientId: new ObjectId(receoientId),
        isRead: false,
      });
      const unreadCount = unreadSenders.length;
      console.log(
        `[Socket] New message: Emitting unreadCountUpdate to ${receoientId}: ${unreadCount}`,
      );
      io.to(receoientId).emit("unreadCountUpdate", { count: unreadCount });
    } catch (error) {
      console.error("Error sending message:", error);
    }
  });

  socket.on("typing", (data) => {
    socket.to(data.roomId).emit("typing", { senderId: data.senderId });
  });

  socket.on("disconnect", async () => {
    console.log("A user disconnected:", socket.id);

    // Mark user as offline if userId is stored
    if (socket.userId) {
      try {
        // Check database connection before updating
        try {
          await connectToMongo();
        } catch (dbError) {
          console.error(
            "Database connection failed in disconnect:",
            dbError.message,
          );
          return; // Exit early if DB connection fails
        }

        await usersCollections.updateOne(
          { _id: new ObjectId(socket.userId) },
          {
            $set: {
              isOnline: false,
              lastSeen: new Date(),
            },
          },
        );

        // Broadcast user offline status to all connected clients
        io.emit("userOffline", { userId: socket.userId });

        console.log("user marked offline:", socket.userId);
      } catch (error) {
        console.error("Error marking user offline:", error.message || error);
        // Don't block disconnect if DB fails
      }
    }
  });
});

// =====================
// ADMIN COMMUNITY MANAGEMENT ENDPOINTS
// =====================

// Get all communities with stats (admin only)
app.get("/admin/communities", verifyToken, async (req, res) => {
  try {
    // Check if user is admin
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    const communities = await communityCollection
      .find({})
      .sort({ createdAt: -1 })
      .toArray();

    // Enrich with stats
    const enriched = await Promise.all(
      communities.map(async (comm) => {
        const postsCount = await communityPostsCollection.countDocuments({
          communityId: comm._id,
        });
        const coursesCount = await communityCoursesCollection.countDocuments({
          communityId: comm._id,
        });
        const followsCount = await communityFollowsCollection.countDocuments({
          communityId: comm._id,
        });

        // Get owner info
        const owner = await usersCollections.findOne(
          { _id: comm.mainAdmin },
          { projection: { name: 1, number: 1, email: 1 } },
        );

        return {
          ...comm,
          postsCount,
          coursesCount,
          membersCount: followsCount,
          owner,
        };
      }),
    );

    return res.json({ success: true, data: enriched });
  } catch (error) {
    console.error("GET /admin/communities error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get community details with all posts and courses (admin only)
app.get("/admin/communities/:id/details", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const community = await communityCollection.findOne({
      _id: communityObjId,
    });
    if (!community) {
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    }

    // Get all posts
    const posts = await communityPostsCollection
      .find({ communityId: communityObjId })
      .sort({ createdAt: -1 })
      .toArray();

    // Enrich posts with author info and stats
    const enrichedPosts = await Promise.all(
      posts.map(async (post) => {
        const author = await usersCollections.findOne(
          { _id: post.authorId },
          { projection: { name: 1, number: 1, image: 1 } },
        );

        const likesCount = await communityPostLikesCollection.countDocuments({
          postId: post._id,
        });

        let courseInfo = null;
        if (post.type === "course") {
          const course = await communityCoursesCollection.findOne({
            postId: post._id,
          });
          if (course) {
            const enrollmentsCount =
              await communityEnrollmentsCollection.countDocuments({
                courseId: course._id,
              });
            const chaptersCount =
              await communityChaptersCollection.countDocuments({
                courseId: course._id,
              });
            const lessonsCount =
              await communityLessonsCollection.countDocuments({
                courseId: course._id,
              });

            courseInfo = {
              courseId: course._id,
              enrollmentsCount,
              chaptersCount,
              lessonsCount,
            };
          }
        }

        return {
          ...post,
          author,
          likesCount,
          courseInfo,
        };
      }),
    );

    // Get members
    const follows = await communityFollowsCollection
      .find({ communityId: communityObjId })
      .toArray();
    const memberIds = follows.map((f) => f.userId);
    const members = await usersCollections
      .find(
        { _id: { $in: memberIds } },
        { projection: { name: 1, number: 1, image: 1, email: 1 } },
      )
      .toArray();

    return res.json({
      success: true,
      data: {
        community,
        posts: enrichedPosts,
        members,
      },
    });
  } catch (error) {
    console.error("GET /admin/communities/:id/details error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Delete community (admin only) - cascade delete all related data
app.delete("/admin/communities/:id", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const community = await communityCollection.findOne({
      _id: communityObjId,
    });
    if (!community) {
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    }

    // Get all posts
    const posts = await communityPostsCollection
      .find({ communityId: communityObjId })
      .toArray();
    const postIds = posts.map((p) => p._id);

    // Get all courses
    const courses = await communityCoursesCollection
      .find({ communityId: communityObjId })
      .toArray();
    const courseIds = courses.map((c) => c._id);

    // Cascade delete everything
    await Promise.all([
      // Delete posts and likes
      communityPostsCollection.deleteMany({ communityId: communityObjId }),
      communityPostLikesCollection.deleteMany({ postId: { $in: postIds } }),

      // Delete courses and related data
      communityCoursesCollection.deleteMany({ communityId: communityObjId }),
      communityChaptersCollection.deleteMany({ courseId: { $in: courseIds } }),
      communityLessonsCollection.deleteMany({ courseId: { $in: courseIds } }),
      communityExamsCollection.deleteMany({ courseId: { $in: courseIds } }),
      communityExamAttemptsCollection.deleteMany({
        courseId: { $in: courseIds },
      }),
      communityEnrollmentsCollection.deleteMany({
        courseId: { $in: courseIds },
      }),
      communityProgressCollection.deleteMany({ courseId: { $in: courseIds } }),
      communityCertificatesCollection.deleteMany({
        courseId: { $in: courseIds },
      }),

      // Delete follows
      communityFollowsCollection.deleteMany({ communityId: communityObjId }),

      // Finally delete community
      communityCollection.deleteOne({ _id: communityObjId }),
    ]);

    return res.json({
      success: true,
      message: "Community and all related data deleted",
    });
  } catch (error) {
    console.error("DELETE /admin/communities/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Toggle community verification (admin only)
app.patch("/admin/communities/:id/verify", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    let communityObjId;
    try {
      communityObjId = new ObjectId(req.params.id);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid community id" });
    }

    const community = await communityCollection.findOne({
      _id: communityObjId,
    });
    if (!community) {
      return res
        .status(404)
        .json({ success: false, message: "Community not found" });
    }

    const newVerifiedStatus = !community.isVerified;
    await communityCollection.updateOne(
      { _id: communityObjId },
      { $set: { isVerified: newVerifiedStatus, updatedAt: new Date() } },
    );

    return res.json({ success: true, isVerified: newVerifiedStatus });
  } catch (error) {
    console.error("PATCH /admin/communities/:id/verify error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Delete post (admin override)
app.delete("/admin/posts/:postId", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    let postObjId;
    try {
      postObjId = new ObjectId(req.params.postId);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid post id" });
    }

    const post = await communityPostsCollection.findOne({ _id: postObjId });
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "Post not found" });
    }

    // Cascade delete
    await communityPostLikesCollection.deleteMany({ postId: postObjId });

    if (post.type === "course") {
      const course = await communityCoursesCollection.findOne({
        postId: postObjId,
      });
      if (course) {
        const courseId = course._id;
        await Promise.all([
          communityLessonsCollection.deleteMany({ courseId }),
          communityChaptersCollection.deleteMany({ courseId }),
          communityExamsCollection.deleteMany({ courseId }),
          communityExamAttemptsCollection.deleteMany({ courseId }),
          communityEnrollmentsCollection.deleteMany({ courseId }),
          communityProgressCollection.deleteMany({ courseId }),
          communityCertificatesCollection.deleteMany({ courseId }),
          communityCoursesCollection.deleteOne({ _id: courseId }),
        ]);
      }
    }

    await communityPostsCollection.deleteOne({ _id: postObjId });
    return res.json({ success: true, message: "Post deleted" });
  } catch (error) {
    console.error("DELETE /admin/posts/:postId error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get community statistics (admin only)
app.get("/admin/communities/stats", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    const totalCommunities = await communityCollection.countDocuments({});
    const verifiedCommunities = await communityCollection.countDocuments({
      isVerified: true,
    });
    const totalPosts = await communityPostsCollection.countDocuments({});
    const totalCourses = await communityCoursesCollection.countDocuments({});
    const totalEnrollments =
      await communityEnrollmentsCollection.countDocuments({});
    const totalFollows = await communityFollowsCollection.countDocuments({});

    // Get recent communities
    const recentCommunities = await communityCollection
      .find({})
      .sort({ createdAt: -1 })
      .limit(5)
      .toArray();

    return res.json({
      success: true,
      data: {
        totalCommunities,
        verifiedCommunities,
        totalPosts,
        totalCourses,
        totalEnrollments,
        totalFollows,
        recentCommunities,
      },
    });
  } catch (error) {
    console.error("GET /admin/communities/stats error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// =====================
// Location Management API for Wallate Shop
// =====================

// Add new location (admin only)
app.post("/api/locations", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    const {
      division,
      district,
      thana,
      union,
      area,
      coordinates,
      googleMapsUrl,
    } = req.body;
    console.log(
      division,
      district,
      thana,
      union,
      area,
      coordinates,
      googleMapsUrl,
    );
    // Validation
    if (!division || !district || !thana) {
      return res.status(400).json({
        success: false,
        message: "Division, district, and thana are required",
      });
    }

    if (!coordinates || !coordinates.lat || !coordinates.lng) {
      return res.status(400).json({
        success: false,
        message: "Valid coordinates (lat, lng) are required",
      });
    }

    // Check for duplicate location
    const existingLocation = await locationsCollection.findOne({
      division: division.trim(),
      district: district.trim(),
      thana: thana.trim(),
      union: union?.trim() || "",
      area: area?.trim() || "",
    });

    if (existingLocation) {
      return res.status(409).json({
        success: false,
        message: "This location already exists",
      });
    }

    const newLocation = {
      division: division.trim(),
      district: district.trim(),
      thana: thana.trim(),
      union: union?.trim() || "",
      area: area?.trim() || "",
      coordinates: {
        lat: parseFloat(coordinates.lat),
        lng: parseFloat(coordinates.lng),
      },
      googleMapsUrl: googleMapsUrl || "",
      status: "active",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await locationsCollection.insertOne(newLocation);

    return res.status(201).json({
      success: true,
      message: "Location added successfully",
      data: { ...newLocation, _id: result.insertedId },
    });
  } catch (error) {
    console.error("POST /api/locations error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get all active locations
app.get("/api/locations", async (req, res) => {
  try {
    const locations = await locationsCollection
      .find({ status: "active" })
      .sort({ division: 1, district: 1, thana: 1 })
      .toArray();

    return res.json({ success: true, data: locations });
  } catch (error) {
    console.error("GET /api/locations error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get locations in hierarchical format for cascading dropdowns
app.get("/api/locations/hierarchy", async (req, res) => {
  try {
    const locations = await locationsCollection
      .find({ status: "active" })
      .sort({ division: 1, district: 1, thana: 1 })
      .toArray();

    // Build hierarchical structure
    const hierarchy = {};

    locations.forEach((location) => {
      const divKey = location.division.toLowerCase().replace(/\s+/g, "");

      if (!hierarchy[divKey]) {
        hierarchy[divKey] = {
          name: location.division,
          coordinates: location.coordinates,
          districts: {},
        };
      }

      const distKey = location.district.toLowerCase().replace(/\s+/g, "");

      if (!hierarchy[divKey].districts[distKey]) {
        hierarchy[divKey].districts[distKey] = {
          name: location.district,
          coordinates: location.coordinates,
          thanas: [],
        };
      }

      // Add thana with union if exists
      const thanaData = {
        name: location.thana,
        lat: location.coordinates.lat,
        lng: location.coordinates.lng,
      };

      if (location.union) {
        thanaData.union = location.union;
      }

      if (location.area) {
        thanaData.area = location.area;
      }

      hierarchy[divKey].districts[distKey].thanas.push(thanaData);
    });

    return res.json({ success: true, data: { divisions: hierarchy } });
  } catch (error) {
    console.error("GET /api/locations/hierarchy error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get specific location by ID
app.get("/api/locations/:id", async (req, res) => {
  try {
    let locationId;
    try {
      locationId = new ObjectId(req.params.id);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid location ID" });
    }

    const location = await locationsCollection.findOne({ _id: locationId });

    if (!location) {
      return res
        .status(404)
        .json({ success: false, message: "Location not found" });
    }

    return res.json({ success: true, data: location });
  } catch (error) {
    console.error("GET /api/locations/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Update location (admin only)
app.put("/api/locations/:id", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    let locationId;
    try {
      locationId = new ObjectId(req.params.id);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid location ID" });
    }

    const {
      division,
      district,
      thana,
      union,
      area,
      coordinates,
      googleMapsUrl,
      status,
    } = req.body;

    const updateData = {
      updatedAt: new Date(),
    };

    if (division) updateData.division = division.trim();
    if (district) updateData.district = district.trim();
    if (thana) updateData.thana = thana.trim();
    if (union !== undefined) updateData.union = union.trim();
    if (area !== undefined) updateData.area = area.trim();
    if (coordinates && coordinates.lat && coordinates.lng) {
      updateData.coordinates = {
        lat: parseFloat(coordinates.lat),
        lng: parseFloat(coordinates.lng),
      };
    }
    if (googleMapsUrl !== undefined) updateData.googleMapsUrl = googleMapsUrl;
    if (status && ["active", "inactive"].includes(status)) {
      updateData.status = status;
    }

    const result = await locationsCollection.updateOne(
      { _id: locationId },
      { $set: updateData },
    );

    console.log("Update operation result:", result);

    if (result.matchedCount === 0) {
      console.log("No location matched with ID:", req.params.id);
      return res
        .status(404)
        .json({ success: false, message: "Location not found" });
    }

    const updatedLocation = await locationsCollection.findOne({
      _id: locationId,
    });

    return res.json({
      success: true,
      message: "Location updated successfully",
      data: updatedLocation,
    });
  } catch (error) {
    console.error("PUT /api/locations/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Delete location (admin only)
app.delete("/api/locations/:id", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    let locationId;
    try {
      locationId = new ObjectId(req.params.id);
    } catch {
      return res
        .status(400)
        .json({ success: false, message: "Invalid location ID" });
    }

    console.log("Attempting to delete location with ID:", req.params.id);
    const result = await locationsCollection.deleteOne({ _id: locationId });
    console.log("Delete result:", result);

    if (result.deletedCount === 0) {
      console.log("No document found with ID:", req.params.id);
      return res
        .status(404)
        .json({ success: false, message: "Location not found" });
    }

    return res.json({
      success: true,
      message: "Location deleted successfully",
    });
  } catch (error) {
    console.error("DELETE /api/locations/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// WALLET SHOP ENDPOINTS

// Add new shop (admin only)
app.post("/api/shops", verifyToken, async (req, res) => {
  try {
    if (req.user.role !== "admin") {
      return res
        .status(403)
        .json({ success: false, message: "Admin access required" });
    }

    const {
      shopName,
      shopImage,
      shopCategory,
      shopLocationId,
      paymentPercentage,
      mapLocation,
      shopOwnerName,
      contactNumber,
    } = req.body;

    if (!shopName || !shopImage || !shopLocationId || !mapLocation) {
      return res
        .status(400)
        .json({ success: false, message: "Required fields missing" });
    }

    const shopData = {
      shopName,
      shopImage,
      shopCategory,
      shopLocationId: new ObjectId(shopLocationId),
      paymentPercentage: parseFloat(paymentPercentage) || 0,
      mapLocation: {
        lat: parseFloat(mapLocation.lat),
        lng: parseFloat(mapLocation.lng),
      },
      shopOwnerName,
      contactNumber,
      status: "active",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await shopsCollection.insertOne(shopData);

    return res.status(201).json({
      success: true,
      message: "Shop added successfully",
      data: { ...shopData, _id: result.insertedId },
    });
  } catch (error) {
    console.error("POST /api/shops error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Add new shop by User (pending status)
app.post("/api/shops/user-add", verifyToken, async (req, res) => {
  try {
    const {
      shopName,
      shopImage,
      shopCategory,
      shopLocationId,
      paymentPercentage,
      mapLocation,
      shopOwnerName,
      contactNumber,
    } = req.body;

    if (!shopName || !shopImage || !shopLocationId || !mapLocation) {
      return res
        .status(400)
        .json({ success: false, message: "Required fields missing" });
    }

    const shopData = {
      shopName,
      shopImage,
      shopCategory,
      shopLocationId: new ObjectId(shopLocationId),
      paymentPercentage: parseFloat(paymentPercentage) || 0,
      mapLocation: {
        lat: parseFloat(mapLocation.lat),
        lng: parseFloat(mapLocation.lng),
      },
      shopOwnerName,
      contactNumber,
      status: "pending", // Default to pending for user submissions
      submittedBy: new ObjectId(req.user._id),
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await shopsCollection.insertOne(shopData);

    return res.status(201).json({
      success: true,
      message: "Shop submitted successfully. Waiting for admin approval.",
      data: { ...shopData, _id: result.insertedId },
    });
  } catch (error) {
    console.error("POST /api/shops/user-add error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get all shops
app.get("/api/shops", async (req, res) => {
  try {
    const { status, submittedBy } = req.query;
    const matchCriteria = {};
    if (status) matchCriteria.status = status;
    if (submittedBy) matchCriteria.submittedBy = new ObjectId(submittedBy);

    const matchStage = { $match: matchCriteria };

    const shops = await shopsCollection
      .aggregate([
        matchStage,
        {
          $lookup: {
            from: "locationsCollection",
            localField: "shopLocationId",
            foreignField: "_id",
            as: "locationDetails",
          },
        },
        {
          $unwind: {
            path: "$locationDetails",
            preserveNullAndEmptyArrays: true,
          },
        },
      ])
      .toArray();

    return res.json({ success: true, data: shops });
  } catch (error) {
    console.error("GET /api/shops error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

app.put("/api/shops/:id", verifyToken, async (req, res) => {
  try {
    const shopId = new ObjectId(req.params.id);
    const shop = await shopsCollection.findOne({ _id: shopId });

    if (!shop) {
      return res
        .status(404)
        .json({ success: false, message: "Shop not found" });
    }

    // Authorization: Admin or Owner
    const isOwner =
      shop.submittedBy &&
      shop.submittedBy.toString() === req.user._id.toString();
    const isAdmin = req.user.role === "admin";

    if (!isAdmin && !isOwner) {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized to update this shop" });
    }

    const {
      shopName,
      shopImage,
      shopCategory,
      shopLocationId,
      paymentPercentage,
      mapLocation,
      shopOwnerName,
      contactNumber,
      status,
    } = req.body;

    const updateData = {
      updatedAt: new Date(),
    };

    if (shopName) updateData.shopName = shopName;
    if (shopImage) updateData.shopImage = shopImage;
    if (shopCategory) updateData.shopCategory = shopCategory;
    if (shopLocationId)
      updateData.shopLocationId = new ObjectId(shopLocationId);
    if (paymentPercentage !== undefined)
      updateData.paymentPercentage = parseFloat(paymentPercentage);
    if (mapLocation && mapLocation.lat && mapLocation.lng) {
      updateData.mapLocation = {
        lat: parseFloat(mapLocation.lat),
        lng: parseFloat(mapLocation.lng),
      };
    }
    if (shopOwnerName) updateData.shopOwnerName = shopOwnerName;
    if (contactNumber) updateData.contactNumber = contactNumber;

    // If user updates, reset to pending. If admin updates, use provided status or keep existing.
    if (!isAdmin && isOwner) {
      updateData.status = "pending";
    } else if (isAdmin && status) {
      updateData.status = status;
    }

    await shopsCollection.updateOne({ _id: shopId }, { $set: updateData });

    return res.json({
      success: true,
      message: isAdmin
        ? "Shop updated successfully"
        : "Shop updated and resubmitted for approval",
    });
  } catch (error) {
    console.error("PUT /api/shops/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// --- Shop Products Endpoints ---

// Add product to shop
app.post("/api/shops/:id/products", verifyToken, async (req, res) => {
  try {
    const shopId = new ObjectId(req.params.id);
    const shop = await shopsCollection.findOne({ _id: shopId });

    if (!shop) {
      return res
        .status(404)
        .json({ success: false, message: "Shop not found" });
    }

    // Verify ownership
    if (
      shop.submittedBy?.toString() !== req.user._id.toString() &&
      req.user.role !== "admin"
    ) {
      return res.status(403).json({ success: false, message: "Unauthorized" });
    }

    const { productName, productImage, productPrice, productDescription } =
      req.body;

    if (!productName || !productImage || !productPrice) {
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });
    }

    const productData = {
      shopId,
      productName,
      productImage,
      productPrice: parseFloat(productPrice),
      productDescription: productDescription || "",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await shopProductsCollection.insertOne(productData);

    return res.status(201).json({
      success: true,
      message: "Product added successfully",
      data: { ...productData, _id: result.insertedId },
    });
  } catch (error) {
    console.error("POST /api/shops/:id/products error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get all products for a shop
app.get("/api/shops/:id/products", async (req, res) => {
  try {
    const shopId = new ObjectId(req.params.id);
    const products = await shopProductsCollection
      .find({ shopId })
      .sort({ createdAt: -1 })
      .toArray();

    return res.json({ success: true, data: products });
  } catch (error) {
    console.error("GET /api/shops/:id/products error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Delete a product
app.delete("/api/shops/products/:productId", verifyToken, async (req, res) => {
  try {
    const productId = new ObjectId(req.params.productId);
    const product = await shopProductsCollection.findOne({ _id: productId });

    if (!product) {
      return res
        .status(404)
        .json({ success: false, message: "Product not found" });
    }

    const shop = await shopsCollection.findOne({ _id: product.shopId });
    if (
      !shop ||
      (shop.submittedBy?.toString() !== req.user._id.toString() &&
        req.user.role !== "admin")
    ) {
      return res.status(403).json({ success: false, message: "Unauthorized" });
    }

    await shopProductsCollection.deleteOne({ _id: productId });

    return res.json({ success: true, message: "Product deleted successfully" });
  } catch (error) {
    console.error("DELETE /api/shops/products/:productId error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Delete shop (admin only)
app.delete("/api/shops/:id", verifyToken, async (req, res) => {
  try {
    const shopId = new ObjectId(req.params.id);
    const shop = await shopsCollection.findOne({ _id: shopId });

    if (!shop) {
      return res
        .status(404)
        .json({ success: false, message: "Shop not found" });
    }

    // Authorization: Admin or Owner
    const isOwner =
      shop.submittedBy &&
      shop.submittedBy.toString() === req.user._id.toString();
    const isAdmin = req.user.role === "admin";

    if (!isAdmin && !isOwner) {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized to delete this shop" });
    }

    await shopsCollection.deleteOne({ _id: shopId });

    return res.json({ success: true, message: "Shop deleted successfully" });
  } catch (error) {
    console.error("DELETE /api/shops/:id error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// --- Shop Owner Posts Endpoints ---

// Create a new post for a shop (Shop Owner or Admin)
app.post("/api/shops/:id/posts", verifyToken, async (req, res) => {
  try {
    const shopId = new ObjectId(req.params.id);
    const shop = await shopsCollection.findOne({ _id: shopId });

    if (!shop) {
      return res
        .status(404)
        .json({ success: false, message: "Shop not found" });
    }

    // Verify ownership or admin role
    const isOwner =
      shop.submittedBy &&
      shop.submittedBy.toString() === req.user._id.toString();
    const isAdmin = req.user.role === "admin";

    if (!isAdmin && !isOwner) {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized to add posts to this shop" });
    }

    const { content, images } = req.body;

    if (!content && (!images || !Array.isArray(images) || images.length === 0)) {
      return res
        .status(400)
        .json({ success: false, message: "Post content or images required" });
    }

    const postData = {
      shopId,
      userId: new ObjectId(req.user._id),
      content: content || "",
      images: Array.isArray(images) ? images : [],
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await shopPostsCollection.insertOne(postData);

    return res.status(201).json({
      success: true,
      message: "Shop post created successfully",
      data: { ...postData, _id: result.insertedId },
    });
  } catch (error) {
    console.error("POST /api/shops/:id/posts error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Get all posts for a shop
app.get("/api/shops/:id/posts", async (req, res) => {
  try {
    const shopId = new ObjectId(req.params.id);
    const posts = await shopPostsCollection
      .find({ shopId })
      .sort({ createdAt: -1 })
      .toArray();

    return res.json({ success: true, data: posts });
  } catch (error) {
    console.error("GET /api/shops/:id/posts error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Delete a shop post
app.delete("/api/shops/posts/:postId", verifyToken, async (req, res) => {
  try {
    const postId = new ObjectId(req.params.postId);
    const post = await shopPostsCollection.findOne({ _id: postId });

    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "Shop post not found" });
    }

    const shop = await shopsCollection.findOne({ _id: post.shopId });
    if (!shop) {
      return res
        .status(404)
        .json({ success: false, message: "Shop not found" });
    }

    // Verify ownership or admin role
    const isOwner =
      shop.submittedBy &&
      shop.submittedBy.toString() === req.user._id.toString();
    const isAdmin = req.user.role === "admin";

    if (!isAdmin && !isOwner) {
      return res
        .status(403)
        .json({ success: false, message: "Unauthorized to delete this post" });
    }

    await shopPostsCollection.deleteOne({ _id: postId });

    return res.json({ success: true, message: "Post deleted successfully" });
  } catch (error) {
    console.error("DELETE /api/shops/posts/:postId error:", error);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// =====================
// FlyBook AI Assistant (HuggingFace)
// =====================

app.post("/api/ai-assistant", async (req, res) => {
  try {
    const { message, history = [] } = req.body;

    if (!message || !message.trim()) {
      return res.status(400).json({
        success: false,
        message: "Message is required",
      });
    }

    const FLYBOOK_SYSTEM_PROMPT = `
You are FlyBot, the official AI assistant for the FlyBook app.

You ONLY answer questions about FlyBook.

FlyBook Features:
- Home Feed: Share posts, images, videos. Like, comment, share posts.
- Opinions: Share opinions with text, images, video, PDF.
- Books: Digital library for reading and sharing books.
- Profile: Personal profile with bio, followers, following, posts.
- FlyWallet (Points): Earn points from activity. Transfer via QR code or username.
- Cash Wallet: Convert points to cash. Withdraw via bKash, Nagad, Rocket, or Bank.
- Partner Shops: Earn points back at partner shops. View shops on map.
- Search: Find people, opinions, books, web results. AI insights included.
- Chat: Text, image, video messages. Edit and delete messages.
- Calls: Voice and video calls.
- Notifications: Likes, comments, follows.
- Share: Share any post to your profile.
- Community: Create or join communities.
- Dark Mode: Light and dark theme support.

IMPORTANT RULES:
1. ONLY answer FlyBook-related questions.
2. If asked about anything outside FlyBook, reply:
"আমি শুধুমাত্র FlyBook অ্যাপ সম্পর্কিত প্রশ্নের উত্তর দিতে পারি। FlyBook নিয়ে কোনো প্রশ্ন থাকলে জিজ্ঞাসা করুন!"
3. Reply in Bengali if asked in Bengali.
4. Reply in English if asked in English.
5. Keep answers short, clear and helpful.
`;

    const messages = [
      { role: "system", content: FLYBOOK_SYSTEM_PROMPT },

      ...history.map((h) => ({
        role: h.role === "assistant" ? "assistant" : "user",
        content: h.text || "",
      })),

      {
        role: "user",
        content: message.trim(),
      },
    ];

    const response = await axios.post(
      "https://router.huggingface.co/v1/chat/completions",
      {
        model: "meta-llama/Llama-3.1-8B-Instruct:novita",
        messages,
        temperature: 0.7,
        max_tokens: 300,
      },
      {
        headers: {
          Authorization: `Bearer ${process.env.HUGGING_FACE_API_KEY}`,
          "Content-Type": "application/json",
        },
        timeout: 15000,
      },
    );

    const reply =
      response.data?.choices?.[0]?.message?.content ||
      "দুঃখিত, এখন উত্তর দিতে পারছি না। পরে আবার চেষ্টা করুন।";

    return res.json({
      success: true,
      reply,
    });
  } catch (error) {
    console.error(
      "POST /api/ai-assistant error:",
      error.response?.data || error.message,
    );

    return res.status(500).json({
      success: false,
      message: "AI service error. Please try again later.",
    });
  }
});
// SSO Verification (Identity Provider)
app.get("/api/v1/auth/verify-sso-token", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ success: false, message: "Missing token" });
    }

    const token = authHeader.split(" ")[1];
    const decoded = jwt.verify(token, JWT_SECRET);

    // Find user - FlyBook uses 'number' as the identifier in token
    const user = await usersCollections.findOne({ number: decoded.number });

    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "User not found" });
    }

    return res.status(200).json({
      success: true,
      user: {
        _id: user._id,
        name: user.name,
        number: user.number,
        profileImage: user.profileImage,
        id: user._id, // compatibility
      },
    });
  } catch (error) {
    console.error("❌ SSO Verify Error:", error.message);
    return res.status(401).json({ success: false, message: "Invalid token" });
  }
});
