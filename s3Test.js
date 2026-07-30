require("dotenv").config();
const { S3Client, PutObjectCommand } = require("@aws-sdk/client-s3");

async function runTest() {
  console.log("=== AWS S3 Connection Test ===");
  
  const bucketName = process.env.AWS_S3_BUCKET_NAME;
  const accessKeyId = process.env.AWS_ACCESS_KEY_ID;
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY;
  const region = process.env.AWS_REGION || "us-east-1";

  console.log("Configuration:");
  console.log(`- Bucket Name: ${bucketName || "MISSING"}`);
  console.log(`- Access Key ID: ${accessKeyId ? "PROVIDED (ends with " + accessKeyId.slice(-4) + ")" : "MISSING"}`);
  console.log(`- Secret Access Key: ${secretAccessKey ? "PROVIDED" : "MISSING"}`);
  console.log(`- Region: ${region}`);

  if (!bucketName || !accessKeyId || !secretAccessKey) {
    console.error("\n❌ Error: Please check that your .env file has AWS_S3_BUCKET_NAME, AWS_ACCESS_KEY_ID, and AWS_SECRET_ACCESS_KEY configured!");
    process.exit(1);
  }

  const s3Client = new S3Client({
    credentials: {
      accessKeyId,
      secretAccessKey,
    },
    region,
  });

  const testKey = `test_uploads/connection_test_${Date.now()}.txt`;
  const testContent = `AWS S3 Connection Test succeeded! Uploaded at: ${new Date().toISOString()}`;

  console.log(`\n⏳ Attempting to upload dummy file to S3: "${testKey}"...`);

  try {
    await s3Client.send(
      new PutObjectCommand({
        Bucket: bucketName,
        Key: testKey,
        Body: Buffer.from(testContent),
        ContentType: "text/plain",
      })
    );

    const publicUrl = `https://${bucketName}.s3.${region}.amazonaws.com/${testKey}`;
    console.log("=========================================");
    console.log("✅ SUCCESS! File uploaded successfully to AWS S3!");
    console.log(`Uploaded URL: ${publicUrl}`);
    console.log("=========================================");
  } catch (error) {
    console.error("\n❌ S3 Upload Failed!");
    console.error("Error details:", error.message || error);
    console.error("\nPlease verify your S3 Bucket policy, CORS configuration, and IAM user credentials.");
  }
}

runTest();
