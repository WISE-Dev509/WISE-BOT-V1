export default function handler(req, res) {
  return res.status(200).json({
    success: true,
    message: "WISE BOT V1 API is running",
    status: "online"
  });
}