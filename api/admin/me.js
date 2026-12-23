
import { jwtVerify } from "jose";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      success: false,
      message: "Méthode non autorisée"
    });
  }

  try {
    const token = req.cookies?.wise_admin_session;
    const secret = process.env.JWT_SECRET;

    if (!token || !secret) {
      return res.status(401).json({
        success: false,
        authenticated: false
      });
    }

    const { payload } = await jwtVerify(
      token,
      new TextEncoder().encode(secret)
    );

    if (payload.role !== "admin") {
      return res.status(403).json({
        success: false,
        authenticated: false
      });
    }

    return res.status(200).json({
      success: true,
      authenticated: true,
      role: "admin"
    });

  } catch {
    return res.status(401).json({
      success: false,
      authenticated: false,
      message: "Session invalide ou expirée"
    });
  }
}
