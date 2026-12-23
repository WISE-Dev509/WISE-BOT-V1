
import { jwtVerify } from "jose";
import { sql } from "../../lib/db.js";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      success: false,
      message: "Méthode non autorisée"
    });
  }

  try {
    const token = req.cookies?.wise_user_session;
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

    if (payload.role !== "user" || !payload.userId) {
      return res.status(401).json({
        success: false,
        authenticated: false
      });
    }

    const users = await sql`
      SELECT id, name, email, role
      FROM wise_users
      WHERE id = ${payload.userId}
      LIMIT 1
    `;

    if (users.length === 0) {
      return res.status(401).json({
        success: false,
        authenticated: false
      });
    }

    return res.status(200).json({
      success: true,
      authenticated: true,
      user: users[0]
    });

  } catch (error) {
    return res.status(401).json({
      success: false,
      authenticated: false,
      message: "Session invalide ou expirée"
    });
  }
}
