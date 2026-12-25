
import { sql } from "../../lib/db.js";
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
        message: "Accès non autorisé"
      });
    }

    const { payload } = await jwtVerify(
      token,
      new TextEncoder().encode(secret)
    );

    if (payload.role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Accès administrateur requis"
      });
    }

    const users = await sql`
      SELECT
        COUNT(*)::int AS total_users,
        COUNT(*) FILTER (
          WHERE role = 'user'
        )::int AS normal_users,
        COUNT(*) FILTER (
          WHERE role = 'admin'
        )::int AS admins,
        COUNT(*) FILTER (
          WHERE created_at >= NOW() - INTERVAL '7 days'
        )::int AS new_users
      FROM wise_users
    `;

    return res.status(200).json({
      success: true,
      stats: users[0]
    });

  } catch (error) {
    console.error("Admin stats error:", error);

    return res.status(500).json({
      success: false,
      message: "Erreur serveur"
    });
  }
}
