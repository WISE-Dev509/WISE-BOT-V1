
import { sql } from "../../lib/db.js";
import bcrypt from "bcryptjs";
import { SignJWT } from "jose";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      message: "Méthode non autorisée"
    });
  }

  try {
    const jwtSecret = process.env.JWT_SECRET;

    if (!jwtSecret) {
      return res.status(500).json({
        success: false,
        message: "Configuration serveur manquante"
      });
    }

    const body = typeof req.body === "string"
      ? JSON.parse(req.body)
      : req.body;

    const email = body?.email?.trim().toLowerCase();
    const password = body?.password;

    if (!email || typeof password !== "string") {
      return res.status(400).json({
        success: false,
        message: "Email et mot de passe requis"
      });
    }

    const users = await sql`
      SELECT id, name, email, password_hash, role
      FROM wise_users
      WHERE email = ${email}
      LIMIT 1
    `;

    if (users.length === 0) {
      return res.status(401).json({
        success: false,
        message: "Email ou mot de passe incorrect"
      });
    }

    const user = users[0];

    const valid = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!valid) {
      return res.status(401).json({
        success: false,
        message: "Email ou mot de passe incorrect"
      });
    }

    const token = await new SignJWT({
      role: "user",
      userId: String(user.id)
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime("7d")
      .sign(new TextEncoder().encode(jwtSecret));

    res.setHeader("Set-Cookie",
      `wise_user_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
    );

    return res.status(200).json({
      success: true,
      message: "Connexion réussie",
      user: {
        id: user.id,
        name: user.name,
        email: user.email
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Erreur serveur"
    });
  }
}
