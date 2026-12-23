
import { timingSafeEqual } from "node:crypto";
import { SignJWT } from "jose";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      message: "Méthode non autorisée"
    });
  }

  try {
    const adminPassword = process.env.ADMIN_PASSWORD;
    const jwtSecret = process.env.JWT_SECRET;

    if (!adminPassword || !jwtSecret) {
      return res.status(500).json({
        success: false,
        message: "Configuration serveur manquante"
      });
    }

    const body = typeof req.body === "string"
      ? JSON.parse(req.body)
      : req.body;

    const password = body?.password;

    if (typeof password !== "string") {
      return res.status(400).json({
        success: false,
        message: "Mot de passe requis"
      });
    }

    const a = Buffer.from(password);
    const b = Buffer.from(adminPassword);

    const valid =
      a.length === b.length &&
      timingSafeEqual(a, b);

    if (!valid) {
      return res.status(401).json({
        success: false,
        message: "Mot de passe incorrect"
      });
    }

    const token = await new SignJWT({
      role: "admin"
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime("8h")
      .sign(new TextEncoder().encode(jwtSecret));

    res.setHeader("Set-Cookie", [
      `wise_admin_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
    ]);

    return res.status(200).json({
      success: true,
      message: "Connexion administrateur réussie"
    });

  } catch (error) {
    return res.status(500).json({
      success: false,
      message: "Erreur serveur"
    });
  }
}
