export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      message: "Méthode non autorisée"
    });
  }

  res.setHeader("Set-Cookie", [
    "wise_admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
  ]);

  return res.status(200).json({
    success: true,
    message: "Déconnexion réussie"
  });
}