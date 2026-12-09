import bcrypt from "bcryptjs";
import { auth, db, handleCors } from "../lib/firebase.js";

export default async function handler(req, res) {
  if (handleCors(req, res)) return;
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  try {
    const header = req.headers.authorization || "";
    const idToken = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!idToken) return res.status(401).json({ error: "Pehle login karein" });

    // Firebase ID token verify karein
    const decoded = await auth.verifyIdToken(idToken);
    const uid = decoded.uid;
    const phone = decoded.phone_number;

    if (!phone) return res.status(400).json({ error: "Pehle phone number verify karein" });

    const { name, gender, pin } = req.body || {};

    if (!name || !String(name).trim()) return res.status(400).json({ error: "Naam zaroori hai" });
    if (!["male", "female", "other"].includes(gender)) return res.status(400).json({ error: "Gender select karein" });
    if (!/^\d{5}$/.test(String(pin))) return res.status(400).json({ error: "PIN 5 digit ka hona chahiye" });

    const pinHash = await bcrypt.hash(String(pin), 10);

    await db.ref(`pins/${uid}`).set(pinHash);
    await db.ref(`users/${uid}`).update({
      uid,
      name: String(name).trim(),
      gender,
      phone,
      updatedAt: new Date().toISOString(),
    });
    await auth.updateUser(uid, { displayName: String(name).trim() });

    return res.status(200).json({ ok: true });
  } catch (error) {
    console.error("Setup error:", error);
    return res.status(401).json({ error: "Session expire ho gaya, dobara login karein" });
  }
}
