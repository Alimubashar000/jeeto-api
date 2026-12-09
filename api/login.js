import bcrypt from "bcryptjs";
import { auth, db, handleCors } from "../lib/firebase.js";

const MAX_TRIES = 5;
const LOCK_MS = 15 * 60 * 1000; // 15 minute

export default async function handler(req, res) {
  if (handleCors(req, res)) return;
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const { phone, pin } = req.body || {};

  if (!/^\+\d{8,15}$/.test(phone || "") || !/^\d{5}$/.test(String(pin))) {
    return res.status(400).json({ error: "Phone (+92...) aur 5 digit PIN dein" });
  }

  // Galat number aur galat PIN par ek hi message (account ki maujoodgi chhupane ke liye)
  const wrongMsg = { error: "Number ya PIN galat hai" };

  let user;
  try {
    user = await auth.getUserByPhoneNumber(phone);
  } catch {
    return res.status(401).json(wrongMsg);
  }

  try {
    const attemptsRef = db.ref(`pinAttempts/${user.uid}`);
    const attemptsSnap = await attemptsRef.get();
    const attempts = attemptsSnap.exists() ? attemptsSnap.val() : { count: 0, lockedUntil: 0 };

    if (attempts.lockedUntil && Date.now() < attempts.lockedUntil) {
      return res.status(429).json({ error: "Zyada galat koshishen. 15 minute baad dobara try karein." });
    }

    const hash = (await db.ref(`pins/${user.uid}`).get()).val();
    const ok = hash ? await bcrypt.compare(String(pin), hash) : false;

    if (!ok) {
      const count = (attempts.count || 0) + 1;
      const lockedUntil = count >= MAX_TRIES ? Date.now() + LOCK_MS : 0;
      await attemptsRef.set({ count: lockedUntil ? 0 : count, lockedUntil });
      return res.status(401).json(wrongMsg);
    }

    await attemptsRef.remove();
    const token = await auth.createCustomToken(user.uid);
    return res.status(200).json({ token });
  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ error: "Server error, dobara try karein" });
  }
}
