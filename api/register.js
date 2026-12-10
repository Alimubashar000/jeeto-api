import bcrypt from "bcryptjs";
import { auth, db, handleCors } from "../lib/firebase.js";

const PHONE_PATTERN = /^\+\d{8,15}$/;
const CNIC_PATTERN = /^\d{5}-\d{7}-\d$/;

export default async function handler(req, res) {
  if (handleCors(req, res)) return;
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const { phone, name, cnic, cnicIssueDate, gender, pin } = req.body || {};

  if (!PHONE_PATTERN.test(phone || "")) return res.status(400).json({ error: "Phone number sahi nahi hai" });
  if (!name || !String(name).trim()) return res.status(400).json({ error: "Naam zaroori hai" });
  if (!CNIC_PATTERN.test(String(cnic || ""))) return res.status(400).json({ error: "CNIC 13 digits ka hona chahiye" });

  const issue = new Date(String(cnicIssueDate || ""));
  if (isNaN(issue.getTime()) || issue.getTime() > Date.now()) {
    return res.status(400).json({ error: "CNIC issue date sahi nahi hai" });
  }
  if (!["male", "female", "other"].includes(gender)) return res.status(400).json({ error: "Gender select karein" });
  if (!/^\d{5}$/.test(String(pin))) return res.status(400).json({ error: "PIN 5 digit ka hona chahiye" });

  const cleanName = String(name).trim();
  const cnicKey = String(cnic).replace(/-/g, "");
  let uid = null;
  let finished = false;

  try {
    // Agar number pehle se registered hai to yahin error aayega
    const user = await auth.createUser({ phoneNumber: phone, displayName: cleanName });
    uid = user.uid;

    // Ek CNIC par ek hi account
    const indexRef = db.ref(`cnicIndex/${cnicKey}`);
    const tx = await indexRef.transaction((current) => (current === null ? uid : undefined));
    if (!tx.committed) {
      await auth.deleteUser(uid);
      return res.status(409).json({ error: "Ye CNIC pehle se registered hai" });
    }

    const now = new Date().toISOString();
    await db.ref(`pins/${uid}`).set(await bcrypt.hash(String(pin), 10));
    await db.ref(`users/${uid}`).set({
      uid,
      name: cleanName,
      gender,
      phone,
      cnic: String(cnic),
      cnicIssueDate: String(cnicIssueDate),
      createdAt: now,
      provider: "Phone PIN",
    });
    await db.ref(`registrationHistory/${uid}`).set({
      uid,
      name: cleanName,
      phone,
      gender,
      cnic: String(cnic),
      cnicIssueDate: String(cnicIssueDate),
      provider: "Phone PIN",
      registeredAt: now,
    });

    finished = true;
    const token = await auth.createCustomToken(uid);
    return res.status(200).json({ token });
  } catch (error) {
    // Kuch ghalat hua to adhoora account saaf karein
    if (uid && !finished) {
      await db.ref(`cnicIndex/${String(cnic).replace(/-/g, "")}`).remove().catch(() => {});
      await auth.deleteUser(uid).catch(() => {});
    }

    if (error.code === "auth/phone-number-already-exists") {
      return res.status(409).json({ error: "Ye mobile number pehle se registered hai" });
    }
    console.error("Register error:", error);
    return res.status(500).json({ error: "Server error, dobara try karein" });
  }
      }
