import bcrypt from "bcryptjs";
import { auth, db, handleCors } from "../lib/firebase.js";

// CNIC: 13 digits, format 12345-6789012-3
const CNIC_PATTERN = /^\d{5}-\d{7}-\d$/;

export default async function handler(req, res) {
  if (handleCors(req, res)) return;
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  let uid;
  let phone;

  try {
    const header = req.headers.authorization || "";
    const idToken = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!idToken) return res.status(401).json({ error: "Pehle login karein" });

    const decoded = await auth.verifyIdToken(idToken);
    uid = decoded.uid;
    phone = decoded.phone_number;
  } catch (error) {
    return res.status(401).json({ error: "Session expire ho gaya, dobara login karein" });
  }

  if (!phone) return res.status(400).json({ error: "Pehle phone number verify karein" });

  const { name, gender, pin, cnic, cnicIssueDate } = req.body || {};

  // Validation
  if (!name || !String(name).trim()) return res.status(400).json({ error: "Naam zaroori hai" });
  if (!["male", "female", "other"].includes(gender)) return res.status(400).json({ error: "Gender select karein" });
  if (!/^\d{5}$/.test(String(pin))) return res.status(400).json({ error: "PIN 5 digit ka hona chahiye" });
  if (!CNIC_PATTERN.test(String(cnic || ""))) {
    return res.status(400).json({ error: "CNIC 13 digits ka hona chahiye: 12345-6789012-3" });
  }

  const issue = new Date(String(cnicIssueDate || ""));
  if (isNaN(issue.getTime())) return res.status(400).json({ error: "CNIC issue date sahi nahi hai" });
  if (issue.getTime() > Date.now()) return res.status(400).json({ error: "CNIC issue date future mein nahi ho sakti" });

  try {
    // Ek CNIC par ek hi account. Index key sirf digits hain.
    const cnicKey = String(cnic).replace(/-/g, "");
    const indexRef = db.ref(`cnicIndex/${cnicKey}`);

    const tx = await indexRef.transaction((current) => (current === null ? uid : undefined));

    if (!tx.committed) {
      const owner = (await indexRef.get()).val();
      if (owner !== uid) {
        return res.status(409).json({ error: "Ye CNIC pehle se registered hai" });
      }
    }

    const pinHash = await bcrypt.hash(String(pin), 10);

    await db.ref(`pins/${uid}`).set(pinHash);
    await db.ref(`users/${uid}`).update({
      uid,
      name: String(name).trim(),
      gender,
      phone,
      cnic: String(cnic),
      cnicIssueDate: String(cnicIssueDate),
      updatedAt: new Date().toISOString(),
    });
    await auth.updateUser(uid, { displayName: String(name).trim() });

    return res.status(200).json({ ok: true });
  } catch (error) {
    console.error("Setup error:", error);
    return res.status(500).json({ error: "Server error, dobara try karein" });
  }
}
