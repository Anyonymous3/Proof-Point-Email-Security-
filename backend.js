// server.js
import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import multer from "multer";
import { v4 as uuidv4 } from "uuid";

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(helmet());
app.use(morgan("dev"));
app.use(express.json());

// Set up Multer for handling file/folder array uploads in-memory
const upload = multer({ storage: multer.memoryStorage() });

// ---- IN-MEMORY STORE ----
let quarantine = [
  {
    id: uuidv4(),
    sender: "billing@amaz0n-secure.net",
    subject: "Urgent: Verify your payment",
    threat_type: "Phishing",
    severity: "critical",
    received_at: new Date(Date.now() - 2 * 60000).toISOString(),
    status: "quarantined",
    urls: ["http://amaz0n-secure.net/verify"],
    attachments: [],
  }
];
let auditLog = [];

const logEvent = (action, detail, userId = "admin") => {
  auditLog.unshift({ id: uuidv4(), action, detail, user_id: userId, timestamp: new Date().toISOString() });
  if (auditLog.length > 200) auditLog.pop();
};

// ---- DASHBOARD STATS ----
app.get("/api/dashboard/stats", (req, res) => {
  const blocked = quarantine.filter((m) => m.status === "blocked").length + 2847;
  const phishing = quarantine.filter((m) => m.threat_type === "Phishing").length + 383;
  const qCount = quarantine.filter((m) => m.status === "quarantined").length;
  res.json({
    blocked_today: blocked,
    phishing_caught: phishing,
    clean_delivered: 48291,
    quarantined: qCount,
    threat_level: "high",
    last_updated: new Date().toISOString(),
  });
});

// GET all quarantined emails
app.get("/api/quarantine", (req, res) => {
  res.json({ total: quarantine.length, emails: quarantine });
});

// NEW POST ENDPOINT: Ingest files or folders for scanning
// 'files' matches the name field on your frontend HTML input element
app.post("/api/quarantine/scan", upload.array("files", 100), (req, res) => {
  if (!req.files || req.files.length === 0) {
    return res.status(400).json({ error: "No files or folder content received." });
  }

  const detectedThreats = [];
  const malwareExts = [".exe", ".vbs", ".bat", ".docm", ".xlsm"];

  // Loop through every file uploaded in the folder batch
  req.files.forEach(file => {
    let threat_type = "Clean";
    let severity = "low";
    let score = 0;

    // Check file extensions
    if (malwareExts.some((ext) => file.originalname.toLowerCase().endsWith(ext))) {
      threat_type = "Malware";
      severity = "critical";
      score += 80;
    }

    const status = score >= 40 ? "quarantined" : "delivered";

    const scannedItem = {
      id: uuidv4(),
      sender: "File System Scanner",
      subject: `Scanned File: ${file.originalname}`,
      threat_type,
      severity,
      score,
      received_at: new Date().toISOString(),
      status,
      urls: [],
      attachments: [file.originalname],
    };

    if (status === "quarantined") {
      quarantine.unshift(scannedItem);
      detectedThreats.push(scannedItem);
    }
    
    logEvent("FILE_SCANNED", `${file.originalname} — ${threat_type} (${severity})`);
  });

  res.status(201).json({
    message: `Folder scan completed. Processed ${req.files.length} file(s).`,
    threats_found: detectedThreats.length,
    emails: quarantine
  });
});

// PATCH actions
app.patch("/api/quarantine/:id/block", (req, res) => {
  const email = quarantine.find((m) => m.id === req.params.id);
  if (!email) return res.status(404).json({ error: "Email not found" });
  email.status = "blocked";
  res.json({ message: "Email blocked", email });
});

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: "Internal server error" });
});

app.listen(PORT, () => console.log(`Proofpoint Backend running on port ${PORT}`));