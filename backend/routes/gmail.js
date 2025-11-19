import express from "express";
import { google } from "googleapis";
import axios from "axios";

const router = express.Router();
let savedTokens = null; // Temporary storage for MVP

// STEP 1: Google OAuth Login
router.get("/auth", (req, res) => {
  const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
  );

  const url = oauth2Client.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: ["https://www.googleapis.com/auth/gmail.readonly"],
  });

  res.redirect(url);
});

// STEP 2: OAuth Callback
router.get("/callback", async (req, res) => {
  const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
  );

  const { code } = req.query;

  try {
    const { tokens } = await oauth2Client.getToken(code);
    oauth2Client.setCredentials(tokens);
    savedTokens = tokens;

    res.redirect("http://localhost:3000?auth=success");
  } catch (err) {
    console.error("OAuth2 error:", err);
    res.redirect("http://localhost:3000?auth=failed");
  }
});

// === Helper functions ===

// Suspicious sender analysis
function analyzeSender(fromHeader) {
  if (!fromHeader) return { suspicious: false };

  // Example: Amazon Support <support@amaz0n-login.com>
  const emailMatch = fromHeader.match(/<(.+?)>/);
  const displayName = fromHeader.replace(/<.*?>/, "").trim();
  const emailAddr = emailMatch ? emailMatch[1] : fromHeader;

  const domain = emailAddr.split("@")[1] || "";
  const suspiciousPatterns = /[\d\-]/; // crude check for domains with numbers/dashes

  return {
    displayName,
    email: emailAddr,
    domain,
    suspicious: suspiciousPatterns.test(domain) || 
                (displayName && !domain.toLowerCase().includes(displayName.toLowerCase().split(" ")[0]))
  };
}

// Attachment scanning
function analyzeAttachments(payload) {
  const dangerousExts = [".exe", ".js", ".vbs", ".scr", ".bat", ".zip", ".rar", ".docm", ".xlsm"];
  const flagged = [];

  function walkParts(parts) {
    if (!parts) return;
    for (const part of parts) {
      if (part.filename && part.filename.length > 0) {
        const lower = part.filename.toLowerCase();
        if (dangerousExts.some(ext => lower.endsWith(ext))) {
          flagged.push(part.filename);
        }
      }
      if (part.parts) walkParts(part.parts);
    }
  }

  walkParts(payload.parts);
  return flagged;
}

// Keyword heuristics
function analyzeKeywords(text, subject) {
  const keywords = ["urgent", "suspended", "verify account", "click immediately", "reset password"];
  const found = [];

  const combined = `${subject || ""} ${text || ""}`.toLowerCase();
  for (const kw of keywords) {
    if (combined.includes(kw)) {
      found.push(kw);
    }
  }
  return found;
}

// STEP 3: Fetch Emails & Scan URLs + Extra Analysis
router.get("/emails", async (req, res) => {
  if (!savedTokens) return res.status(401).send("No tokens, login first!");

  const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
  );
  oauth2Client.setCredentials(savedTokens);

  try {
    const gmail = google.gmail({ version: "v1", auth: oauth2Client });

    const response = await gmail.users.messages.list({
      userId: "me",
      maxResults: 10,
    });

    const messages = response.data.messages || [];
    const emailData = [];

    for (const msg of messages) {
      const details = await gmail.users.messages.get({
        userId: "me",
        id: msg.id,
      });

      const headers = details.data.payload.headers;
      const snippet = details.data.snippet;
      const subject = headers.find(h => h.name === "Subject")?.value;
      const from = headers.find(h => h.name === "From")?.value;
      const date = headers.find(h => h.name === "Date")?.value;

      // === Run analyses ===
      const senderAnalysis = analyzeSender(from);
      const attachmentFlags = analyzeAttachments(details.data.payload);
      const keywordFlags = analyzeKeywords(snippet, subject);

      // URL scan (VirusTotal)
      const urlMatches = snippet.match(/https?:\/\/[^\s]+/g) || [];
      const scans = [];
      for (const link of urlMatches) {
        try {
          const vtResponse = await axios.post(
            "https://www.virustotal.com/api/v3/urls",
            new URLSearchParams({ url: link }),
            { headers: { "x-apikey": process.env.VIRUSTOTAL_API_KEY } }
          );
          scans.push({ url: link, result: vtResponse.data });
        } catch {
          scans.push({ url: link, result: "scan_failed" });
        }
      }

      emailData.push({
        id: msg.id,
        snippet,
        subject,
        from,
        date,
        scans: scans.length ? scans : null,
        analysis: {
          suspiciousSender: senderAnalysis,
          dangerousAttachments: attachmentFlags,
          phishingKeywords: keywordFlags
        }
      });
    }

    res.json(emailData);
  } catch (err) {
    console.error("Error fetching emails:", err);
    res.status(500).send("Error fetching emails");
  }
});

export default router;
