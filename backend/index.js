import dotenv from "dotenv";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Explicitly set .env path
dotenv.config({ path: path.join(__dirname, ".env") });

console.log("ENV CHECK:", {
  PORT: process.env.PORT,
  CLIENT_ID: process.env.GOOGLE_CLIENT_ID,
  REDIRECT: process.env.GOOGLE_REDIRECT_URI
}); // <-- Missing closing bracket fixed

import express from "express";
import cors from "cors";

import gmailRoutes from "./routes/gmail.js";
import vtRoutes from "./routes/virustotal.js";

const app = express();
app.use(cors());
app.use(express.json());

// Mount routes
app.use("/gmail", gmailRoutes);
app.use("/vt", vtRoutes);

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});
