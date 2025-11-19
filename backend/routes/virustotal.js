import express from "express";
import axios from "axios";

const router = express.Router();

router.post("/scan", async (req, res) => {
  try {
    const url = req.body.url;
    const response = await axios.post(
      "https://www.virustotal.com/api/v3/urls",
      new URLSearchParams({ url }),
      { headers: { "x-apikey": process.env.VIRUSTOTAL_API_KEY } }
    );

    res.json(response.data);
  } catch (err) {
    console.error("VirusTotal error:", err.response?.data || err.message);
    res.status(500).send("Scan failed");
  }
});

export default router;
