const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

const VERIFY_TOKEN = process.env.VERIFY_TOKEN || "";
const APP_SECRET = process.env.APP_SECRET || "";
const WA_TOKEN = process.env.WA_TOKEN || "";
const PHONE_NUMBER_ID = process.env.PHONE_NUMBER_ID || "";
const GRAPH_VERSION = process.env.GRAPH_VERSION || "v21.0";

app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

function isValidMetaSignature(req) {
  const header = req.headers["x-hub-signature-256"];
  if (!header || !req.rawBody || !APP_SECRET) return false;

  const expectedHex = crypto
    .createHmac("sha256", APP_SECRET)
    .update(req.rawBody)
    .digest("hex");

  const expected = Buffer.from(`sha256=${expectedHex}`, "utf8");
  const actual = Buffer.from(header, "utf8");

  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

async function sendTextMessage(to, text) {
  if (!WA_TOKEN || !PHONE_NUMBER_ID) {
    console.log("WA_TOKEN atau PHONE_NUMBER_ID belum diatur, lewati kirim balasan.");
    return;
  }

  const url = `https://graph.facebook.com/${GRAPH_VERSION}/${PHONE_NUMBER_ID}/messages`;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${WA_TOKEN}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      messaging_product: "whatsapp",
      to,
      type: "text",
      text: { body: text },
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Gagal kirim pesan (${res.status}): ${errText}`);
  }
}

// Endpoint verifikasi Meta (GET)
app.get("/webhook/whatsapp", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && token === VERIFY_TOKEN) {
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

// Endpoint penerima event WhatsApp (POST)
app.post("/webhook/whatsapp", (req, res) => {
  if (!isValidMetaSignature(req)) {
    return res.status(401).json({ error: "Invalid signature" });
  }

  res.sendStatus(200);

  setImmediate(async () => {
    try {
      const entries = Array.isArray(req.body?.entry) ? req.body.entry : [];
      for (const entry of entries) {
        const changes = Array.isArray(entry.changes) ? entry.changes : [];
        for (const change of changes) {
          const value = change.value || {};
          const messages = Array.isArray(value.messages) ? value.messages : [];

          for (const msg of messages) {
            const from = msg.from;
            const type = msg.type;
            const textBody = type === "text" ? msg.text?.body : null;

            console.log("Pesan masuk:", { from, type, textBody });

            if (textBody) {
              await sendTextMessage(
                from,
                `Halo! Pesan Anda sudah kami terima: "${textBody}"`
              );
            }
          }
        }
      }
    } catch (err) {
      console.error("Error memproses event:", err);
    }
  });
});

// Cek kesehatan server
app.get("/", (_req, res) => {
  res.status(200).send("Webhook WhatsApp aktif.");
});

app.listen(PORT, () => {
  console.log(`Server berjalan di port ${PORT}`);
});
  
