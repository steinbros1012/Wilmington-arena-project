// Contact form for wilmingtonarenaproject.com.
// GET  /api/contact  -> a signed timestamp token the form sends back.
// POST /api/contact  -> checks the message for bot patterns, then emails it
//                       through Resend with Reply-To set to the sender.
// Needs RESEND_API_KEY in the Vercel project. CONTACT_EMAIL and CONTACT_FROM
// are optional overrides.
const { createHmac, timingSafeEqual } = require("node:crypto");

const TO = process.env.CONTACT_EMAIL || "michael@wilmingtonarenaproject.com";
const FROM =
  process.env.CONTACT_FROM ||
  "Wilmington Arena Project Website <forms@buildsiteco.com>";
const TOPICS = [
  "General question",
  "Book the mobile arena",
  "Sponsorship",
  "Volunteering",
  "Media",
];

const MIN_FILL_MS = 3000;
const MAX_TOKEN_AGE_MS = 24 * 60 * 60 * 1000;

// --- Rate limiting (in-memory, per IP, 5 per minute) ---
const hits = new Map();
function limited(ip) {
  const now = Date.now();
  const e = hits.get(ip);
  if (!e || now > e.resetAt) {
    hits.set(ip, { count: 1, resetAt: now + 60000 });
    return false;
  }
  if (e.count >= 5) return true;
  e.count += 1;
  return false;
}

// --- Inputs ---
function clean(v, max) {
  if (typeof v !== "string") return "";
  return v.trim().slice(0, max).replace(/[<>]/g, "");
}
function line(v, max) {
  return clean(v, max).replace(/[\r\n]+/g, " ");
}
function validEmail(e) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
}
function esc(v) {
  return v
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// --- Bot protection (same approach as voiceofmarkaston.com) ---
function secret() {
  return (
    process.env.CONTACT_FORM_SECRET ||
    process.env.RESEND_API_KEY ||
    "wap-contact-form"
  );
}
function sign(ts) {
  return createHmac("sha256", secret()).update("contact-form:" + ts).digest("hex");
}
function makeToken() {
  const ts = Date.now().toString();
  return ts + "." + sign(ts);
}
// Age of the token in ms, or null when missing or forged.
function tokenAge(token) {
  if (typeof token !== "string") return null;
  const [ts, sig] = token.split(".");
  if (!ts || !sig || !/^\d{10,16}$/.test(ts) || !/^[0-9a-f]+$/i.test(sig)) return null;
  const want = Buffer.from(sign(ts), "hex");
  const got = Buffer.from(sig, "hex");
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null;
  return Date.now() - Number(ts);
}
function spamReason(email, message) {
  if (!/[A-Za-zÀ-ɏ]/.test(message)) return "message has no words";
  const [local, domain] = email.toLowerCase().split("@");
  if (
    (domain === "gmail.com" || domain === "googlemail.com") &&
    (local.match(/\./g) || []).length >= 3 &&
    message.length < 40
  ) {
    return "dotted Gmail address with a very short message";
  }
  if ((message.match(/https?:\/\//gi) || []).length > 3) return "too many links";
  return null;
}

function send(res, status, body) {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.status(status).json(body);
}
// Bots get the same answer as a real sender so they don't learn to adapt.
function fakeOk(res) {
  send(res, 200, { success: true });
}

module.exports = async function handler(req, res) {
  if (req.method === "GET") {
    send(res, 200, { token: makeToken() });
    return;
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    send(res, 405, { error: "Method not allowed." });
    return;
  }

  const ip =
    String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
    String(req.headers["x-real-ip"] || "") ||
    "unknown";
  if (limited(ip)) {
    send(res, 429, { error: "Too many messages. Please wait a minute and try again." });
    return;
  }

  let raw = req.body;
  if (typeof raw === "string") {
    try {
      raw = JSON.parse(raw);
    } catch (e) {
      raw = null;
    }
  }
  if (!raw || typeof raw !== "object") {
    send(res, 400, { error: "Invalid request." });
    return;
  }

  // Honeypot: a hidden field people never see.
  if (typeof raw.website === "string" && raw.website.trim() !== "") {
    console.warn("[contact] Dropped bot submission: honeypot filled", { ip });
    fakeOk(res);
    return;
  }

  const age = tokenAge(raw.token);
  if (age === null || age > MAX_TOKEN_AGE_MS || age < -60000) {
    send(res, 400, { error: "This form expired. Please refresh the page and try again." });
    return;
  }
  if (age < MIN_FILL_MS) {
    console.warn("[contact] Dropped bot submission: sent too fast", { ip, ms: age });
    fakeOk(res);
    return;
  }

  const name = line(raw.name, 100);
  const email = line(raw.email, 200);
  const topic = TOPICS.includes(raw.topic) ? raw.topic : "General question";
  const message = clean(raw.message, 5000);

  if (!name) return send(res, 422, { error: "Please add your name." });
  if (!email || !validEmail(email)) return send(res, 422, { error: "Please add a valid email." });
  if (!message) return send(res, 422, { error: "Please write a short message." });

  const reason = spamReason(email, message);
  if (reason) {
    // Logged so a real message caught by mistake can still be found in the
    // Vercel logs.
    console.warn("[contact] Dropped likely spam: " + reason, {
      ip,
      name,
      email,
      message: message.slice(0, 200),
    });
    fakeOk(res);
    return;
  }

  const key = process.env.RESEND_API_KEY;
  if (!key) {
    console.error("[contact] RESEND_API_KEY is not set; message not sent", { name, email, topic });
    send(res, 503, { error: "fallback" });
    return;
  }

  const text = [
    "New message from the Wilmington Arena Project website.",
    "",
    "Name:   " + name,
    "Email:  " + email,
    "Topic:  " + topic,
    "",
    "Message:",
    message,
    "",
    "Reply to this email to answer " + name + " directly.",
  ].join("\n");

  const h = { name: esc(name), email: esc(email), topic: esc(topic), message: esc(message) };
  const html =
    '<!DOCTYPE html><html><head><meta charset="UTF-8"></head>' +
    '<body style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;padding:28px;color:#0b1f33">' +
    '<div style="border-bottom:3px solid #c8102e;padding-bottom:12px;margin-bottom:20px">' +
    '<h1 style="font-size:20px;margin:0">New website message</h1>' +
    '<p style="font-size:13px;color:#5b6b7a;margin:4px 0 0">The Wilmington Arena Project</p></div>' +
    '<table style="width:100%;border-collapse:collapse;font-size:14px;margin-bottom:20px">' +
    '<tr><td style="padding:6px 0;color:#5b6b7a;width:90px">Name</td><td style="padding:6px 0;font-weight:600">' + h.name + "</td></tr>" +
    '<tr><td style="padding:6px 0;color:#5b6b7a">Email</td><td style="padding:6px 0"><a href="mailto:' + h.email + '" style="color:#1f4e9c">' + h.email + "</a></td></tr>" +
    '<tr><td style="padding:6px 0;color:#5b6b7a">Topic</td><td style="padding:6px 0">' + h.topic + "</td></tr></table>" +
    '<p style="font-size:14px;line-height:1.7;white-space:pre-wrap;border-top:1px solid #e3e8ee;padding-top:16px">' + h.message + "</p>" +
    '<p style="font-size:12px;color:#8a97a5;margin-top:24px">Reply to this email to answer ' + h.name + " directly.</p>" +
    "</body></html>";

  try {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: FROM,
        to: [TO],
        reply_to: email,
        subject: "Website message: " + topic + " from " + name,
        text,
        html,
      }),
    });
    if (!r.ok) {
      const detail = await r.text().catch(() => "");
      throw new Error("Resend returned " + r.status + (detail ? ": " + detail : ""));
    }
    send(res, 200, { success: true });
  } catch (err) {
    console.error("[contact] Failed to send:", err);
    send(res, 500, { error: "fallback" });
  }
};
