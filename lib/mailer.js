// Email delivery. Uses real SMTP when configured, otherwise records to data/outbox.json
// (visible to the Super Admin panel) so the workflow can be tested without SMTP creds.
const nodemailer = require("nodemailer");
const store = require("./store");

let transporter = null;
if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: Number(process.env.SMTP_PORT || 587) === 465,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  });
}

async function sendMail(to, subject, text) {
  store.recordOutbox(to, subject, text); // always recorded, per recipient
  if (transporter) {
    try {
      await transporter.sendMail({
        from: process.env.MAIL_FROM || process.env.SMTP_USER,
        to,
        subject,
        text,
      });
      return { delivered: true };
    } catch (e) {
      console.error("SMTP send failed:", e.message);
      return { delivered: false, error: e.message };
    }
  }
  console.log(`[email -> ${to}] ${subject}`);
  return { delivered: false, queued: true };
}

module.exports = { sendMail };
