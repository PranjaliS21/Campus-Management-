// JSON-file backed store. Preserves all users and complaint records across restarts.
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcrypt");

const DATA_DIR = path.join(__dirname, "..", "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const OUTBOX_FILE = path.join(DATA_DIR, "outbox.json");

const db = {
  users: [],
  complaints: [],
  resets: {}, // tokenHash -> { userId, expiresAt, used }
  seeded: false,
};

function load() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(DB_FILE)) {
    try {
      Object.assign(db, JSON.parse(fs.readFileSync(DB_FILE, "utf8")));
    } catch (e) {
      console.error("Could not read db.json, starting fresh:", e.message);
    }
  }
}

function save() {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

// ---- Authorized accounts (seeded once; never removed, never overwritten) ----
const AUTHORIZED = [
  {
    fullname: "Pranjali",
    email: "pranjali.24ad028@sode-edu.in",
    password: process.env.SUPER_ADMIN_PASSWORD || "Pranjali@123",
    role: "super",
  },
  {
    fullname: "Nagaraj Kalathooru",
    email: "kalathooru.mech@side-edu.in",
    password: process.env.ADMIN_PASSWORD || "Kalathooru",
    role: "admin",
  },
  {
    fullname: "Dinesh Poojary",
    email: "dinesh.office@sode-edu.in",
    password: process.env.MAINT_PASSWORD || "Dinesh",
    role: "maintenance",
    department: "General Maintenance",
    specialization: "Campus Waste & Damage",
  },
];

async function seed() {
  if (db.seeded) return;
  for (const acct of AUTHORIZED) {
    const existing = db.users.find(
      (u) => u.email.toLowerCase() === acct.email.toLowerCase(),
    );
    if (!existing) {
      db.users.push({
        id: "u_" + cryptoId(),
        fullname: acct.fullname,
        email: acct.email,
        passwordHash: await bcrypt.hash(acct.password, 10),
        role: acct.role,
        active: true,
        department: acct.department || "",
        specialization: acct.specialization || "",
        createdAt: new Date().toISOString(),
      });
    }
  }
  db.seeded = true;
  save();
}

function cryptoId() {
  return require("crypto").randomBytes(8).toString("hex");
}

function findUserByEmail(email) {
  const e = String(email || "")
    .trim()
    .toLowerCase();
  return db.users.find((u) => u.email.toLowerCase() === e) || null;
}
function findUserById(id) {
  return db.users.find((u) => u.id === id) || null;
}

// Complaints
function addComplaint(userId, { title, description, category, location }) {
  const c = {
    id: "c_" + cryptoId(),
    userId,
    title,
    description,
    category: category || "Other",
    location: location || "",
    status: "pending",
    assignedTo: null,
    assignedByName: "",
    resolutionNote: "",
    createdAt: new Date().toISOString(),
    resolvedAt: null,
  };
  db.complaints.push(c);
  save();
  return c;
}
function complaintById(id) {
  return db.complaints.find((c) => c.id === id) || null;
}
function complaintsByUser(userId) {
  return db.complaints.filter((c) => c.userId === userId);
}
function allComplaints() {
  return db.complaints.slice().reverse(); // newest first
}
function complaintsAssignedTo(staffId) {
  return db.complaints.filter((c) => c.assignedTo === staffId);
}

// Maintenance staff accounts created by Admin
function createStaff({
  fullname,
  email,
  password,
  department,
  specialization,
}) {
  const user = {
    id: "u_" + cryptoId(),
    fullname,
    email: String(email).trim(),
    passwordHash: null, // set below
    role: "maintenance",
    active: true,
    department: department || "General Maintenance",
    specialization: specialization || "",
    createdAt: new Date().toISOString(),
  };
  return bcrypt.hash(password, 10).then((hash) => {
    user.passwordHash = hash;
    db.users.push(user);
    save();
    return user;
  });
}

function maintenanceStaff() {
  return db.users.filter((u) => u.role === "maintenance");
}

// Password reset tokens (stored hashed, time-limited)
function createResetToken(userId, ttlMinutes = 30) {
  const crypto = require("crypto");
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  db.resets[tokenHash] = {
    userId,
    expiresAt: Date.now() + ttlMinutes * 60 * 1000,
    used: false,
  };
  save();
  return token;
}
function consumeResetToken(token) {
  const crypto = require("crypto");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const rec = db.resets[tokenHash];
  if (!rec || rec.used || rec.expiresAt < Date.now()) return null;
  rec.used = true;
  save();
  return rec.userId;
}

// Test/dev email outbox: every outgoing email is recorded here per recipient.
// In production set SMTP_HOST/SMTP_USER/SMTP_PASS to deliver real emails.
function recordOutbox(to, subject, text) {
  let outbox = [];
  if (fs.existsSync(OUTBOX_FILE)) {
    try {
      outbox = JSON.parse(fs.readFileSync(OUTBOX_FILE, "utf8"));
    } catch (_) {}
  }
  outbox.unshift({ to, subject, text, at: new Date().toISOString() });
  fs.writeFileSync(OUTBOX_FILE, JSON.stringify(outbox, null, 2));
}

module.exports = {
  db,
  load,
  save,
  seed,
  findUserByEmail,
  findUserById,
  addComplaint,
  complaintById,
  complaintsByUser,
  allComplaints,
  complaintsAssignedTo,
  createStaff,
  maintenanceStaff,
  createResetToken,
  consumeResetToken,
  recordOutbox,
};
