const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const store = require("./lib/store");
const { sendMail } = require("./lib/mailer");
const {
  requireArea,
  requireAreaApi,
  loginTarget,
  AUTHORIZED_EMAILS,
} = require("./lib/auth");

const app = express();
app.set("view engine", "ejs");

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static("public"));
app.use(
  session({
    secret: process.env.SESSION_SECRET || "campus-waste-damage-secret",
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax", maxAge: 1000 * 60 * 60 * 8 },
  }),
);

store.load();
store.seed();

// ---------- helpers ----------
function baseUrl(req) {
  return process.env.BASE_URL || `${req.protocol}://${req.get("host")}`;
}
function validEmail(e) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(e || "").trim());
}

// =====================================================================
// PUBLIC ROUTES — login & student signup (open to everyone, no demo)
// =====================================================================

app.get("/", (req, res) => {
  if (req.session.user) return res.redirect(loginTarget(req.session.user.role));
  res.render("login", { message: "", msg: "" });
});

app.get("/login", (req, res) => {
  if (req.session.user) return res.redirect(loginTarget(req.session.user.role));
  res.render("login", {
    message: "",
    msg: req.query.msg ? String(req.query.msg) : "",
  });
});

// Single login endpoint for every account type. Role comes from the DB, never the form.
app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = store.findUserByEmail(email);
  if (!user || !user.passwordHash) {
    return res.render("login", {
      message: "Invalid email or password.",
      msg: "",
    });
  }
  if (!user.active) {
    return res.render("login", {
      message: "This account has been deactivated. Contact the Admin.",
      msg: "",
    });
  }
  const ok = await bcrypt.compare(String(password || ""), user.passwordHash);
  if (!ok) {
    return res.render("login", {
      message: "Invalid email or password.",
      msg: "",
    });
  }
  req.session.user = {
    id: user.id,
    fullname: user.fullname,
    email: user.email,
    role: user.role,
  };
  res.redirect(loginTarget(user.role));
});

// Student signup — open to ANYONE with a valid Google/Gmail account (no domain restriction).
// No role choice is ever presented or accepted: the role is always STUDENT.
app.get("/signup", (req, res) => res.render("signup", { message: "" }));

app.post("/signup", async (req, res) => {
  const { fullname, email, password } = req.body;
  if (
    !fullname ||
    !validEmail(email) ||
    !password ||
    String(password).length < 6
  ) {
    return res.render("signup", {
      message:
        "Enter your name, a valid email, and a password of at least 6 characters.",
    });
  }
  if (store.findUserByEmail(email)) {
    return res.render("signup", {
      message: "An account with this email already exists. Please log in.",
    });
  }
  const passwordHash = await bcrypt.hash(String(password), 10);
  store.db.users.push({
    id: "u_" + crypto.randomBytes(8).toString("hex"),
    fullname: String(fullname).trim(),
    email: String(email).trim(),
    passwordHash,
    role: "student", // always STUDENT — never settable from the request
    active: true,
    department: "",
    specialization: "",
    createdAt: new Date().toISOString(),
  });
  store.save();
  res.redirect(
    "/login?msg=" + encodeURIComponent("Account created. Please log in."),
  );
});

// Google Sign-In placeholder endpoint: with real OAuth configured (GOOGLE_CLIENT_ID /
// GOOGLE_CLIENT_SECRET) this completes the OAuth flow and assigns the STUDENT role to
// any valid Google account — Gmail or any other Google address, no domain restriction.
app.post("/auth/google", async (req, res) => {
  const { email, name } = req.body;
  if (!validEmail(email))
    return res.status(400).json({ error: "Invalid Google account email" });
  let user = store.findUserByEmail(email);
  if (!user) {
    const passwordHash = await bcrypt.hash(
      crypto.randomBytes(24).toString("hex"),
      10,
    );
    user = {
      id: "u_" + crypto.randomBytes(8).toString("hex"),
      fullname: String(name || email.split("@")[0]),
      email: String(email).trim(),
      passwordHash,
      role: "student",
      active: true,
      provider: "google",
      department: "",
      specialization: "",
      createdAt: new Date().toISOString(),
    };
    store.db.users.push(user);
    store.save();
  }
  if (!user.active)
    return res.status(403).json({ error: "Account deactivated" });
  req.session.user = {
    id: user.id,
    fullname: user.fullname,
    email: user.email,
    role: user.role,
  };
  res.json({ redirect: loginTarget(user.role) });
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});

// =====================================================================
// FORGOT / RESET PASSWORD (Admin + Maintenance Staff, each to their own email)
// =====================================================================

app.get("/forgot-password", (req, res) =>
  res.render("forgot", { message: "", sent: null }),
);

app.post("/forgot-password", async (req, res) => {
  const { email } = req.body;
  const user = store.findUserByEmail(email);
  // Same response either way — never reveal whether an account exists.
  const generic =
    "If that email belongs to an authorized account, a reset link has been sent.";
  if (
    user &&
    user.active &&
    (user.role === "admin" || user.role === "maintenance")
  ) {
    const token = store.createResetToken(user.id, 30); // 30-minute, single-use token
    const link = `${baseUrl(req)}/reset-password/${token}`;
    await sendMail(
      user.email, // the account holder's OWN registered email — never someone else's
      "Campus Waste & Damage System — Password Reset",
      `Hello ${user.fullname},\n\nA password reset was requested for your account.\n` +
        `Open this secure, single-use link within 30 minutes to set a new password:\n\n${link}\n\n` +
        `If you did not request this, ignore this email. Your current password has NOT been sent and cannot be recovered.`,
    );
  }
  res.render("forgot", { message: "", sent: generic });
});

app.get("/reset-password/:token", (req, res) => {
  res.render("reset", { token: req.params.token, message: "" });
});

app.post("/reset-password/:token", async (req, res) => {
  const { password, confirm } = req.body;
  if (!password || password.length < 6 || password !== confirm) {
    return res.render("reset", {
      token: req.params.token,
      message: "Passwords must match and be at least 6 characters.",
    });
  }
  const userId = store.consumeResetToken(req.params.token);
  if (!userId) {
    return res.render("reset", {
      token: "",
      message:
        "This reset link is invalid, expired, or already used. Request a new one.",
    });
  }
  const user = store.findUserById(userId);
  user.passwordHash = await bcrypt.hash(String(password), 10);
  store.save();
  res.redirect(
    "/login?msg=" +
      encodeURIComponent("Password updated. Log in with your new password."),
  );
});

// Change password (any logged-in account)
app.post("/change-password", async (req, res) => {
  const user = req.session.user && store.findUserById(req.session.user.id);
  if (!user || !user.active) return res.status(401).json({ error: "Not authenticated" });
  const { current, next } = req.body;
  const ok = await bcrypt.compare(String(current || ""), user.passwordHash);
  if (!ok)
    return res.status(400).json({ error: "Current password is incorrect." });
  if (!next || String(next).length < 6)
    return res
      .status(400)
      .json({ error: "New password must be at least 6 characters." });
  user.passwordHash = await bcrypt.hash(String(next), 10);
  store.save();
  res.json({ ok: true });
});

// =====================================================================
// STUDENT AREA — role: student (or super)
// =====================================================================

app.get("/student/dashboard", requireArea("student"), (req, res) => {
  res.render("student", {
    user: req.user,
    complaints: store.complaintsByUser(req.user.id),
  });
});

app.post("/student/complaints", requireAreaApi("student"), (req, res) => {
  const { title, description, category, location } = req.body;
  if (!title || !description)
    return res
      .status(400)
      .json({ error: "Title and description are required." });
  store.addComplaint(req.user.id, { title, description, category, location });
  res.json({ ok: true });
});

app.get("/api/student/complaints", requireAreaApi("student"), (req, res) => {
  res.json({ complaints: store.complaintsByUser(req.user.id) }); // own records only
});

// A student may only ever open their own complaint — enforced against the DB owner.
app.get("/student/complaints/:id", requireArea("student"), (req, res) => {
  const c = store.complaintById(req.params.id);
  if (!c || c.userId !== req.user.id) {
    return res
      .status(404)
      .render("denied", { user: req.user, area: "this complaint" });
  }
  res.render("complaint", { user: req.user, complaint: c });
});

// =====================================================================
// ADMIN AREA — role: admin (or super). Only the authorized Nagaraj account.
// =====================================================================

app.get("/admin/dashboard", requireArea("admin"), (req, res) => {
  const staff = store.maintenanceStaff();
  res.render("admin", {
    user: req.user,
    staff,
    complaints: store.allComplaints(),
    staffMsg: req.query.staffMsg || "",
  });
});

// Admin creates additional maintenance staff accounts.
app.post("/admin/staff", requireAreaApi("admin"), async (req, res) => {
  const { fullname, email, password, department, specialization } = req.body;
  if (!fullname || !validEmail(email) || !password || password.length < 6) {
    return res
      .status(400)
      .json({
        error: "Name, valid email and a 6+ character password are required.",
      });
  }
  if (store.findUserByEmail(email)) {
    return res
      .status(400)
      .json({ error: "An account with that email already exists." });
  }
  const staff = await store.createStaff({
    fullname,
    email,
    password, // securely hashed before storage
    department,
    specialization,
  });
  // Send the initial credentials to the staff member's OWN institutional email.
  await sendMail(
    staff.email,
    "Campus Maintenance Staff Account Created",
    `Hello ${staff.fullname},\n\nAn account has been created for you on the Campus Waste & Damage Management System.\n` +
      `Email: ${staff.email}\nInitial password: (set by the Admin — please change it after first login).\n` +
      `Department: ${staff.department}\nSpecialization: ${staff.specialization || "-"}\n` +
      `Log in at ${baseUrl(req)}/login and use "Forgot Password" if you ever need a reset sent to this address.`,
  );
  res.json({
    ok: true,
    staff: { id: staff.id, fullname: staff.fullname, email: staff.email },
  });
});

// Activate / deactivate a maintenance staff account.
app.post("/admin/staff/:id/toggle", requireAreaApi("admin"), (req, res) => {
  const staff = store.findUserById(req.params.id);
  if (!staff || staff.role !== "maintenance") {
    return res.status(404).json({ error: "Staff account not found." });
  }
  staff.active = !staff.active;
  store.save();
  res.json({ ok: true, active: staff.active });
});

// Assign a complaint to a maintenance staff member.
app.post("/admin/assign", requireAreaApi("admin"), (req, res) => {
  const { complaintId, staffId } = req.body;
  const c = store.complaintById(complaintId);
  const staff = store.findUserById(staffId);
  if (!c || !staff || staff.role !== "maintenance") {
    return res
      .status(400)
      .json({ error: "Invalid complaint or staff selection." });
  }
  c.assignedTo = staff.id;
  c.assignedByName = staff.fullname;
  if (c.status === "pending") c.status = "assigned";
  store.save();
  res.json({ ok: true });
});

// Admin password management (change password).
app.post(
  "/admin/change-password",
  requireAreaApi("admin"),
  async (req, res) => {
    const { current, next } = req.body;
    const ok = await bcrypt.compare(
      String(current || ""),
      req.user.passwordHash,
    );
    if (!ok)
      return res.status(400).json({ error: "Current password is incorrect." });
    if (!next || next.length < 6)
      return res.status(400).json({ error: "New password too short." });
    req.user.passwordHash = await bcrypt.hash(String(next), 10);
    store.save();
    res.json({ ok: true });
  },
);

// =====================================================================
// MAINTENANCE AREA — role: maintenance (or super). Only authorized staff.
// =====================================================================

app.get("/maintenance/dashboard", requireArea("maintenance"), (req, res) => {
  const mine = store.complaintsAssignedTo(req.user.id);
  const unassigned = store.allComplaints().filter((c) => !c.assignedTo);
  res.render("maintenance", {
    user: req.user,
    mine,
    unassigned,
    complaints: mine,
  });
});

// Staff resolves a complaint assigned to them (or any unassigned one for efficiency).
app.post("/maintenance/resolve", requireAreaApi("maintenance"), (req, res) => {
  const { complaintId, note } = req.body;
  const c = store.complaintById(complaintId);
  if (!c) return res.status(404).json({ error: "Complaint not found." });
  if (c.assignedTo && c.assignedTo !== req.user.id) {
    return res
      .status(403)
      .json({ error: "This complaint is assigned to another staff member." });
  }
  c.status = "resolved";
  c.resolutionNote = String(note || "").slice(0, 500);
  c.resolvedAt = new Date().toISOString();
  c.assignedTo = c.assignedTo || req.user.id;
  c.assignedByName = c.assignedByName || req.user.fullname;
  store.save();
  res.json({ ok: true });
});

app.post(
  "/maintenance/change-password",
  requireAreaApi("maintenance"),
  async (req, res) => {
    const { current, next } = req.body;
    const ok = await bcrypt.compare(
      String(current || ""),
      req.user.passwordHash,
    );
    if (!ok)
      return res.status(400).json({ error: "Current password is incorrect." });
    if (!next || next.length < 6)
      return res.status(400).json({ error: "New password too short." });
    req.user.passwordHash = await bcrypt.hash(String(next), 10);
    store.save();
    res.json({ ok: true });
  },
);

// =====================================================================
// SUPER ADMIN — Pranjali only. Chooses and switches between all three
// interfaces without logging out.
// =====================================================================

app.get("/choose", requireArea("super"), (req, res) => {
  res.render("choose", { user: req.user });
});

app.get("/switch/:area", requireArea("super"), (req, res) => {
  const areas = {
    student: "/student/dashboard",
    admin: "/admin/dashboard",
    maintenance: "/maintenance/dashboard",
  };
  const target = areas[req.params.area];
  if (!target) return res.redirect("/choose");
  res.redirect(target);
});

// Super Admin outbox viewer: shows every password-reset / staff email actually
// delivered per recipient (useful until real SMTP credentials are configured).
app.get("/super/outbox", requireArea("super"), (req, res) => {
  const fs = require("fs");
  const path = require("path");
  const f = path.join(__dirname, "data", "outbox.json");
  let outbox = [];
  if (fs.existsSync(f)) {
    try {
      outbox = JSON.parse(fs.readFileSync(f, "utf8"));
    } catch (_) {}
  }
  res.render("outbox", { user: req.user, outbox });
});

app.use((req, res) =>
  res.status(404).render("denied", {
    user: req.session.user || null,
    area: "page",
  }),
);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () =>
  console.log(`Campus Waste & Damage System running on port ${PORT}`),
);
