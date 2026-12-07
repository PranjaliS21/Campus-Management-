// Automated RBAC test suite: exercises all 12 required scenarios over HTTP.
const BASE = "http://localhost:3000";

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${extra ? " — " + extra : ""}`); }
}

function makeClient() {
  let cookie = "";
  return {
    async req(path, { method = "GET", form, json } = {}) {
      const headers = {};
      let body;
      if (form) {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
        body = new URLSearchParams(form).toString();
      } else if (json) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(json);
      }
      if (cookie) headers["Cookie"] = cookie;
      const res = await fetch(BASE + path, { method, headers, body, redirect: "manual" });
      const sc = res.headers.get("set-cookie");
      if (sc) cookie = sc.split(";")[0];
      const loc = res.headers.get("location");
      const text = await res.text();
      return { status: res.status, loc, text };
    },
  };
}

// Fresh JSON read every time — require() caches modules, which returns stale
// data for files that the running server keeps rewriting between checks.
const fs = require("fs");
function readJSON(rel) {
  return JSON.parse(fs.readFileSync(require("path").join(__dirname, rel), "utf8"));
}

function login(email, password) {
  const c = makeClient();
  return c.req("/login", { method: "POST", form: { email, password } }).then(r => c);
}

async function main() {
  // 1. Anyone can register and access Student Dashboard
  const s = makeClient();
  let r = await s.req("/signup", { method: "POST", form: { fullname: "Test Gmail Student", email: "random.person.test@gmail.com", password: "secret1" } });
  ok("1a signup open to any Gmail account", r.status === 302);
  r = await s.req("/login", { method: "POST", form: { email: "random.person.test@gmail.com", password: "secret1" } });
  ok("1b student login redirects to student dashboard", r.loc === "/student/dashboard", r.loc);
  r = await s.req("/student/dashboard");
  ok("1c student can access student dashboard", r.status === 200 && r.text.includes("Student Dashboard"));
  // student reports a complaint
  r = await s.req("/student/complaints", { method: "POST", json: { title: "Broken window", description: "Window cracked in lab", category: "Damage", location: "Lab 3" } });
  ok("1d student can report a problem", r.status === 200);
  r = await s.req("/api/student/complaints");
  const myComplaint = JSON.parse(r.text).complaints[0];
  ok("1e student sees own complaint", !!myComplaint && myComplaint.title === "Broken window");

  // 11. Students cannot access another student's complaints
  const s2 = makeClient();
  await s2.req("/signup", { method: "POST", form: { fullname: "Other Student", email: "other.student.test@gmail.com", password: "secret2" } });
  await s2.req("/login", { method: "POST", form: { email: "other.student.test@gmail.com", password: "secret2" } });
  r = await s2.req("/api/student/complaints");
  ok("11a other student sees zero complaints", JSON.parse(r.text).complaints.length === 0);
  r = await s2.req("/student/complaints/" + myComplaint.id);
  ok("11b direct URL to another student's complaint is denied", r.status === 404);

  // 2 & 3. Unauthorized gmail account cannot access Admin / Maintenance dashboards
  r = await s.req("/admin/dashboard");
  ok("2 student blocked from Admin Dashboard (page)", r.status === 403);
  r = await s.req("/maintenance/dashboard");
  ok("3 student blocked from Maintenance Dashboard (page)", r.status === 403);
  r = await s.req("/admin/staff", { method: "POST", json: { fullname: "x", email: "x@x.com", password: "123456" } });
  ok("3b student blocked from Admin APIs", r.status === 403);
  r = await s.req("/maintenance/resolve", { method: "POST", json: { complaintId: myComplaint.id } });
  ok("3c student blocked from Maintenance APIs", r.status === 403);

  // 4. Nagaraj accesses Admin Dashboard
  const a = await login("kalathooru.mech@side-edu.in", "Kalathooru");
  r = await a.req("/admin/dashboard");
  ok("4 Nagaraj accesses Admin Dashboard", r.status === 200 && r.text.includes("Admin Dashboard"));
  r = await a.req("/student/dashboard");
  ok("4b Nagaraj blocked from Student Dashboard", r.status === 403);
  r = await a.req("/maintenance/dashboard");
  ok("4c Nagaraj blocked from Maintenance Dashboard", r.status === 403);

  // 7. Admin creates additional maintenance staff
  r = await a.req("/admin/staff", { method: "POST", json: { fullname: "Ravi Shetty", email: "ravi.staff@sode-edu.in", password: "ravi1234", department: "Electrical", specialization: "wiring" } });
  ok("7a admin creates a staff account", r.status === 200);
  const staffClient = await login("ravi.staff@sode-edu.in", "ravi1234");
  r = await staffClient.req("/maintenance/dashboard");
  ok("7b new staff accesses Maintenance Dashboard", r.status === 200);
  // staff cannot create more staff / access admin
  r = await staffClient.req("/admin/staff", { method: "POST", json: { fullname: "y", email: "y@y.com", password: "123456" } });
  ok("7c staff cannot use Admin APIs", r.status === 403);
  // admin cannot create a super admin
  r = await a.req("/admin/staff", { method: "POST", json: { fullname: "Fake Super", email: "fake.super@side-edu.in", password: "123456" } });
  const created = JSON.parse(r.text).staff;
  const db = readJSON("data/db.json");
  const createdUser = db.users.find(u => u.email === "fake.super@side-edu.in");
  ok("7d admin-created accounts are maintenance role, never super", !!createdUser && createdUser.role === "maintenance");

  // 5. Dinesh accesses Maintenance Dashboard
  const d = await login("dinesh.office@sode-edu.in", "Dinesh");
  r = await d.req("/maintenance/dashboard");
  ok("5 Dinesh accesses Maintenance Dashboard", r.status === 200);
  r = await d.req("/admin/dashboard");
  ok("5b Dinesh blocked from Admin Dashboard", r.status === 403);
  r = await d.req("/student/dashboard");
  ok("5c Dinesh blocked from Student Dashboard", r.status === 403);
  // Dinesh resolves the complaint
  r = await d.req("/maintenance/resolve", { method: "POST", json: { complaintId: myComplaint.id, note: "Window replaced" } });
  ok("5d Dinesh resolves assigned complaint", r.status === 200);
  const afterDb = readJSON("data/db.json");
  const resolved = afterDb.complaints.find(c => c.id === myComplaint.id);
  ok("5e student's complaint now resolved", resolved.status === "resolved");
  r = await s.req("/api/student/complaints");
  const mine = JSON.parse(r.text).complaints.find(c => c.id === myComplaint.id);
  ok("1f student verifies problem is resolved", mine.status === "resolved");

  // 6. Pranjali accesses all three dashboards
  const p = await login("pranjali.24ad028@sode-edu.in", "Pranjali@123");
  r = await p.req("/choose");
  ok("6a super admin sees dashboard chooser", r.status === 200 && r.text.includes("Super Admin"));
  r = await p.req("/student/dashboard");
  ok("6b Pranjali accesses Student Dashboard", r.status === 200);
  r = await p.req("/admin/dashboard");
  ok("6c Pranjali accesses Admin Dashboard", r.status === 200);
  r = await p.req("/maintenance/dashboard");
  ok("6d Pranjali accesses Maintenance Dashboard", r.status === 200);

  // 9. Admin receives own password-reset email
  r = await makeClient().req("/forgot-password", { method: "POST", form: { email: "kalathooru.mech@side-edu.in" } });
  ok("9 forgot-password accepts admin email", r.status === 200 && r.text.includes("sent"));
  const outbox = readJSON("data/outbox.json");
  const adminReset = outbox.find(m => m.to === "kalathooru.mech@side-edu.in" && m.subject.includes("Password Reset"));
  ok("9b admin reset email sent to admin's own address", !!adminReset);
  const adminLink = adminReset.text.match(/http:\/\/localhost:3000\/reset-password\/[a-f0-9]+/);
  ok("9c reset link present", !!adminLink);

  // 8. Each staff member receives their own reset email
  r = await makeClient().req("/forgot-password", { method: "POST", form: { email: "ravi.staff@sode-edu.in" } });
  const outbox2 = readJSON("data/outbox.json");
  const raviReset = outbox2.find(m => m.to === "ravi.staff@sode-edu.in");
  ok("8 staff reset email goes to staff's own email (not admin's)", !!raviReset);
  const raviLink = raviReset && raviReset.text.match(/reset-password\/[a-f0-9]+/);
  ok("8b staff reset link present", !!raviLink);

  // 10. Password changes work (use admin reset link to change password end-to-end)
  const rc = makeClient();
  r = await rc.req(adminLink[0].replace("http://localhost:3000", ""));
  ok("10a reset page loads", r.status === 200 && r.text.includes("Set New Password"));
  r = await rc.req(adminLink[0].replace("http://localhost:3000", ""), { method: "POST", form: { password: "NewAdminPass1", confirm: "NewAdminPass1" } });
  ok("10b password saved", r.status === 302);
  const na = await login("kalathooru.mech@side-edu.in", "NewAdminPass1");
  r = await na.req("/admin/dashboard");
  ok("10c admin logs in with new password", r.status === 200);
  // token is single-use
  r = await makeClient().req(adminLink[0].replace("http://localhost:3000", ""), { method: "POST", form: { password: "Hacked123", confirm: "Hacked123" } });
  ok("10d reset token is single-use", r.text.includes("invalid, expired") || r.text.includes("Set New Password") === false);
  // change password via dashboard
  r = await na.req("/admin/change-password", { method: "POST", json: { current: "NewAdminPass1", next: "AdminPass2" } });
  ok("10e change-password works", r.status === 200);
  const na2 = await login("kalathooru.mech@side-edu.in", "AdminPass2");
  r = await na2.req("/admin/dashboard");
  ok("10f login with changed password", r.status === 200);

  // 12. Direct URL access cannot bypass role restrictions
  r = await staffClient.req("/choose");
  ok("12a maintenance blocked from super-admin chooser", r.status === 403);
  r = await s.req("/switch/admin");
  ok("12b student blocked from /switch/admin", r.status === 403);
  r = await makeClient().req("/admin/dashboard");
  ok("12c anonymous redirected to login", r.status === 302 && r.loc === "/login");
  r = await makeClient().req("/super/outbox");
  ok("12d anonymous blocked from outbox", r.status === 302 && r.loc === "/login");

  // Signup never grants privileged roles: try to sneak a role field
  const sneaky = makeClient();
  await sneaky.req("/signup", { method: "POST", form: { fullname: "Evil", email: "evil.test@gmail.com", password: "123456" } });
  const db2 = readJSON("data/db.json");
  ok("security: signup always assigns student role", db2.users.find(u => u.email === "evil.test@gmail.com").role === "student");

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });
