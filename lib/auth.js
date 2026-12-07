// Role-based access control middleware. Enforced on the backend for every route.
const store = require("./store");

// Exact authorized emails — never a domain check.
const AUTHORIZED_EMAILS = {
  admin: "kalathooru.mech@side-edu.in",
  super: "pranjali.24ad028@sode-edu.in",
};

function canAccess(role, area) {
  const user = { role };
  if (area === "student")
    return user.role === "student" || user.role === "super";
  if (area === "admin") return user.role === "admin" || user.role === "super";
  if (area === "maintenance")
    return user.role === "maintenance" || user.role === "super";
  if (area === "super") return user.role === "super";
  return false;
}

function requireArea(area) {
  return (req, res, next) => {
    const user = req.session.user;
    if (!user || !store.findUserById(user.id)) {
      return res.redirect("/login");
    }
    // Re-check DB role every request — users can never change their own role.
    const fresh = store.findUserById(user.id);
    if (!fresh.active) {
      req.session.destroy(() =>
        res.redirect(
          "/login?msg=" +
            encodeURIComponent("Account deactivated. Contact the Admin."),
        ),
      );
      return;
    }
    req.user = fresh;
    req.session.user = {
      id: fresh.id,
      fullname: fresh.fullname,
      email: fresh.email,
      role: fresh.role,
    };
    if (!canAccess(fresh.role, area)) {
      return res.status(403).render("denied", { user: fresh, area });
    }
    next();
  };
}

// API guard: returns JSON 401/403 instead of redirects.
function requireAreaApi(area) {
  return (req, res, next) => {
    const user = req.session.user;
    if (!user) return res.status(401).json({ error: "Not authenticated" });
    const fresh = store.findUserById(user.id);
    if (!fresh || !fresh.active)
      return res.status(401).json({ error: "Account unavailable" });
    req.user = fresh;
    if (!canAccess(fresh.role, area))
      return res.status(403).json({ error: "Access denied for your role" });
    next();
  };
}

function loginTarget(role) {
  if (role === "admin") return "/admin/dashboard";
  if (role === "maintenance") return "/maintenance/dashboard";
  if (role === "super") return "/choose";
  return "/student/dashboard";
}

module.exports = {
  requireArea,
  requireAreaApi,
  canAccess,
  loginTarget,
  AUTHORIZED_EMAILS,
};
