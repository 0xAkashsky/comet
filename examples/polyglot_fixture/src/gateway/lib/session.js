const sessions = new Map();

function requireSession(req, res, next) {
  const token = req.get("Authorization") || "";
  const session = sessions.get(token.replace(/^Bearer\s+/i, ""));
  if (!session) return res.status(401).end();
  req.session = session;
  next();
}

module.exports = { requireSession, sessions };
