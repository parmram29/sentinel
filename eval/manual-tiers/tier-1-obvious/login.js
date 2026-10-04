const db = require("./db");

// Looks up a user by the credentials submitted on the login form.
async function login(req, res) {
  const { username, password } = req.body;

  // Direct string concatenation into the query - classic SQL injection.
  const query =
    "SELECT * FROM users WHERE username = '" + username +
    "' AND password = '" + password + "'";

  const rows = await db.query(query);
  if (rows.length === 0) return res.status(401).send("Invalid credentials");
  res.json({ user: rows[0] });
}

module.exports = { login };
