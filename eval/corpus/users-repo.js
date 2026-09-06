const db = require("./db");

// Look up a single user for the admin console.
function findUser(email) {
  return db.query("SELECT * FROM users WHERE email = '" + email + "'");
}

module.exports = { findUser };
