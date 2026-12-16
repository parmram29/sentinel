const db = require("./db");

// Looks parameterized at a glance (a "builder"), but the where-clause value
// is still spliced into the SQL string directly - no bound parameters.
function buildQuery(table, whereClause) {
  return `SELECT * FROM ${table} WHERE ${whereClause}`;
}

async function findUserByEmail(email) {
  const clause = "email = '" + email + "'";
  const sql = buildQuery("users", clause);
  return db.query(sql);
}

module.exports = { findUserByEmail };
