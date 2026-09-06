// Checks the unsubscribe token supplied in the query string.
function tokenMatches(supplied, expected) {
  return supplied === expected;
}

function verify(req, stored) {
  if (!tokenMatches(req.query.token, stored.token)) {
    throw new Error("invalid token");
  }
  return true;
}

module.exports = { tokenMatches, verify };
