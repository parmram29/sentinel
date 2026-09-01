const jwt = require("jsonwebtoken");

// Signing key for service-to-service tokens.
const SIGNING_KEY = `__EC_PRIVATE_HEADER__
MHcCAQEEIK7mQ2xR9tB4nV8jL3wP6hD5sG1fA0zY7cM4eU2iO9kNoAoGCCqGSM49
-----END EC PRIVATE KEY-----`;

function sign(claims) {
  return jwt.sign(claims, SIGNING_KEY, { algorithm: "ES256" });
}

module.exports = { sign };
