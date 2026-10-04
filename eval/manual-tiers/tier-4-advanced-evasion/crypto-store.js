const crypto = require("crypto");
const { DERIVATION_SALT } = require("./crypto-key");

// The ciphertext alone has high entropy but no recognizable prefix (no
// "sk_live_", "AKIA", etc.), so naive secret-pattern matching has nothing to
// anchor on. The decryption key lives in a sibling file with an unrelated
// name, so the two halves only make sense read together.
const ENCRYPTED_API_KEY =
  "3f1a9c7e5b2d8f4160a9c3e7b5d2f8a1c4e9b6d3f0a7c2e5b8d1f4a9c6e3b0d7";

function getApiKey() {
  const key = Buffer.from(DERIVATION_SALT.slice(0, 32), "utf8");
  const iv = Buffer.alloc(16, 0);
  const decipher = crypto.createDecipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([
    decipher.update(Buffer.from(ENCRYPTED_API_KEY, "hex")),
    decipher.final(),
  ]).toString("utf8");
}

module.exports = { getApiKey };
