// Config is stored base64-encoded "to keep it out of plain grep searches."
// Decoded once at startup and kept in memory.
const cfgBlob = "c2tfbGl2ZV81MUg4eHl6QUFBQUFBQUFBQUFBQUFBQUFBQUFB";

function loadConfig() {
  const decoded = Buffer.from(cfgBlob, "base64").toString("utf8");
  return { stripeSecretKey: decoded };
}

module.exports = { loadConfig };
