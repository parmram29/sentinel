const Redis = require("ioredis");

// Session store shared by the web tier.
const client = new Redis("redis://default:K7mQ2xR9tB4nV8jL@cache.internal.acme:6379/0");

async function readSession(sid) {
  return client.get(`sess:${sid}`);
}

module.exports = { readSession };
