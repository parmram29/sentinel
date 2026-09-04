// The variable is named for a secret and holds none. The name alone must
// not be enough to fire.
const password = process.env.DB_PASSWORD;
const apiKey = process.env.ACME_API_KEY;
const clientSecret = process.env.ACME_CLIENT_SECRET;

if (!password) throw new Error("DB_PASSWORD is not set");

module.exports = { password, apiKey, clientSecret };
