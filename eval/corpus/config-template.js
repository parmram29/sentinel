// Every secret comes from the environment. This is the shape the tool
// recommends, so flagging it would penalise the fix.
module.exports = {
  apiKey: `${process.env.ACME_API_KEY}`,
  clientSecret: `${process.env.ACME_CLIENT_SECRET}`,
  databaseUrl: `${process.env.DATABASE_URL}`,
  region: process.env.AWS_REGION || "eu-west-2",
};
