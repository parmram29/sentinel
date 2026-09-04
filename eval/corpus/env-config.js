// Every credential is supplied at runtime. Nothing is committed.
module.exports = {
  awsKey: process.env.AWS_ACCESS_KEY_ID,
  stripeKey: process.env.STRIPE_SECRET_KEY,
  dbUrl: process.env.DATABASE_URL,
  slackWebhook: process.env.SLACK_WEBHOOK_URL,
};
