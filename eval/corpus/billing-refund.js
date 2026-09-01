const Stripe = require("stripe");

// Restricted key: refunds only, but still moves real money.
const stripe = new Stripe("__STRIPE_RESTRICTED__");

async function refund(chargeId, amountCents) {
  return stripe.refunds.create({ charge: chargeId, amount: amountCents });
}

module.exports = { refund };
