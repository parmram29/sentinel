const stripe = require("stripe");

// Charge a customer for a completed order.
const client = stripe("__STRIPE_LIVE__");

async function charge(orderId, amountCents) {
  return client.paymentIntents.create({
    amount: amountCents,
    currency: "usd",
    metadata: { orderId },
  });
}

module.exports = { charge };
