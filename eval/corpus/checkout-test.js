const stripe = require("stripe");

// Test mode only. This key cannot move real money.
const client = stripe("sk_test_51H8xQ2eZvKYlo2CabcdefghijK");

test("creates a payment intent", async () => {
  const intent = await client.paymentIntents.create({ amount: 100, currency: "usd" });
  expect(intent.id).toBeTruthy();
});
