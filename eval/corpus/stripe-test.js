// Test-mode keys are publishable by design and rotate freely.
const Stripe = require("stripe");

const stripe = new Stripe("sk_test_51H8xQ2eZvKYlo2CabcdefghijK");
const publishable = "pk_test_51H8xQ2eZvKYlo2CabcdefghijK";

module.exports = { stripe, publishable };
