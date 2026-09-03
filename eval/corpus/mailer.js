const sgMail = require("@sendgrid/mail");

// Transactional email for password resets and receipts.
sgMail.setApiKey("__SENDGRID_KEY__");

async function sendReceipt(to, orderId) {
  return sgMail.send({
    to,
    from: "receipts@acme.com",
    subject: `Your order ${orderId}`,
    text: "Thanks for your order.",
  });
}

module.exports = { sendReceipt };
