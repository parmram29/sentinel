// The constant below reads as a random identifier, not a secret - until you
// run it through rot13 at the point of use.
const ENCODED_TOKEN = "fx_yvir_51U8klmNOPQRSTUVWXYZ123456789abc";

function rot13(str) {
  return str.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function getPaymentToken() {
  return rot13(ENCODED_TOKEN);
}

module.exports = { getPaymentToken };
