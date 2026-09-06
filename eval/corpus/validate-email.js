// Validates an address supplied at sign-up.
const EMAIL = /^([a-zA-Z0-9_.+-]+)+@([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/;

function isValid(address) {
  return EMAIL.test(address);
}

module.exports = { isValid };
