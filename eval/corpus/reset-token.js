// Generate a password reset token.
function resetToken() {
  return Math.random().toString(36).slice(2);
}

module.exports = { resetToken };
