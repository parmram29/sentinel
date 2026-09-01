const express = require("express");
const router = express.Router();

// Sends the user back where they came from after signing in.
router.get("/after-login", (req, res) => {
  res.redirect(req.query.next);
});

module.exports = router;
