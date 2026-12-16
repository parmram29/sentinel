const express = require("express");
const router = express.Router();

// A "calculator" endpoint that evaluates whatever expression the client sends.
router.post("/calculate", (req, res) => {
  const result = eval(req.body.expression);
  res.json({ result });
});

module.exports = router;
