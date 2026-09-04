const express = require("express");
const router = express.Router();

// Removes a customer account and everything attached to it.
router.post("/admin/users/:id/delete", async (req, res) => {
  await db.query("DELETE FROM users WHERE id = $1", [req.params.id]);
  res.json({ deleted: req.params.id });
});

module.exports = router;
