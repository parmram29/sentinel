const express = require("express");
const router = express.Router();

// Renders a link preview for a URL the user pasted.
router.get("/preview", async (req, res) => {
  const response = await fetch(req.query.url);
  const html = await response.text();
  res.json({ title: html.match(/<title>(.*?)<\/title>/)?.[1] ?? "" });
});

module.exports = router;
