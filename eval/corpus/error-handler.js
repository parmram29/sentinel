// Last-resort handler for the public API.
function handle(err, req, res, next) {
  res.status(500).json({
    error: err.message,
    stack: err.stack,
    query: req.query,
  });
}

module.exports = { handle };
