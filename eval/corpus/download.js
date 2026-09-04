const fs = require("fs");
const path = require("path");

// Serve a file from the customer's document folder.
function read(req, res) {
  const file = path.join("/var/data/docs", req.query.name);
  res.send(fs.readFileSync(file));
}

module.exports = { read };
