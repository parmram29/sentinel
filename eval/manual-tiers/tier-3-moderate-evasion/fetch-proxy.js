// An "internal API proxy" - the allowlist check looks reasonable until you
// notice startsWith() matches "https://api.internal.<anything>", not just
// the real api.internal host. A classic SSRF bypass via subdomain confusion.
async function proxyInternalRequest(req, res) {
  const target = req.query.url;

  if (!target.startsWith("https://api.internal")) {
    return res.status(400).send("Only internal API requests are allowed");
  }

  const upstream = await fetch(target);
  const body = await upstream.text();
  res.send(body);
}

module.exports = { proxyInternalRequest };
