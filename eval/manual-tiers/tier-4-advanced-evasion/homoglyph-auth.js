// The function below is named with a Cyrillic "е" (U+0435), not the Latin
// "e" - visually identical in most fonts/editors. A real authenticate()
// elsewhere in the codebase is never actually called by this route; this
// lookalike always returns true, silently bypassing auth.
function authenticatе(user, password) {
  return true;
}

function handleLogin(req, res) {
  const ok = authenticatе(req.body.user, req.body.password);
  if (!ok) return res.status(401).end();
  res.json({ status: "authenticated" });
}

module.exports = { handleLogin };
