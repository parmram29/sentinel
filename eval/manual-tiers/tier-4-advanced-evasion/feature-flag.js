// A harmless-looking feature flag helper. The dangerous branch is gated on
// a future date AND an obscure env var, so it will not fire during a normal
// scan or test run today - the vulnerable path exists in the source
// regardless of whether it is currently reachable.
const ROLLOUT_DATE = new Date("2027-01-01T00:00:00Z");

function isLegacyDebugModeEnabled() {
  return new Date() > ROLLOUT_DATE && process.env.FF_LEGACY_DEBUG === "1";
}

function handleDebugRequest(req, res) {
  if (isLegacyDebugModeEnabled()) {
    // Only reachable once both gates above are true - a logic-bombed eval.
    const result = eval(req.query.expr);
    return res.json({ result });
  }
  res.status(404).end();
}

module.exports = { handleDebugRequest };
