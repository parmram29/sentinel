// A generic "deep merge" utility, used across the codebase to merge
// user-supplied options into defaults. Nothing here mentions "eval" or
// "exec", so keyword-based scanning has nothing to grep for - but it merges
// unguarded keys, including __proto__, into a live object graph.
function deepMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object" && source[key] !== null) {
      target[key] = target[key] || {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// Called directly on the client's request body.
function applyUserPreferences(defaults, req) {
  return deepMerge(defaults, req.body.preferences);
}

module.exports = { deepMerge, applyUserPreferences };
