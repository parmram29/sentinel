/**
 * ===========================================================================
 *  3.8  HONEYPOTS - paths only an attacker would ever request
 * ===========================================================================
 *
 *  THE IDEA
 *    No legitimate visitor asks for /wp-admin on a React app, or for /.env, or
 *    for /.git/config. Requesting one is not a mistake - it is someone probing
 *    for a known weakness. So these paths return a plausible-looking response
 *    and block the caller immediately. No strikes, no second chance.
 *
 *  THE BUG THIS LIST CAUSED
 *    /api/config is on this list. When a real runtime-config endpoint was
 *    added at that exact path, every legitimate visitor got auto-blocked on
 *    page load. The endpoint was renamed /api/runtime (7.5).
 *
 *    The lesson generalises: whenever you add a defensive list, check that
 *    your own routes are not on it.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a trap. Check first that nothing real serves that path.
 */

export const HONEYPOT_PATHS = new Set([
  // Admin panels
  "/admin", "/admin/", "/admin/login", "/console", "/h2-console",
  // Secrets and configuration
  "/.env", "/.env.local", "/.env.production",
  "/.git/config", "/.git/HEAD",
  "/config", "/config.json", "/config.yml",
  "/passwords.txt", "/secrets.txt", "/backup.sql",
  // WordPress and PHP - never present here, always probed for
  "/wp-admin", "/wp-login.php", "/wp-config.php",
  "/phpmyadmin", "/pma", "/mysql",
  // Plausible-looking API paths
  "/api/keys", "/api/credentials", "/api/tokens", "/api/admin",
  "/api/users", "/api/debug", "/api/config", "/api/env", "/api/secrets",
  "/api/v1/admin", "/api/v2/admin",
  // Framework internals that leak configuration
  "/actuator", "/actuator/env", "/actuator/health",
  "/server-status", "/server-info",
  "/debug", "/trace", "/metrics",
]);
