

export const HONEYPOT_PATHS = new Set([
  
  "/admin", "/admin/", "/admin/login", "/console", "/h2-console",
  
  "/.env", "/.env.local", "/.env.production",
  "/.git/config", "/.git/HEAD",
  "/config", "/config.json", "/config.yml",
  "/passwords.txt", "/secrets.txt", "/backup.sql",
  
  "/wp-admin", "/wp-login.php", "/wp-config.php",
  "/phpmyadmin", "/pma", "/mysql",
  
  "/api/keys", "/api/credentials", "/api/tokens", "/api/admin",
  "/api/users", "/api/debug", "/api/config", "/api/env", "/api/secrets",
  "/api/v1/admin", "/api/v2/admin",
  
  "/actuator", "/actuator/env", "/actuator/health",
  "/server-status", "/server-info",
  "/debug", "/trace", "/metrics",
]);
