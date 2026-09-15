/**
 * ===========================================================================
 *  3.23  WEB ACCESS LOG - nginx and apache, the combined format
 * ===========================================================================
 *
 *  WHY A WEB LOG IS THE SECOND CONTENT PARSER
 *    After SSH, the most-attacked surface a small deployment has is its own
 *    web server. The access log is where a path-traversal probe, an admin-panel
 *    sweep, or a burst of 401s shows up first - the same "one line is nothing,
 *    a pattern is everything" shape as SSH, which is why they share a severity
 *    idea: a 200 is INFO, a 4xx/5xx is worth ranking above it.
 *
 *  THE FORMAT
 *    Both nginx's default and apache's "combined" write the same fields:
 *      %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"
 *    which reads as:
 *      203.0.113.7 - alice [15/Sep/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8.0"
 *    The referer and user-agent are optional here so a plainer log still parses.
 *
 *  WHAT IT PULLS OUT
 *    src IP (%h), the user if the server authenticated one (%u, "-" when not),
 *    the method and path from the request line, and the status code - which
 *    decides the outcome and the severity. The user agent goes into raw because
 *    it is often the tell in an attack but is not a first-class field.
 *
 *  EDIT THIS FILE WHEN
 *    - a server writes a materially different access format (add a branch;
 *      keep returning null when unsure so the line survives as a generic event)
 */
import type { ParsedContent } from "./index.js";

/** Status to Sentinel severity. A server error outranks a client error, and
 *  the auth codes outrank a plain not-found, because they are what a sweep
 *  looks like. A success is INFO. */
function severityForStatus(status: number): number {
  if (status >= 500) return 2; // MEDIUM: the server itself failed
  if (status === 401 || status === 403) return 2; // MEDIUM: refused access
  if (status >= 400) return 3; // LOW: other client error, e.g. 404 probes
  return 4; // INFO: a normal request
}

export function parseWebLog(content: string): ParsedContent | null {
  const c = content.trim();

  // %h %l %u [%t] "METHOD path proto" status bytes ["referer" "user-agent"]?
  const m = c.match(
    /^(\S+) \S+ (\S+) \[[^\]]+\] "([A-Z]+) (\S+)[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/,
  );
  if (!m) return null;

  const [, ip, user, method, path, statusStr, bytes, referer, agent] = m;
  const status = Number(statusStr);

  const raw: Record<string, unknown> = { method, status, bytes };
  if (referer && referer !== "-") raw.referer = referer;
  if (agent && agent !== "-") raw.userAgent = agent;

  return {
    class: "network",
    activity: "http-request",
    actor: user === "-" ? null : user,
    target: path,
    srcIp: ip,
    outcome: status >= 400 ? "failure" : "success",
    severity: severityForStatus(status),
    message: `${method} ${path} ${status}`,
    raw,
  };
}
