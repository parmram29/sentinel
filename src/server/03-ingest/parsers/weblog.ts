
import type { ParsedContent } from "./index.js";


function severityForStatus(status: number): number {
  if (status >= 500) return 2; 
  if (status === 401 || status === 403) return 2; 
  if (status >= 400) return 3; 
  return 4; 
}

export function parseWebLog(content: string): ParsedContent | null {
  const c = content.trim();

  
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
