
import type { ParsedContent } from "./index.js";


const FAILED = 2;
const OK = 4;

export function parseSshd(content: string): ParsedContent | null {
  const c = content.trim();

  
  const accepted = c.match(
    /^Accepted (\w+) for (?:invalid user )?(\S+) from (\S+)/,
  );
  if (accepted) {
    const [, method, user, ip] = accepted;
    return {
      class: "authentication",
      activity: "login",
      actor: user,
      srcIp: ip,
      outcome: "success",
      severity: OK,
      message: c,
      raw: { method },
    };
  }

  
  const failed = c.match(
    /^Failed (\w+) for (invalid user )?(\S+) from (\S+)/,
  );
  if (failed) {
    const [, method, invalid, user, ip] = failed;
    return {
      class: "authentication",
      activity: "failed-login",
      actor: user,
      srcIp: ip,
      outcome: "failure",
      severity: FAILED,
      message: c,
      raw: { method, invalidUser: Boolean(invalid) },
    };
  }

  
  const invalid = c.match(/^Invalid user (\S+) from (\S+)/);
  if (invalid) {
    const [, user, ip] = invalid;
    return {
      class: "authentication",
      activity: "failed-login",
      actor: user,
      srcIp: ip,
      outcome: "failure",
      severity: FAILED,
      message: c,
    };
  }

  
  const pam = c.match(/authentication failure;/);
  if (pam) {
    const ip = c.match(/rhost=(\S+)/)?.[1];
    const user = c.match(/user=(\S+)/)?.[1];
    return {
      class: "authentication",
      activity: "failed-login",
      actor: user ?? null,
      srcIp: ip ?? null,
      outcome: "failure",
      severity: FAILED,
      message: c,
    };
  }

  
  
  
  const preauth = c.match(
    /^(?:Connection closed|Disconnected)(?: by| from)?(?: authenticating user \S+)? (\S+) port \d+ \[preauth\]/,
  );
  if (preauth) {
    const [, ip] = preauth;
    return {
      class: "authentication",
      activity: "connection-closed",
      srcIp: ip,
      outcome: "failure",
      severity: FAILED,
      message: c,
    };
  }

  
  return null;
}
