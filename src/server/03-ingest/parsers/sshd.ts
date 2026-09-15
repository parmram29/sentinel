/**
 * ===========================================================================
 *  3.22  SSHD / auth.log - the line a brute-force attack is made of
 * ===========================================================================
 *
 *  WHY SSH AUTH IS THE FIRST CONTENT PARSER
 *    The syslog parser (3.21) gives us the envelope: when, which host, which
 *    program. It does not know what "Failed password for root from 1.2.3.4"
 *    means. This does. SSH authentication is where an internet-facing box is
 *    attacked most, and a single failed login is nothing while a thousand from
 *    one address in a minute is the whole story - so the field this pulls out
 *    that matters most is the source IP, because correlation across lines is
 *    what turns noise into a detection later.
 *
 *  WHAT IT READS
 *    The lines OpenSSH actually writes to auth.log, in their real wording:
 *      Failed password for root from 203.0.113.7 port 22 ssh2
 *      Failed password for invalid user admin from 203.0.113.7 port 40222 ssh2
 *      Accepted password for deploy from 10.0.0.5 port 54321 ssh2
 *      Accepted publickey for deploy from 10.0.0.5 port 54321 ssh2: RSA SHA256:...
 *      Invalid user admin from 203.0.113.7 port 40222
 *      Connection closed by authenticating user root 203.0.113.7 port 40222 [preauth]
 *      pam_unix(sshd:auth): authentication failure; ... rhost=203.0.113.7 user=root
 *
 *  WHAT IT RETURNS, AND THE ONE RULE
 *    A ParsedContent, or null. null means "this is an sshd line I do not
 *    recognise" - the dispatcher then keeps it as a generic event rather than
 *    inventing an actor or an outcome the line did not state. Guessing an
 *    actor is worse than admitting the line was only partly understood.
 *
 *  EDIT THIS FILE WHEN
 *    - a new OpenSSH message wording needs an actor/outcome (add a branch)
 */
import type { ParsedContent } from "./index.js";

/** authentication severity: a rejected attempt is MEDIUM, a success is INFO. */
const FAILED = 2;
const OK = 4;

export function parseSshd(content: string): ParsedContent | null {
  const c = content.trim();

  // Accepted password | publickey for <user> from <ip> ...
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

  // Failed password for [invalid user] <user> from <ip> ...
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

  // Invalid user <user> from <ip> [port N] - a probe for an account name.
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

  // pam_unix(...): authentication failure; ... rhost=<ip> user=<user>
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

  // Connection closed / Disconnected ... from <ip> [preauth] - a scan that
  // hung up before authenticating. An IP with no user, still worth keeping
  // because it is the same address that shows up in the failures above.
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

  // An sshd line this parser does not model. Let the dispatcher keep it whole.
  return null;
}
