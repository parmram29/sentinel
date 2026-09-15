/**
 * Syslog envelope and content parsers (3.21 to 3.24).
 *
 * WHY THESE ARE PURE-FUNCTION TESTS
 *   The receiver (3.25) is a thin socket wrapper around lineToEvent; all the
 *   judgement - which field is the actor, when a line is a failed login, what
 *   survives an unrecognised format - lives in these pure functions, so this
 *   is where the coverage belongs. The socket itself is exercised by hand.
 *
 * THE RULE THAT MATTERS MOST
 *   Nothing a shipper sends is dropped. A line no parser understands still
 *   becomes an event carrying the raw text, so the last describe block - the
 *   fallbacks - is the point of the file, not an afterthought.
 */
import { describe, expect, it } from "vitest";
import { parseSyslog, severityFromSyslog } from "../03-ingest/parsers/syslog.js";
import { parseSshd } from "../03-ingest/parsers/sshd.js";
import { parseWebLog } from "../03-ingest/parsers/weblog.js";
import { lineToEvent } from "../03-ingest/parsers/index.js";
import { validateEvent } from "../03-ingest/event.js";

describe("3.21 syslog envelope", () => {
  it("maps the syslog severity scale onto Sentinel's", () => {
    expect(severityFromSyslog(0)).toBe(0); // emerg
    expect(severityFromSyslog(2)).toBe(0); // crit
    expect(severityFromSyslog(3)).toBe(1); // err
    expect(severityFromSyslog(4)).toBe(2); // warning
    expect(severityFromSyslog(5)).toBe(3); // notice
    expect(severityFromSyslog(6)).toBe(4); // info
    expect(severityFromSyslog(7)).toBe(4); // debug
  });

  it("reads an RFC 5424 line with a real timestamp", () => {
    const env = parseSyslog(
      "<34>1 2026-09-15T10:00:00Z web-01 sshd 1234 - - a message",
    );
    expect(env.host).toBe("web-01");
    expect(env.tag).toBe("sshd");
    expect(env.content).toBe("a message");
    // PRI 34 = facility 4, severity 2 (crit) -> Sentinel CRITICAL 0
    expect(env.severity).toBe(0);
    expect(env.occurredAt).toBe("2026-09-15T10:00:00.000Z");
  });

  it("reads an RFC 3164 BSD line and pulls out host and tag", () => {
    const env = parseSyslog(
      "<38>Sep 15 10:00:00 web-01 sshd[1234]: Failed password for root from 203.0.113.7",
    );
    expect(env.host).toBe("web-01");
    expect(env.tag).toBe("sshd");
    expect(env.content).toBe("Failed password for root from 203.0.113.7");
    // PRI 38 = severity 6 (info) -> INFO 4
    expect(env.severity).toBe(4);
  });

  it("replaces a future-looking 3164 time with receipt time, not a rejection", () => {
    // A 3164 stamp carries no timezone. A sender ahead of us, or a skewed
    // clock, makes a recent log parse as the future - which the validator
    // would drop. The parser must instead fall back to now. Build a stamp two
    // hours ahead to force the case.
    const d = new Date(Date.now() + 2 * 3600_000);
    const mon = d.toLocaleString("en-US", { month: "short" });
    const day = String(d.getDate()).padStart(2, "0");
    const time = d.toTimeString().slice(0, 8);
    const env = parseSyslog(`<38>${mon} ${day} ${time} web-01 sshd: hi`);
    // Not in the future: it was clamped to (about) now.
    expect(Date.parse(env.occurredAt)).toBeLessThanOrEqual(Date.now() + 1000);
  });

  it("keeps an unrecognised line whole instead of dropping it", () => {
    const env = parseSyslog("this is not syslog at all");
    expect(env.host).toBeNull();
    expect(env.tag).toBeNull();
    expect(env.content).toBe("this is not syslog at all");
    expect(env.severity).toBe(4);
  });
});

describe("3.22 sshd / auth.log", () => {
  it("reads a failed password as a failed login with actor and source IP", () => {
    const p = parseSshd("Failed password for root from 203.0.113.7 port 22 ssh2");
    expect(p?.class).toBe("authentication");
    expect(p?.activity).toBe("failed-login");
    expect(p?.actor).toBe("root");
    expect(p?.srcIp).toBe("203.0.113.7");
    expect(p?.outcome).toBe("failure");
  });

  it("marks an invalid-user attempt and records it as such", () => {
    const p = parseSshd(
      "Failed password for invalid user admin from 203.0.113.7 port 40222 ssh2",
    );
    expect(p?.actor).toBe("admin");
    expect(p?.raw?.invalidUser).toBe(true);
  });

  it("reads an accepted login as a success at INFO", () => {
    const p = parseSshd("Accepted publickey for deploy from 10.0.0.5 port 54321 ssh2");
    expect(p?.activity).toBe("login");
    expect(p?.outcome).toBe("success");
    expect(p?.actor).toBe("deploy");
    expect(p?.severity).toBe(4);
  });

  it("pulls the IP and user out of a PAM failure line", () => {
    const p = parseSshd(
      "pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=203.0.113.7 user=root",
    );
    expect(p?.outcome).toBe("failure");
    expect(p?.srcIp).toBe("203.0.113.7");
    expect(p?.actor).toBe("root");
  });

  it("returns null for an sshd line it does not model", () => {
    expect(parseSshd("Server listening on 0.0.0.0 port 22.")).toBeNull();
  });
});

describe("3.23 web access log", () => {
  it("reads a combined-format line into a network request", () => {
    const p = parseWebLog(
      '203.0.113.7 - - [15/Sep/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8.0"',
    );
    expect(p?.class).toBe("network");
    expect(p?.srcIp).toBe("203.0.113.7");
    expect(p?.target).toBe("/admin");
    expect(p?.outcome).toBe("failure");
    // 401 is a refused access, ranked MEDIUM
    expect(p?.severity).toBe(2);
    expect(p?.raw?.userAgent).toBe("curl/8.0");
  });

  it("reads an authenticated user when the server logged one", () => {
    const p = parseWebLog(
      '10.0.0.5 - alice [15/Sep/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 100',
    );
    expect(p?.actor).toBe("alice");
    expect(p?.outcome).toBe("success");
    expect(p?.severity).toBe(4);
  });

  it("returns null for a line that is not an access log", () => {
    expect(parseWebLog("just some text")).toBeNull();
  });
});

// An RFC 3164 stamp ("Mmm dd hh:mm:ss") a few minutes in the past, built at
// load: 3164 carries no timezone, so Date.parse reads it as local time, and a
// fixed hh:mm:ss ahead of the runner's clock would be correctly rejected as a
// future timestamp. Relative-to-now is the honest fixture, same as event.test.
function recent3164(): string {
  const d = new Date(Date.now() - 5 * 60_000);
  const mon = d.toLocaleString("en-US", { month: "short" });
  const day = String(d.getDate()).padStart(2, "0");
  const time = d.toTimeString().slice(0, 8);
  return `${mon} ${day} ${time}`;
}

describe("3.24 dispatcher: a raw line to a canonical event", () => {
  it("composes envelope and content into an event that validates", () => {
    const ev = lineToEvent(
      `<38>${recent3164()} web-01 sshd[1234]: Failed password for root from 203.0.113.7 port 22 ssh2`,
      "shipper-1",
    );
    // The envelope named the host, so it wins over the shipper label.
    expect(ev.sourceName).toBe("web-01");
    expect(ev.sourceType).toBe("linux-auth");
    expect(ev.class).toBe("authentication");
    expect(ev.srcIp).toBe("203.0.113.7");
    // and the whole thing passes the same validator the HTTP endpoint uses
    const v = validateEvent(ev);
    expect(v.ok).toBe(true);
  });

  it("routes a bare access-log line through the web parser by hint", () => {
    const ev = lineToEvent(
      '203.0.113.7 - - [15/Sep/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 404 5',
      "edge-01",
      "nginx",
    );
    expect(ev.class).toBe("network");
    expect(ev.target).toBe("/admin");
    // no host in a bare access line, so the shipper label is used
    expect(ev.sourceName).toBe("edge-01");
    expect(validateEvent(ev).ok).toBe(true);
  });

  it("keeps an unrecognised line as a generic application event", () => {
    const ev = lineToEvent("something entirely unstructured", "box-9");
    expect(ev.class).toBe("application");
    expect(ev.activity).toBe("log");
    expect(ev.message).toBe("something entirely unstructured");
    expect(ev.sourceName).toBe("box-9");
    // even the fallback must satisfy the validator, or the receiver would
    // silently drop lines it promised to keep
    expect(validateEvent(ev).ok).toBe(true);
  });

  it("lets a specific content severity override the envelope severity", () => {
    // envelope PRI says info (4), but a 500 is MEDIUM (2): the content wins
    const ev = lineToEvent(
      '10.0.0.5 - - [15/Sep/2026:10:00:00 +0000] "GET / HTTP/1.1" 500 0',
      "edge-01",
      "nginx",
    );
    expect(ev.severity).toBe(2);
  });
});
