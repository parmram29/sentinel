/**
 * Detection over events (3.26).
 *
 * WHY THE CORE IS TESTED WITHOUT A DATABASE
 *   The correlation logic - does five failures in a window mean brute force,
 *   does four not, does one address's failures never merge with another's - is
 *   pure. It is tested against events written down here, so a failure is a
 *   failure of the rule and not of whatever a live box happened to emit. The
 *   database edge (detectFromDatabase) is a thin fetch exercised by the
 *   integration suite when DATABASE_URL is set.
 *
 * THE RULE THAT MATTERS MOST IS THE ONE THAT MUST NOT FIRE
 *   A SIEM that cries wolf is muted, and a muted SIEM detects nothing. So the
 *   below-threshold and cross-entity cases carry as much weight as the hits.
 */
import { describe, expect, it } from "vitest";
import { matchesEvent, runDetections, RULES, type EventRow } from "../03-ingest/detect.js";

let seq = 0;
/** A failed SSH login from `ip` at `offsetSec` seconds past a fixed base. */
function fail(ip: string, offsetSec: number): EventRow {
  return {
    ref: `r${seq++}`,
    occurredAt: new Date(1_700_000_000_000 + offsetSec * 1000).toISOString(),
    class: "authentication",
    activity: "failed-login",
    actor: "root",
    srcIp: ip,
    sourceName: "web-01",
    outcome: "failure",
    message: "Failed password for root",
  };
}

describe("3.26 matching one event", () => {
  it("requires every named field to hold", () => {
    const e = fail("203.0.113.7", 0);
    expect(matchesEvent(e, { class: "authentication", activity: "failed-login" })).toBe(true);
    expect(matchesEvent(e, { class: "network" })).toBe(false);
    expect(matchesEvent(e, { actor: "admin" })).toBe(false);
    expect(matchesEvent(e, { messageIncludes: "failed password" })).toBe(true); // case-insensitive
  });
});

describe("3.26 SSH brute force (threshold, T1110)", () => {
  it("fires at five failures from one address inside the window", () => {
    const events = [0, 10, 20, 30, 40].map((s) => fail("203.0.113.7", s));
    const d = runDetections(events).find((x) => x.rule === "ssh-brute-force");
    expect(d).toBeTruthy();
    expect(d?.entity).toBe("203.0.113.7");
    expect(d?.count).toBe(5);
    expect(d?.attack).toBe("T1110");
    expect(d?.sampleRefs).toHaveLength(5);
  });

  it("does NOT fire at four", () => {
    const events = [0, 10, 20, 30].map((s) => fail("203.0.113.7", s));
    expect(runDetections(events).some((x) => x.rule === "ssh-brute-force")).toBe(false);
  });

  it("does NOT fire when five failures are spread beyond the window", () => {
    // one every two minutes: five failures, but never five inside five minutes
    const events = [0, 120, 240, 360, 480].map((s) => fail("203.0.113.7", s));
    expect(runDetections(events).some((x) => x.rule === "ssh-brute-force")).toBe(false);
  });

  it("does NOT merge two addresses that each stay under the threshold", () => {
    const events = [
      ...[0, 10, 20].map((s) => fail("203.0.113.7", s)),
      ...[0, 10, 20].map((s) => fail("198.51.100.9", s)),
    ];
    expect(runDetections(events).some((x) => x.rule === "ssh-brute-force")).toBe(false);
  });

  it("raises one detection per attacking address", () => {
    const events = [
      ...[0, 5, 10, 15, 20].map((s) => fail("203.0.113.7", s)),
      ...[0, 5, 10, 15, 20].map((s) => fail("198.51.100.9", s)),
    ];
    const brutes = runDetections(events).filter((x) => x.rule === "ssh-brute-force");
    expect(brutes).toHaveLength(2);
    expect(new Set(brutes.map((b) => b.entity))).toEqual(
      new Set(["203.0.113.7", "198.51.100.9"]),
    );
  });
});

describe("3.26 direct root login (single, T1078.003)", () => {
  it("fires once per successful root login", () => {
    const login: EventRow = {
      ref: "login-1",
      occurredAt: new Date(1_700_000_100_000).toISOString(),
      class: "authentication",
      activity: "login",
      actor: "root",
      srcIp: "10.0.0.5",
      sourceName: "web-01",
      outcome: "success",
      message: "Accepted password for root",
    };
    const d = runDetections([login]).filter((x) => x.rule === "root-direct-login");
    expect(d).toHaveLength(1);
    expect(d[0].severity).toBe(2);
  });
});

describe("3.26 the rule set is well-formed", () => {
  it("gives every rule an ATT&CK technique and a valid severity", () => {
    for (const r of RULES) {
      expect(r.attack).toMatch(/^T\d/);
      expect(r.severity).toBeGreaterThanOrEqual(0);
      expect(r.severity).toBeLessThanOrEqual(4);
      if (r.kind === "threshold") {
        expect(r.count).toBeGreaterThan(0);
        expect(r.windowMinutes).toBeGreaterThan(0);
        expect(r.groupBy).toBeTruthy();
      }
    }
  });
});
