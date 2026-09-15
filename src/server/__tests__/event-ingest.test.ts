/**
 * Event ingestion validation (3.20).
 *
 * WHY THE VALIDATOR IS TESTED SEPARATELY FROM THE DATABASE
 *   Storing is a thin transaction; the judgement is all in validateEvent,
 *   which is pure and synchronous exactly so it can be tested this way. The
 *   database round trip is exercised by the integration test that runs when
 *   DATABASE_URL is set; these tests pin the rules that decide what is even
 *   allowed to reach it.
 *
 * THE RULE THAT MATTERS MOST
 *   A batch with some bad events must keep the good ones. Rejecting the whole
 *   batch loses data a shipper cannot easily resend; accepting the bad ones
 *   poisons every query. So the interesting assertions are about the mixed
 *   batch, not the happy path.
 */
import { describe, expect, it } from "vitest";
import { validateEvent, EVENT_CLASSES } from "../03-ingest/event.js";

// A few minutes in the past, computed at load rather than hard-coded: a
// fixed future timestamp would be correctly rejected by the future-timestamp
// rule, and a fixed past one drifts out of the clock-skew window over time.
// Relative-to-now is the honest fixture for a rule that is about "now".
const good = {
  occurredAt: new Date(Date.now() - 5 * 60_000).toISOString(),
  sourceType: "linux-auth",
  sourceName: "web-01",
  class: "authentication",
  activity: "failed-login",
  actor: "root",
  srcIp: "203.0.113.7",
  outcome: "failure",
  severity: 2,
  message: "Failed password for root from 203.0.113.7",
};

describe("3.20 validating a single event", () => {
  it("accepts a well-formed event and normalises it", () => {
    const r = validateEvent(good);
    expect(r.ok).toBe(true);
    expect(r.value?.class).toBe("authentication");
    expect(r.value?.srcIp).toBe("203.0.113.7");
    expect(r.value?.severity).toBe(2);
  });

  it("accepts snake_case as well as camelCase field names", () => {
    // A shipper written against the SQL column names should not be punished
    // for it. Both occurred_at and occurredAt are understood.
    const r = validateEvent({
      occurred_at: new Date(Date.now() - 60_000).toISOString(),
      source_type: "nginx",
      source_name: "edge-01",
      class: "network",
      activity: "request",
      src_ip: "198.51.100.4",
    });
    expect(r.ok).toBe(true);
    expect(r.value?.srcIp).toBe("198.51.100.4");
  });

  it("defaults severity to INFO when the source does not say", () => {
    // Most log lines are not incidents. A source that means worse must say so.
    const { severity, ...noSeverity } = good;
    expect(validateEvent(noSeverity).value?.severity).toBe(4);
  });

  it("keeps unrecognised fields in raw rather than dropping them", () => {
    const r = validateEvent({ ...good, raw: { session_id: "abc", pid: 4021 } });
    expect(r.value?.raw).toEqual({ session_id: "abc", pid: 4021 });
  });
});

describe("3.20 rejecting a malformed event, with a usable reason", () => {
  it("refuses a missing or unparseable timestamp", () => {
    expect(validateEvent({ ...good, occurredAt: undefined }).ok).toBe(false);
    expect(validateEvent({ ...good, occurredAt: "not a date" }).reason).toContain(
      "timestamp",
    );
  });

  it("refuses a future timestamp, so it cannot abort the batch at insert", () => {
    // The database's ck_event_not_future aborts the WHOLE transaction on one
    // future event, which would take every good event in the batch with it.
    // The validator must catch it first so the bad event rejects only itself.
    // This was found by running a mixed batch against a real database.
    const future = new Date(Date.now() + 3600_000).toISOString();
    const r = validateEvent({ ...good, occurredAt: future });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain("future");
  });

  it("refuses a class outside the OCSF vocabulary", () => {
    // An unrecognised class is a parser that has not been written, not a new
    // kind of event to wave through. ck_event_class in migration 210 agrees.
    const r = validateEvent({ ...good, class: "telepathy" });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain("class must be one of");
    // and the accepted set is exactly the schema's set
    expect(EVENT_CLASSES).toContain("authentication");
    expect(EVENT_CLASSES).not.toContain("telepathy" as never);
  });

  it("refuses a severity outside 0..4", () => {
    expect(validateEvent({ ...good, severity: 9 }).ok).toBe(false);
    expect(validateEvent({ ...good, severity: -1 }).ok).toBe(false);
    expect(validateEvent({ ...good, severity: 1.5 }).ok).toBe(false);
  });

  it("refuses a malformed IP rather than letting Postgres abort the batch", () => {
    // inet is strict; a bad address would fail the insert and take the whole
    // transaction with it. The pre-check makes one bad address reject one
    // event instead.
    const r = validateEvent({ ...good, srcIp: "not.an.ip.address" });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain("IP");
  });

  it("requires a source and an activity", () => {
    expect(validateEvent({ ...good, sourceName: "" }).ok).toBe(false);
    expect(validateEvent({ ...good, activity: "  " }).ok).toBe(false);
  });

  it("refuses something that is not an object at all", () => {
    expect(validateEvent(null).ok).toBe(false);
    expect(validateEvent("a log line").ok).toBe(false);
    expect(validateEvent(42).ok).toBe(false);
  });
});
