/**
 * Integration test for correlation rules (7.17) - brute-force detection and
 * the "did it actually work" follow-on, fired through guard_event.
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * WHY runCorrelationPass IS CALLED DIRECTLY IN MOST OF THESE
 *   ingestEvents triggers it fire-and-forget (03-ingest/event.ts's own
 *   comment explains why: correlation must never make ingestion itself
 *   slow or fail). That makes it genuinely async from the caller's side,
 *   with no promise to await - fine in production, a source of flaky
 *   timing in a test. Calling the pure function directly makes the rule
 *   logic itself deterministic; one test at the end proves the automatic
 *   wiring from ingestEvents actually fires, by polling rather than
 *   assuming a fixed delay is enough.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { ingestEvents, type CanonicalEvent } from "../03-ingest/event.js";
import { runCorrelationPass, BRUTE_FORCE_THRESHOLD } from "../03-ingest/correlate.js";
import { registerSink, clearSinks } from "../02-observability/siem.js";
import { guardEventSink } from "../02-data/guard-event.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

const SOURCE = "correlate-test-source";

function ago(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString();
}

function failedLogin(actor: string, srcIp: string, minutesAgo: number): CanonicalEvent {
  return {
    occurredAt: ago(minutesAgo),
    sourceType: "linux-auth",
    sourceName: SOURCE,
    class: "authentication",
    activity: "failed-login",
    actor,
    srcIp,
    outcome: "failure",
    severity: 1,
    message: `Failed password for ${actor} from ${srcIp}`,
  };
}

function successLogin(actor: string, srcIp: string, minutesAgo: number): CanonicalEvent {
  return {
    occurredAt: ago(minutesAgo),
    sourceType: "linux-auth",
    sourceName: SOURCE,
    class: "authentication",
    activity: "accepted-login",
    actor,
    srcIp,
    outcome: "success",
    severity: 4,
    message: `Accepted password for ${actor} from ${srcIp}`,
  };
}

async function guardEventsFor(signal: string, entity: string) {
  return query<{ gravity: string; detail: Record<string, unknown> }>(
    `SELECT gravity, detail FROM guard_event
      WHERE signal = $1 AND detail @> $2::jsonb`,
    [signal, JSON.stringify({ entity })],
  );
}

describeDb("7.17 correlation rules", () => {
  beforeAll(() => {
    // Production wires this in createApp (08-app/create-app.ts); this test
    // calls ingestEvents/runCorrelationPass directly, bypassing that
    // bootstrap entirely, so without this siem() calls would reach only
    // the in-memory ring buffer and console - never guard_event - and
    // every assertion below would fail for a reason that has nothing to
    // do with the rule logic being tested.
    registerSink(guardEventSink);
  });

  afterEach(async () => {
    await query("DELETE FROM event WHERE source_name = $1", [SOURCE]);
    await query(
      `DELETE FROM guard_event WHERE detail @> $1::jsonb OR detail @> $2::jsonb OR detail @> $3::jsonb`,
      [
        JSON.stringify({ entity: "corr-brute-actor" }),
        JSON.stringify({ entity: "203.0.113.50" }),
        JSON.stringify({ entity: "203.0.113.60" }),
      ],
    );
  });

  afterAll(async () => {
    clearSinks();
    await closeDatabase();
  });

  it("does not fire below the threshold", async () => {
    const actor = "corr-brute-actor";
    const batch = Array.from({ length: BRUTE_FORCE_THRESHOLD - 1 }, (_, i) =>
      failedLogin(actor, "203.0.113.1", i),
    );
    await ingestEvents(batch);
    await runCorrelationPass(batch);

    expect(await guardEventsFor("CORRELATION_BRUTE_FORCE_ACTOR", actor)).toHaveLength(0);
  });

  it("fires BRUTE_FORCE_ACTOR at the threshold, at HIGH severity", async () => {
    const actor = "corr-brute-actor";
    const batch = Array.from({ length: BRUTE_FORCE_THRESHOLD }, (_, i) =>
      failedLogin(actor, "203.0.113.1", i),
    );
    await ingestEvents(batch);
    await runCorrelationPass(batch);

    const hits = await guardEventsFor("CORRELATION_BRUTE_FORCE_ACTOR", actor);
    expect(hits).toHaveLength(1);
    expect(hits[0].gravity).toBe("HIGH");
    expect(hits[0].detail).toMatchObject({ count: BRUTE_FORCE_THRESHOLD });
  });

  it("fires BRUTE_FORCE_SRC_IP independently of actor", async () => {
    const srcIp = "203.0.113.50";
    // Different actor each time - the IP is the common thread, not the account.
    const batch = Array.from({ length: BRUTE_FORCE_THRESHOLD }, (_, i) =>
      failedLogin(`user-${i}`, srcIp, i),
    );
    await ingestEvents(batch);
    await runCorrelationPass(batch);

    const hits = await guardEventsFor("CORRELATION_BRUTE_FORCE_SRC_IP", srcIp);
    expect(hits).toHaveLength(1);
    expect(hits[0].gravity).toBe("HIGH");
  });

  it("does not refire for the same entity within the dedupe window", async () => {
    const actor = "corr-brute-actor";
    const batch = Array.from({ length: BRUTE_FORCE_THRESHOLD }, (_, i) =>
      failedLogin(actor, "203.0.113.1", i),
    );
    await ingestEvents(batch);
    await runCorrelationPass(batch);
    await runCorrelationPass(batch);
    await runCorrelationPass(batch);

    expect(await guardEventsFor("CORRELATION_BRUTE_FORCE_ACTOR", actor)).toHaveLength(1);
  });

  it("fires LOGIN_AFTER_BRUTE_FORCE at CRITICAL when a success follows a failure streak", async () => {
    const srcIp = "203.0.113.60";
    // Success at 1 minute ago, window is BRUTE_FORCE_WINDOW_MINUTES (5) - so
    // failures need to land in (1, 6] minutes ago to count as "immediately
    // before" rather than an unrelated earlier burst.
    const failures = Array.from({ length: BRUTE_FORCE_THRESHOLD }, (_, i) =>
      failedLogin("root", srcIp, 6 - i),
    );
    const success = successLogin("root", srcIp, 1);

    await ingestEvents(failures);
    await ingestEvents([success]);
    await runCorrelationPass([success]);

    const hits = await guardEventsFor("CORRELATION_LOGIN_AFTER_BRUTE_FORCE", srcIp);
    expect(hits).toHaveLength(1);
    expect(hits[0].gravity).toBe("CRITICAL");
  });

  it("does not fire LOGIN_AFTER_BRUTE_FORCE for a clean login with no preceding streak", async () => {
    const srcIp = "203.0.113.60";
    const success = successLogin("mark", srcIp, 1);

    await ingestEvents([success]);
    await runCorrelationPass([success]);

    expect(await guardEventsFor("CORRELATION_LOGIN_AFTER_BRUTE_FORCE", srcIp)).toHaveLength(0);
  });

  it("is actually wired into ingestEvents, not just callable on its own", async () => {
    const actor = "corr-brute-actor";
    const batch = Array.from({ length: BRUTE_FORCE_THRESHOLD }, (_, i) =>
      failedLogin(actor, "203.0.113.1", i),
    );

    // Deliberately NOT calling runCorrelationPass here - only ingestEvents,
    // whose own fire-and-forget call is what this test is checking exists.
    await ingestEvents(batch);

    const deadline = Date.now() + 3000;
    let hits: Awaited<ReturnType<typeof guardEventsFor>> = [];
    while (Date.now() < deadline) {
      hits = await guardEventsFor("CORRELATION_BRUTE_FORCE_ACTOR", actor);
      if (hits.length > 0) break;
      await new Promise((r) => setTimeout(r, 100));
    }

    expect(hits).toHaveLength(1);
  });
});
