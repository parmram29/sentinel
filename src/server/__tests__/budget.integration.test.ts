/**
 * Integration tests for the durable budget (server sections 6.2.4 and 6.3).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * THE TEST THIS FILE EXISTS FOR is that the cap holds when many requests
 * arrive at once. Everything else is supporting evidence.
 */
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import {
  chargeSpend,
  holdSpend,
  periodLabel,
  releaseSpend,
  remainingUsd,
} from "../06-ai/budget-store.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

/** A window with a known ceiling, so the arithmetic is checkable by hand. */
async function windowWithCeiling(ceiling: number) {
  await query("DELETE FROM spend_entry");
  await query("DELETE FROM spend_window WHERE scope = 'service_monthly'");
  await query(
    `INSERT INTO spend_window (scope, period_label, ceiling_usd)
     VALUES ('service_monthly', $1, $2)`,
    [periodLabel("service_monthly"), ceiling],
  );
}

async function windowRow() {
  const rows = await query<{
    held_usd: string;
    charged_usd: string;
    ceiling_usd: string;
  }>(
    `SELECT held_usd, charged_usd, ceiling_usd
       FROM spend_window
      WHERE scope = 'service_monthly' AND period_label = $1`,
    [periodLabel("service_monthly")],
  );
  return {
    held: Number(rows[0].held_usd),
    charged: Number(rows[0].charged_usd),
    ceiling: Number(rows[0].ceiling_usd),
  };
}

beforeEach(async () => {
  if (!live) return;
  await windowWithCeiling(1);
});

afterAll(async () => {
  if (!live) return;
  await query("DELETE FROM spend_entry");
  await closeDatabase();
});

describeDb("6.3 the cap holds under concurrency", () => {
  it("admits exactly ten $0.10 claims against a $1.00 ceiling", async () => {
    // THE RACE. Before this, twenty simultaneous claims reached $2.00 - twice
    // the promised cap - because each read the total before any wrote it.
    const results = await Promise.all(
      Array.from({ length: 20 }, () => holdSpend("service_monthly", 0.1)),
    );

    expect(results.filter((r) => r !== null)).toHaveLength(10);
    expect(results.filter((r) => r === null)).toHaveLength(10);

    const w = await windowRow();
    expect(w.held).toBeCloseTo(1, 6);
    expect(w.held + w.charged).toBeLessThanOrEqual(w.ceiling);
  });

  it("never exceeds the ceiling even with mismatched claim sizes", async () => {
    const sizes = [0.4, 0.3, 0.3, 0.5, 0.2, 0.1, 0.9, 0.05];
    await Promise.all(sizes.map((s) => holdSpend("service_monthly", s)));

    const w = await windowRow();
    expect(w.held + w.charged).toBeLessThanOrEqual(w.ceiling);
  });

  it("refuses a single claim larger than the whole ceiling", async () => {
    expect(await holdSpend("service_monthly", 2)).toBeNull();
    expect((await windowRow()).held).toBe(0);
  });
});

describeDb("6.3 hold, charge, release", () => {
  it("charging moves money from held to charged", async () => {
    const hold = await holdSpend("service_monthly", 0.5);
    expect(hold).not.toBeNull();
    expect((await windowRow()).held).toBeCloseTo(0.5, 6);

    await chargeSpend(hold!, 0.12);

    const w = await windowRow();
    expect(w.held).toBeCloseTo(0, 6);
    expect(w.charged).toBeCloseTo(0.12, 6);
  });

  it("releasing returns the money in full", async () => {
    const hold = await holdSpend("service_monthly", 0.5);
    await releaseSpend(hold!);

    const w = await windowRow();
    expect(w.held).toBeCloseTo(0, 6);
    expect(w.charged).toBe(0);
    expect(await remainingUsd("service_monthly")).toBeCloseTo(1, 6);
  });

  it("frees capacity for the next request once released", async () => {
    // A held claim that is never released is money the budget believes is
    // spent for ever, and the ceiling silently falls with every timeout.
    const first = await holdSpend("service_monthly", 0.9);
    expect(await holdSpend("service_monthly", 0.5)).toBeNull();

    await releaseSpend(first!);
    expect(await holdSpend("service_monthly", 0.5)).not.toBeNull();
  });

  it("writes a ledger entry for every movement", async () => {
    const hold = await holdSpend("service_monthly", 0.4);
    await chargeSpend(hold!, 0.11);

    const rows = await query<{ movement: string; amount_usd: string }>(
      "SELECT movement, amount_usd FROM spend_entry ORDER BY spend_entry_id",
    );
    expect(rows.map((r) => r.movement)).toEqual(["hold", "charge"]);
    // The receipts must reconstruct the balance, or they are not receipts.
    expect(Number(rows[0].amount_usd)).toBeCloseTo(0.4, 6);
    expect(Number(rows[1].amount_usd)).toBeCloseTo(0.11, 6);
  });

  it("records a free local-model audit: a zero-dollar hold and charge", async () => {
    // A model served locally by Ollama is priced at zero (1.3.3), so both its
    // hold and its charge are 0. ck_spend_entry_amount was CHECK (amount_usd >
    // 0), which rejected the zero hold and failed the whole audit AFTER the
    // model had already returned a report. Migration 230 relaxed the floor to
    // >= 0 so a free call is recorded like any other, keeping the hold/charge
    // lifecycle uniform instead of branching on whether the model was free.
    const hold = await holdSpend("service_monthly", 0);
    expect(hold).not.toBeNull();
    await expect(chargeSpend(hold!, 0)).resolves.toBeUndefined();

    const rows = await query<{ movement: string; amount_usd: string }>(
      "SELECT movement, amount_usd FROM spend_entry ORDER BY spend_entry_id",
    );
    expect(rows.map((r) => r.movement)).toEqual(["hold", "charge"]);
    expect(Number(rows[0].amount_usd)).toBe(0);
    expect(Number(rows[1].amount_usd)).toBe(0);

    const w = await windowRow();
    expect(w.held).toBeCloseTo(0, 6);
    expect(w.charged).toBeCloseTo(0, 6);
  });

  it("held money counts as consumed while the call is in flight", async () => {
    // Treating a hold as still available would let a second request be
    // approved against the same dollars - reopening the race in the report.
    await holdSpend("service_monthly", 0.6);
    expect(await remainingUsd("service_monthly")).toBeCloseTo(0.4, 6);
  });

  it("a charge exceeding its hold is recorded, not refused", async () => {
    // The provider has already billed it. Refusing would be refusing to write
    // down a fact.
    const hold = await holdSpend("service_monthly", 0.2);
    await expect(chargeSpend(hold!, 0.35)).resolves.toBeUndefined();
    expect((await windowRow()).charged).toBeCloseTo(0.35, 6);
  });
});

describeDb("6.3 periods open themselves", () => {
  it("creates the window on first use rather than waiting for a job", async () => {
    // A missing window makes holdSpend's UPDATE match zero rows, which is the
    // REFUSED signal - so the service would silently refuse everything with
    // nothing in the logs to explain it.
    await query("DELETE FROM spend_entry");
    await query("DELETE FROM spend_window WHERE scope = 'public_daily'");

    const hold = await holdSpend("public_daily", 0.01);
    expect(hold).not.toBeNull();

    const rows = await query(
      "SELECT 1 FROM spend_window WHERE scope = 'public_daily' AND period_label = $1",
      [periodLabel("public_daily")],
    );
    expect(rows).toHaveLength(1);
  });

  it("uses a date for the daily scope and a month for the monthly one", () => {
    expect(periodLabel("public_daily")).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(periodLabel("service_monthly")).toMatch(/^\d{4}-\d{2}$/);
  });

  it("does not overwrite a ceiling an operator raised by hand", async () => {
    await query(
      `UPDATE spend_window SET ceiling_usd = 99
        WHERE scope = 'service_monthly' AND period_label = $1`,
      [periodLabel("service_monthly")],
    );
    await holdSpend("service_monthly", 0.01);
    expect((await windowRow()).ceiling).toBe(99);
  });
});
