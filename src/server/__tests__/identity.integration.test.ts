/**
 * Finding identity and lifecycle (migration 180, section 2.6).
 *
 * WHAT THESE PROVE
 *   1. the same problem seen twice is ONE issue with two sightings
 *   2. cosmetic changes - rewording, reformatting - do not split it
 *   3. genuinely different problems stay separate
 *   4. a human's false-positive decision survives later audits
 *   5. concurrent audits of the same file do not collide
 *
 * Number 4 is the one that matters most in practice. If seeing a finding
 * again silently reopened it, the dismiss button would appear to work and
 * then quietly stop working after the next run.
 */
import { beforeEach, describe, expect, it } from "vitest";
import { fingerprintOf, fingerprintShort } from "../02-data/fingerprint.js";
import { hasDatabase, query, transaction } from "../02-data/pool.js";

const RUN = hasDatabase() ? describe : describe.skip;

/** The upsert under test, in the same shape recordInspection uses. */
async function sight(input: {
  category: string;
  offendingCode?: string;
  sourceLabel?: string;
  summary?: string;
  gravity?: string;
  gravityOrder?: number;
}) {
  const fp = fingerprintOf(input);
  return transaction(async (client) => {
    const res = await client.query<{ weakness_identity_id: string }>(
      `INSERT INTO weakness_identity
         (fingerprint, category, gravity, gravity_order, source_label)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT ON CONSTRAINT uq_weakness_identity_fp DO UPDATE
          SET last_seen_at  = now()
            , sightings     = weakness_identity.sightings + 1
            , gravity       = EXCLUDED.gravity
            , gravity_order = EXCLUDED.gravity_order
       RETURNING weakness_identity_id`,
      [
        fp,
        input.category,
        input.gravity ?? "HIGH",
        input.gravityOrder ?? 1,
        input.sourceLabel ?? null,
      ],
    );
    return Number(res.rows[0].weakness_identity_id);
  });
}

RUN("2.6 fingerprints are stable across cosmetic change", () => {
  beforeEach(async () => {
    await query("TRUNCATE weakness_identity RESTART IDENTITY CASCADE");
  });

  it("recognises the same problem on a second audit", async () => {
    const finding = {
      category: "SQL Injection",
      offendingCode: 'db.query("SELECT * FROM users WHERE id = " + id)',
      sourceLabel: "src/api/users.ts",
      summary: "User input concatenated into a query",
    };

    const first = await sight(finding);
    // Same problem, but the model worded it differently this time. That is
    // the normal case, not an edge case: prose varies between runs.
    const second = await sight({ ...finding, summary: "Unsanitised id in SQL" });

    expect(second).toBe(first);

    const row = await query<{ sightings: number }>(
      "SELECT sightings FROM weakness_identity WHERE weakness_identity_id = $1",
      [first],
    );
    expect(row[0].sightings).toBe(2);

    const count = await query<{ n: string }>(
      "SELECT count(*) AS n FROM weakness_identity",
    );
    expect(Number(count[0].n)).toBe(1);
  });

  it("survives reformatting and a change of quote style", async () => {
    const a = fingerprintOf({
      category: "SQL Injection",
      offendingCode: `db.query('SELECT * FROM users WHERE id = ' + id)`,
      sourceLabel: "src/api/users.ts",
    });
    const b = fingerprintOf({
      category: "SQL Injection",
      offendingCode: `db.query(\n    "SELECT * FROM users WHERE id = " + id\n)`,
      sourceLabel: "src/api/users.ts",
    });
    expect(a.equals(b)).toBe(true);
  });

  it("survives the file moving between a checkout and a container", async () => {
    // The same repository at /home/mark/sentinel and at /app inside Docker.
    // Without path normalisation the first audit run in the container would
    // report every existing finding as brand new.
    const a = fingerprintOf({
      category: "Hardcoded Secret",
      offendingCode: "const key = 'x'",
      sourceLabel: "/home/mark/sentinel/src/config.ts",
    });
    const b = fingerprintOf({
      category: "Hardcoded Secret",
      offendingCode: "const key = 'x'",
      sourceLabel: "/app/src/config.ts",
    });
    expect(a.equals(b)).toBe(true);
  });
});

RUN("2.6 different problems stay different", () => {
  beforeEach(async () => {
    await query("TRUNCATE weakness_identity RESTART IDENTITY CASCADE");
  });

  it("separates the same flaw in two files", async () => {
    // Two files, two pull requests, possibly two people. Merging these would
    // mean fixing one and having the tool report both as done.
    const a = await sight({
      category: "SQL Injection",
      offendingCode: "db.query(sql + id)",
      sourceLabel: "src/api/users.ts",
    });
    const b = await sight({
      category: "SQL Injection",
      offendingCode: "db.query(sql + id)",
      sourceLabel: "src/api/orders.ts",
    });
    expect(b).not.toBe(a);
  });

  it("separates two different flaws in one file", async () => {
    const a = await sight({
      category: "SQL Injection",
      offendingCode: "db.query(sql + id)",
      sourceLabel: "src/api/users.ts",
    });
    const b = await sight({
      category: "SQL Injection",
      offendingCode: "db.query(other + name)",
      sourceLabel: "src/api/users.ts",
    });
    expect(b).not.toBe(a);
  });

  it("separates different categories on identical code", async () => {
    const a = fingerprintOf({
      category: "SQL Injection",
      offendingCode: "exec(input)",
      sourceLabel: "a.ts",
    });
    const b = fingerprintOf({
      category: "Command Injection",
      offendingCode: "exec(input)",
      sourceLabel: "a.ts",
    });
    expect(a.equals(b)).toBe(false);
  });

  it("cannot be fooled by where the separator falls", async () => {
    // Without a separator between the parts, ("ab","c") and ("a","bc") would
    // hash identically and two unrelated findings would merge.
    const a = fingerprintOf({ category: "ab", offendingCode: "c", sourceLabel: "f" });
    const b = fingerprintOf({ category: "a", offendingCode: "bc", sourceLabel: "f" });
    expect(a.equals(b)).toBe(false);
  });
});

RUN("2.6 a human decision outlives the next audit", () => {
  beforeEach(async () => {
    await query("TRUNCATE weakness_identity RESTART IDENTITY CASCADE");
  });

  it("does not reopen a finding somebody dismissed", async () => {
    const finding = {
      category: "Hardcoded Secret",
      offendingCode: "const demoKey = 'not-a-real-key'",
      sourceLabel: "src/fixtures/demo.ts",
    };

    const id = await sight(finding);

    // A person looks at it and says: that is test data, not a secret.
    await query(
      `UPDATE weakness_identity
          SET triage = 'false_positive', triaged_at = now(), triage_note = 'test fixture'
        WHERE weakness_identity_id = $1`,
      [id],
    );

    // The next audit sees it again, as it always will - the code has not
    // changed, because there was nothing wrong with it.
    await sight(finding);

    const row = await query<{ triage: string; sightings: number }>(
      "SELECT triage, sightings FROM weakness_identity WHERE weakness_identity_id = $1",
      [id],
    );

    // Seen twice, still dismissed.
    expect(row[0].sightings).toBe(2);
    expect(row[0].triage).toBe("false_positive");
  });

  it("refuses to record a decision without recording who made it", async () => {
    const id = await sight({ category: "X", offendingCode: "y", sourceLabel: "f" });
    await expect(
      query(
        "UPDATE weakness_identity SET triage = 'confirmed' WHERE weakness_identity_id = $1",
        [id],
      ),
    ).rejects.toThrow(/ck_weakness_identity_triage_meta/);
  });
});

RUN("2.6 concurrent audits of the same file", () => {
  beforeEach(async () => {
    await query("TRUNCATE weakness_identity RESTART IDENTITY CASCADE");
  });

  it("does not fail when twenty sightings arrive at once", async () => {
    // The read-decide-write version of this loses the race and throws a
    // unique violation, failing an audit the user did nothing wrong to cause.
    const finding = {
      category: "SQL Injection",
      offendingCode: "db.query(sql + id)",
      sourceLabel: "src/api/users.ts",
    };

    const ids = await Promise.all(
      Array.from({ length: 20 }, () => sight(finding)),
    );

    // One identity, twenty sightings, no failures.
    expect(new Set(ids).size).toBe(1);

    const row = await query<{ sightings: number }>(
      "SELECT sightings FROM weakness_identity WHERE weakness_identity_id = $1",
      [ids[0]],
    );
    expect(row[0].sightings).toBe(20);
  });
});

describe("2.6 the short form", () => {
  it("is 12 hex characters, and is never used as the identity", () => {
    const fp = fingerprintOf({ category: "X", offendingCode: "y" });
    expect(fp).toHaveLength(32); // 256 bits is what the database keys on
    expect(fingerprintShort(fp)).toMatch(/^[0-9a-f]{12}$/);
  });
});
