/**
 * Integration tests for service tokens (server section 5.3).
 *
 * These need a REAL database. Unlike the rest of the suite they are skipped
 * when DATABASE_URL is unset, so `npm test` stays green on a machine without
 * PostgreSQL and in CI, which deliberately has no credentials.
 *
 * Run them with:
 *   DATABASE_URL=postgres://you@localhost:5432/sentinel_dev npm test
 *
 * WHY THEY ARE WORTH HAVING AS INTEGRATION TESTS RATHER THAN MOCKS
 *   The most important guarantee here - that no token can ever carry a scope
 *   reaching command execution - is enforced by a CHECK CONSTRAINT in the
 *   database. A mocked test would prove only that the mock agrees with
 *   itself. These prove the actual rule on the actual engine.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  hasScope,
  listTokens,
  mintToken,
  revokeToken,
  verifyToken,
  type Scope,
} from "../05-auth/token.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let analystId: number;

beforeAll(async () => {
  if (!live) return;
  const rows = await query<{ analyst_id: string }>(
    `INSERT INTO analyst (email_address, secret_digest)
     VALUES ($1, 'test-stub')
     ON CONFLICT ON CONSTRAINT uq_analyst_email
     DO UPDATE SET last_seen_at = now()
     RETURNING analyst_id`,
    [`token-test-${Date.now()}@example.test`],
  );
  analystId = Number(rows[0].analyst_id);
});

afterAll(async () => {
  if (!live) return;
  await query("DELETE FROM analyst WHERE analyst_id = $1", [analystId]);
  await closeDatabase();
});

describeDb("5.3 minting", () => {
  it("returns a token that verifies, with the scopes it was given", async () => {
    const minted = await mintToken(analystId, "test", ["audit:run"]);
    expect(minted.token.startsWith("snt_")).toBe(true);

    const identity = await verifyToken(minted.token);
    expect(identity?.analystId).toBe(analystId);
    expect(identity?.scopes).toEqual(["audit:run"]);
  });

  it("stores only a digest - the raw token is NOT in the database", async () => {
    // The whole point of the design. If this ever fails, a database leak
    // hands the attacker working credentials rather than useless hashes.
    const minted = await mintToken(analystId, "digest check", ["audit:read"]);
    const rows = await query<{ hit: string }>(
      `SELECT count(*)::text AS hit
         FROM service_token
        WHERE token_prefix = $1
          AND encode(token_digest, 'escape') LIKE '%' || $2 || '%'`,
      [minted.prefix, minted.token],
    );
    expect(rows[0].hit).toBe("0");
  });

  it("stores a prefix that identifies the token without revealing it", async () => {
    const minted = await mintToken(analystId, "prefix", ["audit:run"]);
    expect(minted.prefix).toHaveLength(12);
    expect(minted.token.startsWith(minted.prefix)).toBe(true);
    expect(minted.prefix.length).toBeLessThan(minted.token.length);
  });

  it("issues two different tokens for two calls with identical arguments", async () => {
    const a = await mintToken(analystId, "same", ["audit:run"]);
    const b = await mintToken(analystId, "same", ["audit:run"]);
    expect(a.token).not.toBe(b.token);
  });
});

describeDb("5.3 the scope boundary", () => {
  it("refuses to mint a token carrying command execution", async () => {
    // THE CONSTRAINT THAT MATTERS. Command execution is operator-only, behind
    // a human login, and no bearer token may reach it.
    await expect(
      mintToken(analystId, "evil", ["command:execute" as Scope]),
    ).rejects.toThrow(/Unknown scope/);
  });

  it("refuses a mixed request that smuggles it alongside a valid scope", async () => {
    await expect(
      mintToken(analystId, "sneaky", ["audit:run", "command:execute" as Scope]),
    ).rejects.toThrow(/Unknown scope/);
  });

  it("is ALSO refused by the database, not only by this module", async () => {
    // Bypass the application check entirely and go straight at the table.
    // If someone deletes the guard in token.ts, this is the lock that holds.
    await expect(
      query(
        `INSERT INTO service_token
           (token_digest, token_prefix, analyst_id, label, scopes)
         VALUES ('\\x99', 'snt_zzzzzzzz', $1, 'direct', ARRAY['command:execute'])`,
        [analystId],
      ),
    ).rejects.toThrow(/ck_service_token_scopes/);
  });

  it("refuses a token with no scopes at all", async () => {
    await expect(mintToken(analystId, "empty", [])).rejects.toThrow(/at least one/);
  });

  it("hasScope says no for an empty scope list", () => {
    // [].every(...) is true in JavaScript, so a scopeless token could pass a
    // naively written check. This pins the explicit guard.
    expect(hasScope({ analystId: 1, tokenId: 1, scopes: [] }, "audit:run")).toBe(false);
  });

  it("hasScope does not grant a scope the token lacks", () => {
    const identity = { analystId: 1, tokenId: 1, scopes: ["audit:read"] as Scope[] };
    expect(hasScope(identity, "audit:read")).toBe(true);
    expect(hasScope(identity, "audit:run")).toBe(false);
  });
});

describeDb("5.3 verification refuses everything it should", () => {
  it("rejects a revoked token immediately, with no cache to wait for", async () => {
    const minted = await mintToken(analystId, "revoke me", ["audit:run"]);
    expect(await verifyToken(minted.token)).not.toBeNull();

    await revokeToken(minted.tokenId);
    expect(await verifyToken(minted.token)).toBeNull();
  });

  it("rejects an expired token", async () => {
    const minted = await mintToken(analystId, "short", ["audit:run"]);

    // Both timestamps move into the past, not just the expiry. The first
    // draft of this test set expires_at alone and was REFUSED by
    // ck_service_token_expiry, which requires expires_at > issued_at - a
    // token cannot expire before it was issued. The constraint was right and
    // the test was wrong; this models what actually happens, which is a token
    // issued two hours ago that lapsed an hour ago.
    await query(
      `UPDATE service_token
          SET issued_at  = now() - interval '2 hours'
            , expires_at = now() - interval '1 hour'
        WHERE service_token_id = $1`,
      [minted.tokenId],
    );
    expect(await verifyToken(minted.token)).toBeNull();
  });

  it("accepts a token whose expiry is still ahead of it", async () => {
    const future = new Date(Date.now() + 60 * 60 * 1000);
    const minted = await mintToken(analystId, "future", ["audit:run"], future);
    expect(await verifyToken(minted.token)).not.toBeNull();
  });

  it("rejects a token that was never issued", async () => {
    expect(await verifyToken("snt_" + "a".repeat(43))).toBeNull();
  });

  it("rejects a value without the prefix without touching the database", async () => {
    expect(await verifyToken("not-a-token")).toBeNull();
    expect(await verifyToken("")).toBeNull();
  });

  it("rejects a token altered by one character", async () => {
    const minted = await mintToken(analystId, "tamper", ["audit:run"]);
    const last = minted.token.slice(-1);
    const tampered = minted.token.slice(0, -1) + (last === "A" ? "B" : "A");
    expect(await verifyToken(tampered)).toBeNull();
  });

  it("revoking twice reports that the second call changed nothing", async () => {
    const minted = await mintToken(analystId, "twice", ["audit:run"]);
    expect(await revokeToken(minted.tokenId)).toBe(true);
    expect(await revokeToken(minted.tokenId)).toBe(false);
  });
});

describeDb("5.3 listing", () => {
  it("never returns anything secret", async () => {
    const minted = await mintToken(analystId, "listed", ["audit:run"]);
    const rows = await listTokens(analystId);
    const serialised = JSON.stringify(rows);

    expect(serialised).not.toContain(minted.token);
    expect(serialised).toContain(minted.prefix);
    expect(serialised).not.toContain("token_digest");
  });
});
