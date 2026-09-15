/**
 * ===========================================================================
 *  5.3  SERVICE TOKENS - minting and checking credentials for machines
 * ===========================================================================
 *
 *  WHAT A SERVICE TOKEN IS FOR
 *    A program calling this API has no browser, so it cannot hold a cookie
 *    and cannot complete a login. It needs a credential it can put in a
 *    header and keep for months. That is a bearer token.
 *
 *  THE THREE RULES THIS FILE ENFORCES
 *    1. The raw token exists exactly once, in the return value of mint().
 *       It is never stored, never logged, never returned again.
 *    2. Every check goes through the database, so revocation is instant
 *       rather than "instant once the cache expires".
 *    3. A token carries scopes, and a scope it does not carry is refused.
 *
 *  WHY THE SHAPE IS `snt_<random>`
 *    A credential should announce what it is. Secret scanners - GitHub's
 *    included - find pushed credentials by recognising prefixes like this
 *    one. An anonymous blob of base64 in a commit looks like data; `snt_`
 *    looks like a leaked key, and something notices.
 *
 *  EDIT THIS FILE WHEN
 *    - a new scope is needed (add it HERE and in db/migrations, as a new
 *      migration - the database is the authority, this is the convenience)
 *    - token lifetime policy changes
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { query } from "../02-data/pool.js";

/**
 * Every scope this system recognises.
 *
 * DELIBERATELY ABSENT: anything that reaches /api/execute.
 *
 * Command execution has been operator-only, behind a real human login, for
 * the life of this project. A bearer token held by an automated agent is
 * exactly the credential that would quietly erode that - the failure mode is
 * a program deciding on its own to run a shell command, with a valid
 * credential, and nobody watching.
 *
 * This list is duplicated as a CHECK constraint in db/migrations. That is not
 * an oversight. If this file is ever wrong, the DATABASE still refuses, so
 * widening the boundary takes a reviewed migration rather than one edit here.
 */
// events:ingest is a MACHINE scope, and that is the whole point of it being
// here rather than behind requireOperator like execute and scan. A log
// shipper is an automated agent by definition - a person does not hand-post
// syslog - so a bearer token is the correct credential for it, unlike command
// execution which must never be reachable by a token at all. It grants only
// writing events in; reading and searching them is a separate concern with
// its own scope when that route exists.
export const SCOPES = ["audit:run", "audit:read", "scan:url", "events:ingest"] as const;
export type Scope = (typeof SCOPES)[number];

const PREFIX = "snt_";
const TOKEN_BYTES = 32;

export interface TokenIdentity {
  analystId: number;
  scopes: Scope[];
  tokenId: number;
}

export interface MintedToken {
  /** The raw token. Shown to the operator ONCE. Never obtainable again. */
  token: string;
  prefix: string;
  tokenId: number;
}

/**
 * SHA-256, not argon2, and the difference is the point.
 *
 * argon2 exists to defend a GUESSABLE secret. A password might be a
 * dictionary word, so slowness is what makes a billion guesses impractical.
 *
 * A token is 32 bytes from a cryptographic random source. There are more
 * possible values than atoms in the observable universe; nobody is guessing
 * one. Making the check slow would buy nothing and would add that cost to
 * every single authenticated API call.
 *
 * Match the defence to the actual threat.
 */
function digest(raw: string): Buffer {
  return createHash("sha256").update(raw, "utf8").digest();
}

/**
 * Issue a new token.
 *
 * Returns the raw value, which the caller must show once and then forget.
 * Nothing in this system can recover it afterwards - only the digest is kept.
 */
export async function mintToken(
  analystId: number,
  label: string,
  scopes: readonly Scope[],
  expiresAt: Date | null = null,
): Promise<MintedToken> {
  if (scopes.length === 0) {
    throw new Error("A token with no scopes can do nothing. Name at least one.");
  }
  for (const scope of scopes) {
    if (!SCOPES.includes(scope)) {
      throw new Error(
        `Unknown scope "${scope}". Known scopes: ${SCOPES.join(", ")}. ` +
          `Adding one requires a new migration, not a change here.`,
      );
    }
  }

  // base64url: safe in a header, in a URL, and in a shell without quoting.
  const raw = PREFIX + randomBytes(TOKEN_BYTES).toString("base64url");
  const prefix = raw.slice(0, PREFIX.length + 8);

  const rows = await query<{ service_token_id: string }>(
    `INSERT INTO service_token
       (token_digest, token_prefix, analyst_id, label, scopes, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING service_token_id`,
    [digest(raw), prefix, analystId, label, scopes as string[], expiresAt],
  );

  return { token: raw, prefix, tokenId: Number(rows[0].service_token_id) };
}

/**
 * Check a token and return who it belongs to, or null.
 *
 * WHY EVERY CALL HITS THE DATABASE
 *   Caching this would make revocation take effect "soon" instead of NOW.
 *   For a credential whose main revocation reason is "it leaked", soon is the
 *   wrong answer. The lookup is a unique index probe on 32 bytes - cheap
 *   enough that trading correctness for it would be a bad deal.
 *
 * WHY THE RETURN IS null AND NOT AN ERROR
 *   Expired, revoked, and never-existed are all the same answer to whoever
 *   is asking: no. Distinguishing them in the response would tell an attacker
 *   whether they had guessed a real token, which is information they should
 *   not be given.
 */
export async function verifyToken(raw: string): Promise<TokenIdentity | null> {
  if (!raw.startsWith(PREFIX)) return null;

  const rows = await query<{
    service_token_id: string;
    analyst_id: string;
    scopes: string[];
    token_digest: Buffer;
  }>(
    `SELECT service_token_id, analyst_id, scopes, token_digest
       FROM service_token
      WHERE token_digest = $1
        AND revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at > now())`,
    [digest(raw)],
  );

  if (rows.length === 0) return null;
  const row = rows[0];

  // The unique index already matched, so this is belt and braces rather than
  // the real check. It costs nothing and removes any argument about whether
  // the comparison above could ever leak timing.
  if (!timingSafeEqual(row.token_digest, digest(raw))) return null;

  // Fire-and-forget. A failed write here must not fail the request: knowing
  // when a token was last used is useful, and it is not worth refusing a
  // valid caller over.
  void query(
    "UPDATE service_token SET last_used_at = now() WHERE service_token_id = $1",
    [row.service_token_id],
  ).catch(() => {
    /* observability, not correctness */
  });

  return {
    analystId: Number(row.analyst_id),
    scopes: row.scopes as Scope[],
    tokenId: Number(row.service_token_id),
  };
}

/**
 * Does this identity carry the scope required?
 *
 * NOTE THE EXPLICIT EMPTY CHECK. `[].every(...)` is TRUE in JavaScript, so a
 * scopeless token would pass a naively written "has every required scope"
 * test while a properly scoped one could fail. The database refuses to store
 * an empty scope array for the same reason; this is the second lock.
 */
export function hasScope(identity: TokenIdentity, required: Scope): boolean {
  return identity.scopes.length > 0 && identity.scopes.includes(required);
}

/** Turn a token off. Takes effect on the very next request. */
export async function revokeToken(tokenId: number): Promise<boolean> {
  const rows = await query<{ service_token_id: string }>(
    `UPDATE service_token
        SET revoked_at = now()
      WHERE service_token_id = $1
        AND revoked_at IS NULL
    RETURNING service_token_id`,
    [tokenId],
  );
  return rows.length > 0;
}

/** The tokens an analyst holds. Never includes anything secret. */
export async function listTokens(analystId: number) {
  return query<{
    service_token_id: string;
    token_prefix: string;
    label: string;
    scopes: string[];
    issued_at: Date;
    expires_at: Date | null;
    revoked_at: Date | null;
    last_used_at: Date | null;
  }>(
    `SELECT service_token_id, token_prefix, label, scopes,
            issued_at, expires_at, revoked_at, last_used_at
       FROM service_token
      WHERE analyst_id = $1
      ORDER BY issued_at DESC`,
    [analystId],
  );
}
