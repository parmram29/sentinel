
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { query } from "../02-data/pool.js";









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
  
  token: string;
  prefix: string;
  tokenId: number;
}


function digest(raw: string): Buffer {
  return createHash("sha256").update(raw, "utf8").digest();
}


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

  
  
  
  if (!timingSafeEqual(row.token_digest, digest(raw))) return null;

  
  
  
  void query(
    "UPDATE service_token SET last_used_at = now() WHERE service_token_id = $1",
    [row.service_token_id],
  ).catch(() => {
    
  });

  return {
    analystId: Number(row.analyst_id),
    scopes: row.scopes as Scope[],
    tokenId: Number(row.service_token_id),
  };
}


export function hasScope(identity: TokenIdentity, required: Scope): boolean {
  return identity.scopes.length > 0 && identity.scopes.includes(required);
}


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
