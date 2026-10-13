
/**
 * ===========================================================================
 *  TENANT PROVIDER KEY - encrypting the first secret this app must recover
 * ===========================================================================
 *
 *  WHY THIS IS THE ONLY ENCRYPTION IN THE CODEBASE, NOT ANOTHER DIGEST
 *    Every other secret here (analyst.secret_digest, access_grant's and
 *    tenant_access_grant's token_digest) is hashed, one-way, because the
 *    only question ever asked of it is "does this match". A tenant's own
 *    provider key has to be sent to the provider, in full, on every
 *    audit call that uses it - the question is "what IS it", which a
 *    digest cannot answer. That makes this the first secret in the
 *    codebase that must be recoverable, so it is encrypted rather than
 *    hashed.
 *
 *  WHY AES-256-GCM, SPECIFICALLY
 *    AEAD (authenticated encryption with associated data): decryption
 *    fails loudly if the ciphertext was altered, rather than quietly
 *    returning garbage that gets sent to a provider as someone's API
 *    key. A non-AEAD mode (plain AES-CBC, say) would decrypt tampered
 *    bytes into tampered plaintext with no signal anything was wrong.
 *
 *  THE PACKED FORMAT: iv (12 bytes) + authTag (16 bytes) + ciphertext
 *    One bytea column (290), not three. A GCM tag and nonce are only
 *    meaningful alongside the exact ciphertext they were produced with;
 *    splitting them across columns risks one being updated without the
 *    other two, which breaks decryption in a way that looks like
 *    corruption rather than the schema mistake it actually was.
 *    12 bytes is the standard, recommended GCM nonce size - anything
 *    else works but trades away a guarantee the standard size gives for
 *    free.
 *
 *  WHY TENANT_KEY_ENCRYPTION_KEY IS READ INTERNALLY, NOT PASSED IN
 *    Same pattern as app-auth.ts's privateKey(): one configured secret,
 *    read from process.env at the point of use, not threaded through
 *    every caller's argument list.
 *
 *  EDIT THIS FILE WHEN
 *    - key rotation is needed (today: one key, no versioning - rotating
 *      TENANT_KEY_ENCRYPTION_KEY would make every existing encrypted_key
 *      undecryptable, which is a real migration, not a config change).
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { query } from "../02-data/pool.js";

const ALGORITHM = "aes-256-gcm";
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const KEY_BYTES = 32;

export function hasTenantKeyEncryption(): boolean {
  return Boolean(process.env.TENANT_KEY_ENCRYPTION_KEY);
}

function masterKey(): Buffer {
  const raw = process.env.TENANT_KEY_ENCRYPTION_KEY?.trim();
  if (!raw) throw new Error("TENANT_KEY_ENCRYPTION_KEY not configured.");

  const key = Buffer.from(raw, "base64");
  if (key.length !== KEY_BYTES) {
    throw new Error(
      `TENANT_KEY_ENCRYPTION_KEY must decode (as base64) to exactly ${KEY_BYTES} bytes, ` +
        `got ${key.length}.`,
    );
  }
  return key;
}

export function encryptApiKey(plaintext: string): Buffer {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv(ALGORITHM, masterKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return Buffer.concat([iv, authTag, ciphertext]);
}

export function decryptApiKey(packed: Buffer): string {
  if (packed.length < IV_BYTES + AUTH_TAG_BYTES) {
    throw new Error("Encrypted key is too short to contain an iv and auth tag.");
  }

  const iv = packed.subarray(0, IV_BYTES);
  const authTag = packed.subarray(IV_BYTES, IV_BYTES + AUTH_TAG_BYTES);
  const ciphertext = packed.subarray(IV_BYTES + AUTH_TAG_BYTES);

  const decipher = createDecipheriv(ALGORITHM, masterKey(), iv);
  decipher.setAuthTag(authTag);

  // Throws here - not a boolean return - if the tag does not match: a
  // tampered or corrupted row must fail loudly rather than hand back
  // whatever garbage bytes decrypted to.
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}


export interface TenantProviderKey {
  provider: "anthropic" | "qwen";
  apiKey: string;
}

// The one place the audit route needs to ask "does this tenant bring
// their own key, and if so what is it" - reads 290's columns and
// decrypts in one step, so a caller never handles encrypted_key raw.
export async function tenantProviderKey(tenantId: number): Promise<TenantProviderKey | null> {
  const rows = await query<{ provider: string | null; encrypted_key: Buffer | null }>(
    "SELECT provider, encrypted_key FROM tenant WHERE tenant_id = $1",
    [tenantId],
  );
  const row = rows[0];
  if (!row?.provider || !row.encrypted_key) return null;

  return {
    provider: row.provider as "anthropic" | "qwen",
    apiKey: decryptApiKey(row.encrypted_key),
  };
}
