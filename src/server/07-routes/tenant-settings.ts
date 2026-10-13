
/**
 * ===========================================================================
 *  TENANT ACCOUNT SELF-SERVICE (7.x) - a tenant's own key, and leaving
 * ===========================================================================
 *
 *  WHY THE KEY RESPONSE NEVER ECHOES THE KEY BACK
 *    Not even on the request that just set it. The only honest answer to
 *    "what key do I have configured" is which provider and whether one
 *    exists - showing the key again would mean either storing it
 *    somewhere it could be read back in plaintext (defeating 290's whole
 *    reason for encrypting it) or decrypting it just to display it,
 *    which is attack surface this route has no reason to carry.
 *
 *  WHY NO VALIDATION AGAINST THE PROVIDER BEYOND IT BEING WELL-FORMED
 *    This route cannot tell a real key from a typo without calling the
 *    provider, and doing that on every save would mean spending the
 *    tenant's own money (or failing confusingly if they have none yet)
 *    just to accept a value. The first real signal that a stored key is
 *    good or bad is the first audit that uses it - acquireBudget/
 *    runAudit already surface that failure normally, same as a wrong
 *    operator key would.
 *
 *  WHY deleted_at IS SET BEFORE THE DELETE IS EVEN ATTEMPTED
 *    260/270 gave weakness_identity/inspection ON DELETE CASCADE and
 *    spend_window ON DELETE RESTRICT for exactly this moment: a tenant
 *    with no billing history deletes cleanly in one statement, their
 *    findings going with them, no manual step. One with real spend
 *    history hits the RESTRICT and the DELETE fails outright - caught
 *    here and turned into a clear message, not swallowed. But that
 *    tenant asked to leave regardless of whether the hard delete can
 *    finish today, so deleted_at (250) is set FIRST, unconditionally -
 *    resolveTenantSession already refuses a session for a
 *    deleted_at-tombstoned tenant, so "stuck behind the RESTRICT" still
 *    means signed out immediately, not "deletion silently did nothing."
 *
 *  EDIT THIS FILE WHEN
 *    - the archival tool for a tenant's billing history is built - this
 *      route only detects that it is needed, it does not perform it.
 */
import type { Request, Response } from "express";
import { query } from "../02-data/pool.js";
import { encryptApiKey, hasTenantKeyEncryption } from "../05-auth/tenant-keys.js";
import { clearTenantSessionCookie } from "../05-auth/tenant-session.js";

const VALID_PROVIDERS = new Set(["anthropic", "qwen"]);
const MAX_KEY_LENGTH = 500;

function isSecureRequest(req: Request): boolean {
  return req.secure || req.protocol === "https";
}

// What the settings screen needs to render without ever asking for the
// key itself back - see the header comment for why that's never an
// option. "configured" is derived from provider rather than stored as
// its own column: the two can never disagree.
export async function tenantKeyStatusRoute(req: Request, res: Response) {
  const tenantId = req.tenant!.tenantId;

  const rows = await query<{ provider: string | null; key_added_at: string | null }>(
    "SELECT provider, key_added_at FROM tenant WHERE tenant_id = $1",
    [tenantId],
  );
  const row = rows[0];

  res.json({
    provider: row?.provider ?? null,
    configured: Boolean(row?.provider),
    keyAddedAt: row?.key_added_at ?? null,
  });
}

export async function setTenantKeyRoute(req: Request, res: Response) {
  if (!hasTenantKeyEncryption()) {
    return res.status(503).json({
      error: "Bring-your-own-key is not configured on this server.",
    });
  }

  const tenantId = req.tenant!.tenantId;
  const provider = typeof req.body?.provider === "string" ? req.body.provider : "";
  const apiKey = typeof req.body?.apiKey === "string" ? req.body.apiKey.trim() : "";

  if (!VALID_PROVIDERS.has(provider)) {
    return res.status(400).json({
      error: `provider must be one of: ${Array.from(VALID_PROVIDERS).join(", ")}.`,
    });
  }
  if (!apiKey) {
    return res.status(400).json({ error: "apiKey is required." });
  }
  if (apiKey.length > MAX_KEY_LENGTH) {
    return res.status(400).json({ error: `apiKey must be under ${MAX_KEY_LENGTH} characters.` });
  }

  const encrypted = encryptApiKey(apiKey);

  await query(
    `UPDATE tenant
        SET provider      = $1
          , encrypted_key = $2
          , key_added_at  = now()
      WHERE tenant_id = $3`,
    [provider, encrypted, tenantId],
  );

  res.json({ provider, configured: true });
}


export async function clearTenantKeyRoute(req: Request, res: Response) {
  const tenantId = req.tenant!.tenantId;

  await query(
    `UPDATE tenant
        SET provider      = NULL
          , encrypted_key = NULL
          , key_added_at  = NULL
      WHERE tenant_id = $1`,
    [tenantId],
  );

  res.json({ configured: false });
}


export async function deleteTenantAccountRoute(req: Request, res: Response) {
  const tenantId = req.tenant!.tenantId;

  // Set regardless of what happens next - see the header comment. A
  // tenant stuck behind the RESTRICT below is still signed out from this
  // point on, even though their row survives.
  await query("UPDATE tenant SET deleted_at = now() WHERE tenant_id = $1", [tenantId]);

  try {
    const rows = await query<{ tenant_id: string }>(
      "DELETE FROM tenant WHERE tenant_id = $1 RETURNING tenant_id",
      [tenantId],
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: "No such account." });
    }
  } catch (err: unknown) {
    const pgErr = err as { code?: string; constraint?: string };
    if (pgErr?.code === "23503" && pgErr?.constraint === "fk_spend_window_tenant") {
      res.setHeader("Set-Cookie", clearTenantSessionCookie(isSecureRequest(req)));
      return res.status(409).json({
        error:
          "Your account has billing history that must be archived before it can be " +
          "fully deleted. You have been signed out; contact the operator to finish this.",
        pendingDeletion: true,
      });
    }
    throw err;
  }

  res.setHeader("Set-Cookie", clearTenantSessionCookie(isSecureRequest(req)));
  res.json({ deleted: true });
}
