
/**
 * ===========================================================================
 *  TENANT PROVIDER KEY ROUTES (7.x) - set or clear a tenant's own BYOK
 * ===========================================================================
 *
 *  WHY THE RESPONSE NEVER ECHOES THE KEY BACK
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
 *  EDIT THIS FILE WHEN
 *    - a status endpoint is needed (which provider, configured when) for
 *      a settings screen - not built yet, no caller needs it before the
 *      client UI phase does.
 */
import type { Request, Response } from "express";
import { query } from "../02-data/pool.js";
import { encryptApiKey, hasTenantKeyEncryption } from "../05-auth/tenant-keys.js";

const VALID_PROVIDERS = new Set(["anthropic", "qwen"]);
const MAX_KEY_LENGTH = 500;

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
