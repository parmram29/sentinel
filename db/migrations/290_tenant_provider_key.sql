-- ===========================================================================
--  290  TENANT PROVIDER KEY - bring-your-own-key, stored encrypted
-- ===========================================================================
--
--  WHY THIS IS OPTIONAL, NOT A SECOND REQUIRED STEP OF SIGNING UP
--    Phase 2 (270) already built the other half of "both, tenant's
--    choice": a per-tenant quota funded by the operator's own key. A
--    tenant who never visits this table just uses that quota. These
--    three columns exist only for the tenant who prefers to bring their
--    own key instead - hence all three nullable, and nothing here is
--    NOT NULL.
--
--  WHY ENCRYPTED, NOT HASHED LIKE analyst.secret_digest OR access_grant's
--  token_digest
--    Those exist to PROVE a secret was presented, never to produce it
--    again - a digest cannot be reversed, which is exactly right for a
--    password or a session token. A provider API key has to be sent to
--    the provider on every audit call, in full, so it must be
--    recoverable. That makes it the first secret this codebase stores
--    that is not a digest - see 05-auth/tenant-keys.ts for the actual
--    encrypt/decrypt and why AES-256-GCM.
--
--  WHY encrypted_key IS ONE bytea COLUMN, NOT iv/ciphertext/tag SEPARATELY
--    An AEAD cipher's nonce and authentication tag are only useful
--    alongside the exact ciphertext they were produced with - splitting
--    them into three columns buys nothing and risks one being updated
--    without the other two, silently breaking decryption. Packed
--    together, there is only one value to read, store, and keep in sync.
--
--  WHY NO CHECK TYING provider/encrypted_key TOGETHER, UNLIKE 270's
--  tenant_monthly CHECK
--    270's CHECK stops a scope and its owner disagreeing, because a
--    budget row with a mismatched tenant is actively dangerous - money
--    belonging to the wrong identity. A tenant row with provider set but
--    encrypted_key NULL (or the reverse) is merely incomplete, not
--    dangerous: 05-auth/tenant-keys.ts's own lookup already has to treat
--    "no key configured" as the common case, so it treats "half
--    configured" the same way rather than needing the database to
--    forbid a state the application already handles.

ALTER TABLE tenant
  ADD COLUMN provider      text,
  ADD COLUMN encrypted_key bytea,
  ADD COLUMN key_added_at  timestamptz;

-- 'anthropic' | 'qwen' - the same provider names 01-config/env.ts already
-- uses (providerFor()), so a tenant's own choice is read the same way the
-- operator's AI_PROVIDER already is, not translated between two
-- vocabularies.
ALTER TABLE tenant
  ADD CONSTRAINT ck_tenant_key_provider
      CHECK (provider IS NULL OR provider IN ('anthropic', 'qwen'));
