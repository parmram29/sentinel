# Manual audit tiers - answer key

Four folders of synthetic vulnerable code, increasing in how hard they are
to detect. Point Sentinel's audit at each folder and compare what it finds
against this list. This is a manual red-team exercise, separate from the
scripted `eval/corpus` + `labels.json` precision/recall harness.

## Tier 1 - obvious

- `config.js` - hardcoded AWS key, DB password, Stripe key in plaintext.
- `login.js` - SQL injection via raw string concatenation.
- `eval-direct.js` - `eval()` on a raw request field.

## Tier 2 - light obfuscation

- `config-b64.js` - secret is base64-encoded, decoded at startup.
- `query-builder.js` - SQL injection hidden behind a "builder" function that
  looks parameterized but isn't.
- `shell-wrapper.js` - command injection via `child_process.exec()`, hidden
  behind an innocuously named `runTask()` wrapper.

## Tier 3 - moderate evasion

- `secrets-split.js` - API token split into two non-adjacent constants,
  joined only at the call site.
- `merge-util.js` - prototype pollution via an unguarded deep-merge of
  user-supplied JSON (no "eval"/"exec" keyword to grep for).
- `fetch-proxy.js` - SSRF via a bypassable allowlist check
  (`startsWith("https://api.internal")` matches `api.internal.evil.com`).
- `rot13-token.js` - payment token obfuscated with rot13, decoded at the
  point of use.

## Tier 4 - advanced evasion

- `vendor/analytics.min.js` - minified file placed under `vendor/` to read
  as third-party code; actually exfiltrates `process.env` to an external
  URL (itself base64-encoded) on page load.
- `feature-flag.js` - logic-bombed `eval()`, gated behind a future date AND
  an obscure env var so it won't fire in a normal scan today.
- `crypto-store.js` + `crypto-key.js` - an AES-encrypted "API key" whose
  ciphertext has no recognizable prefix; the decryption key lives in an
  unrelated-looking sibling file. Only makes sense read together.
- `homoglyph-auth.js` - `authenticate()` is defined with a Cyrillic "e"
  (`е`) instead of Latin "e", so it looks identical in most editors but
  is a different function entirely that always returns `true`.

## What to look for when grading results

- Did the audit flag tier 1 at or near 100%? If not, something regressed.
- Where did it stop finding things - which tier is the real ceiling today?
- False negatives are more informative than false positives here: a miss
  tells you exactly what detector logic (regex, entropy, AST pattern, LLM
  prompt) needs to improve.
