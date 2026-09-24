/**
 * ===========================================================================
 *  C3.1  UPLOAD FILTERS - decide what must never reach the model
 * ===========================================================================
 *
 *  WHY THIS IS A SEPARATE, REACT-FREE FILE
 *    It is pure logic with no UI in it, so it can be reasoned about and tested
 *    on its own. Given what it protects against, that is worth the file.
 *
 *  THE BUG IT EXISTS FOR
 *    The original filter matched by EXTENSION only. Splitting a dotfile on "."
 *    yields the whole name - ".env" has "extension" ".env" - so no extension
 *    list could ever match one. The result:
 *
 *      uploading your own project folder sent your .env file, containing your
 *      database service-role key and your API keys, to a third-party AI model.
 *      As part of a security audit.
 *
 *  THREE LAYERS, EACH CATCHING WHAT THE OTHERS CANNOT
 *    1. SKIP_DIRS / SKIP_EXTS     bulk noise: dependencies, images, build output
 *    2. SKIP_NAMES / SECRET_EXTS  exact names and key material
 *    3. looksBinary()             reads the CONTENT
 *
 *    Layer 3 is the one that matters. Layers 1 and 2 are LISTS, and lists only
 *    catch what someone remembered to write down. Layer 3 asks a question
 *    about the file itself, so it catches what nobody anticipated.
 *
 *    When you build a filter, always include at least one layer that reasons
 *    from properties rather than from a list.
 *
 *  EDIT THIS FILE WHEN
 *    - a new kind of credential file should be excluded (SKIP_NAMES)
 *    - a legitimate file type is being wrongly skipped
 */

/** Directories that are never worth auditing and are usually enormous. */
export const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", ".next", "build", ".cache",
  "__pycache__", ".venv", "venv", ".idea", ".vscode",
]);

/** Binary or generated formats with nothing to audit. */
export const SKIP_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
  ".woff", ".woff2", ".ttf", ".eot",
  ".mp4", ".mp3", ".zip", ".tar", ".gz",
  ".lock", ".map",
]);

/**
 * Matched by exact name rather than extension - see the header for why an
 * extension list can never catch these.
 *
 * Two different reasons to skip, both important:
 *   - OS and editor noise (.DS_Store, Thumbs.db) is binary, and produces the
 *     mojibake that first made this list necessary.
 *   - Credential files are far worse than noise.
 */
export const SKIP_NAMES = new Set([
  ".ds_store", "thumbs.db", "desktop.ini", ".localized",
  ".env", ".env.local", ".env.production", ".env.development", ".env.test",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".npmrc", ".netrc",
  "credentials", "secrets.json",
]);

/** Private keys and keystores. */
export const SECRET_EXTS = new Set([
  ".pem", ".key", ".p12", ".pfx", ".keystore", ".jks",
]);

/**
 * The per-file ceiling at UPLOAD, in bytes. It is matched to the operator audit
 * cap (MAX_PAYLOAD, 5,000,000 chars ~ 5 MB) on purpose: a file the auditor could
 * accept must not be dropped here before it ever gets there. The old 100 KB
 * value predated multi-megabyte payloads and silently skipped large but
 * legitimate source (minified bundles, generated clients, vendored single
 * files) that the audit path now handles fine. Binaries and dependency dirs are
 * still excluded by the layers above - this bound is only about size, and a
 * genuinely enormous file is still cheaper to skip than to tokenize.
 */
export const MAX_UPLOAD_BYTES = 5_000_000;

/**
 * Does this content read as binary?
 *
 * Binary files contain NUL bytes and a high proportion of non-printable
 * characters; no source file does. This matters beyond cosmetics - binary
 * bytes read as text become invalid sequences a provider can reject outright,
 * taking the whole request down rather than just the offending file.
 *
 * BIG-O: O(1). It samples the first 2,000 characters and stops. A 10 MB file
 * costs exactly what a 2 KB file costs, because the first paragraph already
 * tells you the answer.
 */
export function looksBinary(text: string): boolean {
  const sample = text.slice(0, 2000);
  if (sample.includes("\u0000")) return true; // NUL - never in source text
  if (sample.length === 0) return false;

  // Count control characters other than tab, newline, carriage return.
  let odd = 0;
  for (const ch of sample) {
    const c = ch.charCodeAt(0);
    if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffd) odd++;
  }
  return odd / sample.length > 0.05;
}

/**
 * Should this file be skipped, based on its path and size alone?
 * Content is checked separately, after the file has been read.
 */
export function shouldSkipByName(
  path: string,
  name: string,
  size: number,
): boolean {
  const lower = name.toLowerCase();
  const ext = "." + lower.split(".").pop();

  if (path.split("/").some((p) => SKIP_DIRS.has(p))) return true;
  if (SKIP_NAMES.has(lower)) return true;
  // Catches .env.staging and any other suffix nobody listed.
  if (lower.startsWith(".env.")) return true;
  if (SKIP_EXTS.has(ext) || SECRET_EXTS.has(ext)) return true;
  if (size > MAX_UPLOAD_BYTES) return true;

  return false;
}
