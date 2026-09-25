


export const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", ".next", "build", ".cache",
  "__pycache__", ".venv", "venv", ".idea", ".vscode",
]);


export const SKIP_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
  ".woff", ".woff2", ".ttf", ".eot",
  ".mp4", ".mp3", ".zip", ".tar", ".gz",
  ".lock", ".map",
]);


export const SKIP_NAMES = new Set([
  ".ds_store", "thumbs.db", "desktop.ini", ".localized",
  ".env", ".env.local", ".env.production", ".env.development", ".env.test",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".npmrc", ".netrc",
  "credentials", "secrets.json",
]);


export const SECRET_EXTS = new Set([
  ".pem", ".key", ".p12", ".pfx", ".keystore", ".jks",
]);


export const MAX_UPLOAD_BYTES = 5_000_000;


export function looksBinary(text: string): boolean {
  const sample = text.slice(0, 2000);
  if (sample.includes("\u0000")) return true; 
  if (sample.length === 0) return false;

  
  let odd = 0;
  for (const ch of sample) {
    const c = ch.charCodeAt(0);
    if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffd) odd++;
  }
  return odd / sample.length > 0.05;
}


export function shouldSkipByName(
  path: string,
  name: string,
  size: number,
): boolean {
  const lower = name.toLowerCase();
  const ext = "." + lower.split(".").pop();

  if (path.split("/").some((p) => SKIP_DIRS.has(p))) return true;
  if (SKIP_NAMES.has(lower)) return true;
  
  if (lower.startsWith(".env.")) return true;
  if (SKIP_EXTS.has(ext) || SECRET_EXTS.has(ext)) return true;
  if (size > MAX_UPLOAD_BYTES) return true;

  return false;
}
