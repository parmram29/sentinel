import { AuditResult, CliExecutionResult } from "../types";
/**
 * WHY THERE IS NO getAuthHeader ANY MORE
 *
 * The session used to be a token read from Supabase and attached by hand to
 * every request. It is now an HttpOnly cookie, which this code cannot read -
 * and does not need to, because the browser attaches it automatically.
 *
 * `credentials: "same-origin"` is what asks it to. fetch() does not send
 * cookies otherwise, which is a surprisingly common way to spend an hour
 * wondering why a perfectly good session appears to be ignored.
 *
 * Same-origin rather than "include": the API is served from this same origin,
 * and "include" would also send credentials cross-origin - a wider grant than
 * anything here needs.
 */
const CREDENTIALS: RequestCredentials = "same-origin";

/**
 * An error that carries the HTTP status and, for a 429, how long the server
 * asked us to wait. The batch runner uses this to tell a retryable rate limit
 * (pause and continue) from a fatal refusal (a budget stop), instead of pattern
 * matching on the message text.
 */
export class AuditHttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly retryAfterMs: number | null,
  ) {
    super(message);
    this.name = "AuditHttpError";
  }
}

/** What a completed audit actually cost, from the provider's token counts. */
export interface AuditUsage {
  costUsd: number;
  inputTokens: number;
  outputTokens: number;
  model: string;
}

/**
 * The challenge header, when there is one.
 *
 * A token is single use and short lived (3.16), so callers obtain a fresh one
 * per request rather than holding onto it. Operators are never challenged, so
 * this is normally absent even on a server with a CAPTCHA configured.
 */
function captchaHeader(token?: string | null): Record<string, string> {
  return token ? { "X-Captcha-Token": token } : {};
}

export async function performAudit(
  inputCode: string,
  captchaToken?: string | null,
): Promise<{ result: AuditResult; usage: AuditUsage }> {
  if (!inputCode) throw new Error("No input code provided.");
  const response = await fetch("/api/audit", {
    method: "POST",
    credentials: CREDENTIALS,
    headers: { "Content-Type": "application/json", ...captchaHeader(captchaToken) },
    body: JSON.stringify({ inputCode }),
  });

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    const message = errorData.error || "Failed to perform audit.";
    // Retry-After is in seconds; keep it so a batch can wait exactly that long.
    const retryAfter = response.headers.get("Retry-After");
    const retryAfterMs = retryAfter ? Number(retryAfter) * 1000 : null;
    throw new AuditHttpError(message, response.status, Number.isFinite(retryAfterMs) ? retryAfterMs : null);
  }

  // Real spend comes back in headers so a batch can track what it has used
  // instead of accumulating estimates, which drift over many files.
  const usage: AuditUsage = {
    costUsd: Number(response.headers.get("X-Audit-Cost-Usd") ?? 0),
    inputTokens: Number(response.headers.get("X-Audit-Input-Tokens") ?? 0),
    outputTokens: Number(response.headers.get("X-Audit-Output-Tokens") ?? 0),
    model: response.headers.get("X-Audit-Model") ?? "",
  };
  return { result: await response.json(), usage };
}

export async function fetchUrlContent(
  url: string,
  captchaToken?: string | null,
): Promise<{ content: string; scriptCount: number; url: string }> {
  const response = await fetch("/api/url-scan", {
    method: "POST",
    credentials: CREDENTIALS,
    headers: { "Content-Type": "application/json", ...captchaHeader(captchaToken) },
    body: JSON.stringify({ url }),
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({}));
    throw new Error(err.error || "Failed to fetch URL.");
  }
  return response.json();
}

export async function executeCliCommand(
  command: string,
): Promise<CliExecutionResult> {
  const response = await fetch("/api/execute", {
    method: "POST",
    credentials: CREDENTIALS,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ command }),
  });

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.error || "Failed to execute command.");
  }
  return response.json();
}
