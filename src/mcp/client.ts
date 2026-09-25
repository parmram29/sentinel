

const DEFAULT_BASE = "http://127.0.0.1:3000";

export class SentinelError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly hint?: string,
  ) {
    super(message);
  }
}

function baseUrl(): string {
  return (process.env.SENTINEL_API_URL || DEFAULT_BASE).replace(/\/+$/, "");
}

function token(): string {
  const raw = process.env.SENTINEL_TOKEN?.trim();
  if (!raw) {
    throw new SentinelError(
      "SENTINEL_TOKEN is not set.",
      0,
      "Mint one with `npm run token -- --label \"claude\" --scopes audit:run,audit:read` " +
        "and put it in the MCP client's env block. Never commit it.",
    );
  }
  return raw;
}


export async function apiCall<T>(
  path: string,
  init: { method: "GET" | "POST"; body?: unknown } = { method: "GET" },
): Promise<T> {
  const url = `${baseUrl()}${path}`;

  let response: Response;
  try {
    response = await fetch(url, {
      method: init.method,
      headers: {
        Authorization: `Bearer ${token()}`,
        ...(init.body ? { "Content-Type": "application/json" } : {}),
      },
      body: init.body ? JSON.stringify(init.body) : undefined,
      signal: AbortSignal.timeout(180_000),
    });
  } catch (err) {
    if (err instanceof SentinelError) throw err;
    const reason = err instanceof Error ? err.message : String(err);
    throw new SentinelError(
      `Could not reach Sentinel at ${baseUrl()}: ${reason}`,
      0,
      "Check the server is running (`npm run dev`) and that SENTINEL_API_URL " +
        "points at it. A local server usually listens on http://127.0.0.1:3000.",
    );
  }

  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new SentinelError(
      `Sentinel returned ${response.status}: ${text.slice(0, 400)}`,
      response.status,
      hintFor(response.status),
    );
  }

  return (await response.json()) as T;
}


function hintFor(status: number): string | undefined {
  switch (status) {
    case 401:
      return "The token was rejected. It may be revoked or expired. Ask the operator to mint a new one.";
    case 403:
      return "The token is valid but lacks the scope for this operation. Scopes are fixed at mint time and cannot be widened at runtime.";
    case 429:
      return "Rate limited. Wait before retrying, and avoid auditing many files in a tight loop.";
    case 402:
      return "The spend budget for this period is exhausted. Nothing will succeed until it resets or the ceiling is raised.";
    case 413:
      return "The payload is too large. Send one file, or a smaller portion of it.";
    default:
      return status >= 500
        ? "Server-side failure. Retrying once is reasonable; repeated failures need the operator."
        : undefined;
  }
}
