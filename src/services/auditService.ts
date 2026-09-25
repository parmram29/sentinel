import { AuditResult, CliExecutionResult } from "../types";

const CREDENTIALS: RequestCredentials = "same-origin";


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


export interface AuditUsage {
  costUsd: number;
  inputTokens: number;
  outputTokens: number;
  model: string;
}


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
    
    const retryAfter = response.headers.get("Retry-After");
    const retryAfterMs = retryAfter ? Number(retryAfter) * 1000 : null;
    throw new AuditHttpError(message, response.status, Number.isFinite(retryAfterMs) ? retryAfterMs : null);
  }

  
  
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
