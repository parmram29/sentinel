
// A tenant, not the operator - see auth-client.ts for that one. Kept as a
// separate module rather than added to auth-client.ts for the same reason
// the server keeps tenant-session.ts apart from session.ts: the two
// identities must never become reachable from the same code path by
// accident.

export interface TenantIdentity {
  tenantId: number;
  githubLogin: string;
}

export interface TenantKeyStatus {
  provider: "anthropic" | "qwen" | null;
  configured: boolean;
  keyAddedAt: string | null;
}

export interface TenantHistoryItem {
  ref: string;
  startedAt: string;
  sourceLabel: string | null;
  verdict: string | null;
  clean: boolean | null;
  weaknessCount: number;
  criticalCount: number;
  costUsd: number | null;
}

export interface TenantHistoryPage {
  total: number;
  items: TenantHistoryItem[];
  available: boolean;
  hasMore?: boolean;
  nextOffset?: number;
  note?: string;
}

async function readError(res: Response, fallback: string): Promise<string> {
  try {
    const body = await res.json();
    return typeof body?.error === "string" ? body.error : fallback;
  } catch {
    return fallback;
  }
}


export const TENANT_LOGIN_URL = "/api/tenant/github/login";


export async function currentTenant(): Promise<TenantIdentity | null> {
  try {
    const res = await fetch("/api/tenant/me", { credentials: "same-origin" });
    if (!res.ok) return null;
    return (await res.json()) as TenantIdentity;
  } catch {
    return null;
  }
}


export async function tenantSignOut(): Promise<void> {
  await fetch("/api/tenant/logout", {
    method: "POST",
    credentials: "same-origin",
  }).catch(() => {

  });
}


export async function tenantKeyStatus(): Promise<TenantKeyStatus> {
  const res = await fetch("/api/tenant/key", { credentials: "same-origin" });
  if (!res.ok) throw new Error(await readError(res, "Could not read key status."));
  return (await res.json()) as TenantKeyStatus;
}


export async function setTenantKey(
  provider: "anthropic" | "qwen",
  apiKey: string,
): Promise<{ provider: string; configured: true }> {
  const res = await fetch("/api/tenant/key", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ provider, apiKey }),
  });
  if (!res.ok) throw new Error(await readError(res, "Could not save the key."));
  return res.json();
}


export async function clearTenantKey(): Promise<void> {
  const res = await fetch("/api/tenant/key", {
    method: "DELETE",
    credentials: "same-origin",
  });
  if (!res.ok) throw new Error(await readError(res, "Could not clear the key."));
}


export async function tenantHistory(limit = 25, offset = 0): Promise<TenantHistoryPage> {
  const res = await fetch(`/api/tenant/history?limit=${limit}&offset=${offset}`, {
    credentials: "same-origin",
  });
  if (!res.ok) throw new Error(await readError(res, "Could not load history."));
  return res.json();
}


export async function tenantHistoryItem(
  ref: string,
): Promise<{ ref: string } & import("../types").AuditResult> {
  const res = await fetch(`/api/tenant/history/${encodeURIComponent(ref)}`, {
    credentials: "same-origin",
  });
  if (!res.ok) throw new Error(await readError(res, "Could not load that inspection."));
  return res.json();
}


export async function triageTenantWeakness(
  weaknessIdentityId: number,
  triage: "false_positive" | "accepted",
  note?: string,
): Promise<{ weaknessIdentityId: number; triage: string }> {
  const res = await fetch(`/api/tenant/weakness/${weaknessIdentityId}/triage`, {
    method: "PATCH",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ triage, ...(note ? { note } : {}) }),
  });
  if (!res.ok) throw new Error(await readError(res, "Could not save that decision."));
  return res.json();
}
