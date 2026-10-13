
import { useEffect, useState } from "react";
import {
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Github,
  Key,
  Loader2,
  LogOut,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import KanaimaMark from "../09-brand/KanaimaMark";
import type { Finding } from "../../types";
import {
  TENANT_LOGIN_URL,
  clearTenantKey,
  setTenantKey,
  tenantHistory,
  tenantHistoryItem,
  tenantKeyStatus,
  triageTenantWeakness,
  type TenantHistoryItem,
  type TenantIdentity,
  type TenantKeyStatus,
} from "../../lib/tenant-client";

interface Props {
  tenant: TenantIdentity | null;
  tenantAuthEnabled: boolean;
  onBack: () => void;
  onSignOut: () => void;
}

const GRAVITY_COLOR: Record<string, string> = {
  CRITICAL: "var(--color-gravity-0)",
  HIGH: "var(--color-gravity-1)",
  MEDIUM: "var(--color-gravity-2)",
  LOW: "var(--color-gravity-3)",
  INFO: "var(--color-gravity-4)",
};

function money(n: number | null): string {
  return n === null ? "-" : `$${n.toFixed(4)}`;
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="border border-line bg-surface p-4">
      <h2 className="mb-3 font-mono text-[10.5px] uppercase tracking-[0.16em] text-muted">
        {title}
      </h2>
      {children}
    </div>
  );
}


// Read once per pageview, same as GitHubPanel's own setupBanner() - every
// tenant-auth.ts redirect (success or not) lands here now (see that
// file's header comment), and a failed sign-in has nowhere else to say
// why: the header's status badge only ever shows a GOOD outcome.
function tenantAuthBanner(): string | null {
  const status = new URLSearchParams(window.location.search).get("tenant_auth");
  switch (status) {
    case null:
    case "signed_in":
      return null;
    case "pending_deletion":
      return "That GitHub account requested deletion. Contact the operator before signing in again.";
    case "state_mismatch":
      return "Sign-in failed a security check - please try again.";
    default:
      return "Could not finish signing in with GitHub.";
  }
}

function SignInCTA({ tenantAuthEnabled, onBack }: { tenantAuthEnabled: boolean; onBack: () => void }) {
  const [banner] = useState(tenantAuthBanner);

  return (
    <div className="min-h-screen bg-ground text-ash font-sans flex flex-col items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <div className="flex flex-col items-center gap-3 mb-8">
          <KanaimaMark size={52} />
          <span className="font-display text-[20px] uppercase leading-none tracking-[-0.01em] text-bone">
            My account
          </span>
        </div>

        {banner && (
          <div className="mb-4 border border-[var(--color-gravity-0)]/40 bg-[var(--color-gravity-0-bg)] px-3 py-2.5 text-[11px] leading-relaxed text-[var(--color-gravity-0)]">
            {banner}
          </div>
        )}

        <div className="rounded-lg border border-line bg-surface p-6 flex flex-col gap-4 text-center">
          {tenantAuthEnabled ? (
            <>
              <p className="text-xs font-mono text-muted leading-relaxed">
                Sign in with GitHub to keep your own scan history across visits and devices,
                and to use your own API key instead of the shared demo budget.
              </p>
              <a
                href={TENANT_LOGIN_URL}
                className="flex items-center justify-center gap-2 px-4 py-2.5 bg-eyeshine hover:bg-eyeshine-dim text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors no-underline"
              >
                <Github className="w-4 h-4" />
                Sign in with GitHub
              </a>
            </>
          ) : (
            <p className="text-xs font-mono text-muted leading-relaxed">
              GitHub sign-in is not configured on this server.
            </p>
          )}
        </div>

        <button
          onClick={onBack}
          className="w-full mt-4 text-[11px] font-mono text-muted hover:text-ash transition-colors"
        >
          {"<- Back"}
        </button>
      </div>
    </div>
  );
}


function KeySettings() {
  const [status, setStatus] = useState<TenantKeyStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [provider, setProvider] = useState<"anthropic" | "qwen">("anthropic");
  const [apiKey, setApiKey] = useState("");
  const [saving, setSaving] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [savedJustNow, setSavedJustNow] = useState(false);

  function load() {
    tenantKeyStatus()
      .then(setStatus)
      .catch((err) => setError(err instanceof Error ? err.message : "Could not load."));
  }

  useEffect(() => {
    load();
  }, []);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await setTenantKey(provider, apiKey);
      setApiKey("");
      setSavedJustNow(true);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the key.");
    } finally {
      setSaving(false);
    }
  }

  async function handleClear() {
    setClearing(true);
    setError(null);
    try {
      await clearTenantKey();
      setSavedJustNow(false);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not clear the key.");
    } finally {
      setClearing(false);
    }
  }

  return (
    <Card title="Bring your own API key">
      <p className="mb-3 font-mono text-[11px] text-muted leading-relaxed">
        Optional. With a key on file, audits you run use it instead of the shared
        budget - your calls, your account. The key is encrypted at rest and is never
        shown again once saved, not even here.
      </p>

      {status && (
        <div className="mb-3 flex items-center gap-2 font-mono text-[11px]">
          {status.configured ? (
            <>
              <CheckCircle2 className="w-3.5 h-3.5 text-eyeshine" />
              <span className="text-bone">
                {status.provider} key configured
                {status.keyAddedAt ? ` - ${new Date(status.keyAddedAt).toLocaleDateString()}` : ""}
              </span>
            </>
          ) : (
            <span className="text-muted">No key configured - audits use the shared budget.</span>
          )}
        </div>
      )}

      <form onSubmit={handleSave} className="flex flex-col gap-2.5">
        <div className="flex gap-2">
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value as "anthropic" | "qwen")}
            className="px-2.5 py-2 bg-ground border border-line rounded font-mono text-xs text-bone focus:outline-none focus:border-eyeshine-dim"
          >
            <option value="anthropic">Anthropic</option>
            <option value="qwen">Qwen</option>
          </select>
          <input
            type="password"
            value={apiKey}
            onChange={(e) => {
              setApiKey(e.target.value);
              setSavedJustNow(false);
            }}
            placeholder="API key"
            autoComplete="off"
            className="flex-1 px-3 py-2 bg-ground border border-line rounded font-mono text-xs text-bone focus:outline-none focus:border-eyeshine-dim"
          />
        </div>

        {error && (
          <p className="text-[11px] font-mono text-[var(--color-gravity-0)]">{error}</p>
        )}
        {savedJustNow && (
          <p className="text-[11px] font-mono text-eyeshine">Saved.</p>
        )}

        <div className="flex gap-2">
          <button
            type="submit"
            disabled={saving || !apiKey.trim()}
            className="flex items-center gap-1.5 px-3 py-2 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-mono text-[11px] uppercase tracking-wider font-semibold rounded transition-colors"
          >
            {saving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Key className="w-3.5 h-3.5" />}
            Save
          </button>
          {status?.configured && (
            <button
              type="button"
              onClick={() => void handleClear()}
              disabled={clearing}
              className="flex items-center gap-1.5 px-3 py-2 bg-raised hover:bg-[var(--color-gravity-0-bg)] text-ash hover:text-[var(--color-gravity-0)] font-mono text-[11px] uppercase tracking-wider rounded border border-line transition-colors"
            >
              {clearing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Trash2 className="w-3.5 h-3.5" />}
              Clear
            </button>
          )}
        </div>
      </form>
    </Card>
  );
}


function FindingRow({ finding, onTriage }: {
  finding: Finding;
  onTriage: (id: number, triage: "false_positive" | "accepted") => Promise<void>;
}) {
  const [busy, setBusy] = useState<"false_positive" | "accepted" | null>(null);
  const id = finding.weaknessIdentityId;

  async function act(triage: "false_positive" | "accepted") {
    if (!id) return;
    setBusy(triage);
    try {
      await onTriage(id, triage);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="border-t border-line-soft py-2.5 first:border-t-0">
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1">
          <span
            className="font-mono text-[10px] uppercase tracking-wider"
            style={{ color: GRAVITY_COLOR[finding.severity] ?? GRAVITY_COLOR.INFO }}
          >
            {finding.severity}
          </span>
          <span className="ml-2 font-mono text-[10px] text-muted">{finding.domain}</span>
          <p className="mt-1 text-xs text-bone">{finding.finding}</p>
        </div>
      </div>

      {id != null && (
        <div className="mt-2 flex items-center gap-2">
          <button
            onClick={() => void act("false_positive")}
            disabled={busy !== null}
            className={`flex items-center gap-1 px-2 py-1 rounded border font-mono text-[10px] uppercase tracking-wider transition-colors ${
              finding.triage === "false_positive"
                ? "border-eyeshine-dim text-eyeshine bg-eyeshine/10"
                : "border-line text-muted hover:text-ash"
            }`}
          >
            {busy === "false_positive" ? <Loader2 className="w-3 h-3 animate-spin" /> : null}
            Not a real issue
          </button>
          <button
            onClick={() => void act("accepted")}
            disabled={busy !== null}
            className={`flex items-center gap-1 px-2 py-1 rounded border font-mono text-[10px] uppercase tracking-wider transition-colors ${
              finding.triage === "accepted"
                ? "border-eyeshine-dim text-eyeshine bg-eyeshine/10"
                : "border-line text-muted hover:text-ash"
            }`}
          >
            {busy === "accepted" ? <Loader2 className="w-3 h-3 animate-spin" /> : null}
            Accept risk
          </button>
        </div>
      )}
    </div>
  );
}


function HistoryList() {
  const [items, setItems] = useState<TenantHistoryItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expandedRef, setExpandedRef] = useState<string | null>(null);
  const [detail, setDetail] = useState<Record<string, Finding[]>>({});
  const [detailLoading, setDetailLoading] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  useEffect(() => {
    tenantHistory(25, 0)
      .then((page) => setItems(page.items))
      .catch((err) => setError(err instanceof Error ? err.message : "Could not load history."));
  }, []);

  async function toggle(ref: string) {
    if (expandedRef === ref) {
      setExpandedRef(null);
      return;
    }
    setExpandedRef(ref);
    if (detail[ref]) return;

    setDetailLoading(ref);
    setDetailError(null);
    try {
      const found = await tenantHistoryItem(ref);
      setDetail((d) => ({ ...d, [ref]: found.findings }));
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Could not load that inspection.");
    } finally {
      setDetailLoading(null);
    }
  }

  async function handleTriage(ref: string, weaknessIdentityId: number, triage: "false_positive" | "accepted") {
    await triageTenantWeakness(weaknessIdentityId, triage);
    setDetail((d) => ({
      ...d,
      [ref]: (d[ref] ?? []).map((f) =>
        f.weaknessIdentityId === weaknessIdentityId ? { ...f, triage } : f,
      ),
    }));
  }

  if (error) {
    return <p className="font-mono text-xs text-[var(--color-gravity-0)]">{error}</p>;
  }
  if (!items) {
    return (
      <div className="flex items-center gap-2 font-mono text-xs text-muted">
        <Loader2 className="h-4 w-4 animate-spin" />
        Loading...
      </div>
    );
  }
  if (items.length === 0) {
    return <p className="font-mono text-xs text-muted">No audits recorded yet under this account.</p>;
  }

  return (
    <div className="flex flex-col divide-y divide-line-soft">
      {items.map((item) => (
        <div key={item.ref}>
          <button
            onClick={() => void toggle(item.ref)}
            className="w-full flex items-center justify-between gap-3 py-2 font-mono text-[11px] text-left"
          >
            <div className="flex items-center gap-2">
              {expandedRef === item.ref ? (
                <ChevronDown className="w-3.5 h-3.5 text-muted shrink-0" />
              ) : (
                <ChevronRight className="w-3.5 h-3.5 text-muted shrink-0" />
              )}
              <span className="text-muted">{new Date(item.startedAt).toLocaleString()}</span>
              <span className="text-ash">{item.sourceLabel ?? "payload"}</span>
            </div>
            <div className="flex items-center gap-3">
              {item.criticalCount > 0 && (
                <span className="text-[var(--color-gravity-0)]">{item.criticalCount} critical</span>
              )}
              <span className="text-muted">{item.weaknessCount} findings</span>
              {item.costUsd !== null && <span className="text-muted">{money(item.costUsd)}</span>}
            </div>
          </button>

          {expandedRef === item.ref && (
            <div className="pb-2.5 pl-5">
              {detailLoading === item.ref ? (
                <div className="flex items-center gap-2 font-mono text-[11px] text-muted">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Loading...
                </div>
              ) : detailError ? (
                <p className="font-mono text-[11px] text-[var(--color-gravity-0)]">{detailError}</p>
              ) : (detail[item.ref]?.length ?? 0) === 0 ? (
                <p className="font-mono text-[11px] text-muted">No findings in this audit.</p>
              ) : (
                detail[item.ref].map((f, i) => (
                  <FindingRow
                    key={f.weaknessIdentityId ?? i}
                    finding={f}
                    onTriage={(id, triage) => handleTriage(item.ref, id, triage)}
                  />
                ))
              )}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}


export default function TenantAccount({ tenant, tenantAuthEnabled, onBack, onSignOut }: Props) {
  if (!tenant) {
    return <SignInCTA tenantAuthEnabled={tenantAuthEnabled} onBack={onBack} />;
  }

  return (
    <div className="min-h-screen bg-ground text-ash font-sans">
      <div className="mx-auto max-w-3xl px-6 py-10">
        <div className="mb-8 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <KanaimaMark size={30} />
            <div className="flex flex-col">
              <span className="font-display text-[15px] uppercase leading-none tracking-[-0.01em] text-bone">
                My account
              </span>
              <span className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.2em] text-muted">
                <Github className="h-3 w-3" />
                {tenant.githubLogin}
              </span>
            </div>
          </div>
          <div className="flex items-center gap-4">
            <button
              onClick={onSignOut}
              className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-muted transition-colors hover:text-[var(--color-gravity-0)]"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
            <button
              onClick={onBack}
              className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-muted transition-colors hover:text-ash"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back
            </button>
          </div>
        </div>

        <div className="flex flex-col gap-5">
          <KeySettings />

          <Card title="My history">
            <HistoryList />
          </Card>

          <div className="border border-line bg-raised/40 px-3 py-2.5 text-[11px] leading-relaxed text-muted flex items-start gap-2">
            <ShieldCheck className="w-3.5 h-3.5 shrink-0 mt-0.5 text-eyeshine-dim" />
            <span>
              "Not a real issue" and "Accept risk" are your own call about your code - they
              only ever apply to findings under this account.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
