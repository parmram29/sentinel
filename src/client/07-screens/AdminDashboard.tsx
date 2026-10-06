
import { useEffect, useState } from "react";
import { ArrowLeft, Loader2 } from "lucide-react";
import KanaimaMark from "../09-brand/KanaimaMark";

interface Overview {
  available: boolean;
  note?: string;
  budget: {
    dailyRemainingUsd: number;
    dailyTotalUsd: number;
    dailySpentUsd: number;
    monthlyRemainingUsd: number;
    monthlyTotalUsd: number;
    monthlySpentUsd: number;
  };
  inspections: Array<{
    ref: string;
    startedAt: string;
    sourceLabel: string | null;
    verdict: string | null;
    clean: boolean | null;
    weaknessCount: number;
    criticalCount: number;
    costUsd: number | null;
  }>;
  ledger: Array<{
    stage: string;
    ran: number;
    off: number;
    skipped: number;
    failed: number;
  }>;
  ledgerWindowDays?: number;
  events: Array<{
    ts: string;
    severity: string;
    event: string;
    ip: string;
    details?: Record<string, unknown>;
  }>;
  circuitState: string;
  blockedIPs: number;
}

const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: "var(--color-gravity-0)",
  HIGH: "var(--color-gravity-1)",
  WARN: "var(--color-gravity-2)",
  INFO: "var(--color-gravity-3)",
};

function money(n: number): string {
  return `$${n.toFixed(2)}`;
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

function Meter({ remaining, total }: { remaining: number; total: number }) {
  const pct = total > 0 ? Math.max(0, Math.min(100, (remaining / total) * 100)) : 0;
  return (
    <div className="h-1.5 w-full bg-raised">
      <div
        className="h-full bg-eyeshine transition-[width]"
        style={{ width: `${pct}%` }}
      />
    </div>
  );
}

export default function AdminDashboard({ onBack }: { onBack: () => void }) {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/admin/overview", { credentials: "same-origin" })
      .then(async (res) => {
        if (!res.ok) throw new Error(`Overview request failed (${res.status}).`);
        return res.json();
      })
      .then((json) => {
        if (!cancelled) setData(json);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load.");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="min-h-screen bg-ground text-ash font-sans">
      <div className="mx-auto max-w-5xl px-6 py-10">
        <div className="mb-8 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <KanaimaMark size={30} />
            <div className="flex flex-col">
              <span className="font-display text-[15px] uppercase leading-none tracking-[-0.01em] text-bone">
                Admin overview
              </span>
              <span className="font-mono text-[9px] uppercase tracking-[0.2em] text-muted">
                operator only
              </span>
            </div>
          </div>
          <button
            onClick={onBack}
            className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-muted transition-colors hover:text-ash"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back
          </button>
        </div>

        {error && (
          <div className="border border-[var(--color-gravity-0)]/30 bg-[var(--color-gravity-0)]/10 px-4 py-3 font-mono text-xs text-[var(--color-gravity-0)]">
            {error}
          </div>
        )}

        {!data && !error && (
          <div className="flex items-center gap-2 font-mono text-xs text-muted">
            <Loader2 className="h-4 w-4 animate-spin" />
            Loading...
          </div>
        )}

        {data && (
          <div className="flex flex-col gap-5">
            {!data.available && data.note && (
              <div className="border border-line-soft bg-raised px-4 py-3 font-mono text-xs text-muted">
                {data.note}
              </div>
            )}

            <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
              <Card title="Budget - today">
                <div className="mb-1.5 flex items-baseline justify-between font-mono text-sm">
                  <span className="text-bone">{money(data.budget.dailyRemainingUsd)}</span>
                  <span className="text-muted">of {money(data.budget.dailyTotalUsd)}</span>
                </div>
                <Meter
                  remaining={data.budget.dailyRemainingUsd}
                  total={data.budget.dailyTotalUsd}
                />
              </Card>
              <Card title="Budget - this month">
                <div className="mb-1.5 flex items-baseline justify-between font-mono text-sm">
                  <span className="text-bone">{money(data.budget.monthlyRemainingUsd)}</span>
                  <span className="text-muted">of {money(data.budget.monthlyTotalUsd)}</span>
                </div>
                <Meter
                  remaining={data.budget.monthlyRemainingUsd}
                  total={data.budget.monthlyTotalUsd}
                />
              </Card>
            </div>

            <Card title="Circuit">
              <div className="flex items-center gap-6 font-mono text-xs">
                <span>
                  state: <span className="text-bone">{data.circuitState}</span>
                </span>
                <span>
                  blocked IPs: <span className="text-bone">{data.blockedIPs}</span>
                </span>
              </div>
            </Card>

            <Card title={`Detector health - last ${data.ledgerWindowDays ?? 7} days`}>
              {data.ledger.length === 0 ? (
                <p className="font-mono text-xs text-muted">No pipeline steps recorded yet.</p>
              ) : (
                <table className="w-full font-mono text-[11px]">
                  <thead>
                    <tr className="text-left text-muted">
                      <th className="pb-2 pr-4 font-normal">stage</th>
                      <th className="pb-2 pr-4 font-normal">ran</th>
                      <th className="pb-2 pr-4 font-normal">off</th>
                      <th className="pb-2 pr-4 font-normal">skipped</th>
                      <th className="pb-2 font-normal">failed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ledger.map((row) => (
                      <tr key={row.stage} className="border-t border-line-soft">
                        <td className="py-1.5 pr-4 text-bone">{row.stage}</td>
                        <td className="py-1.5 pr-4">{row.ran}</td>
                        <td className="py-1.5 pr-4 text-[var(--color-gravity-2)]">{row.off}</td>
                        <td className="py-1.5 pr-4 text-muted">{row.skipped}</td>
                        <td className="py-1.5 text-[var(--color-gravity-0)]">{row.failed}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Card>

            <Card title="Recent inspections">
              {data.inspections.length === 0 ? (
                <p className="font-mono text-xs text-muted">Nothing recorded yet.</p>
              ) : (
                <div className="flex flex-col divide-y divide-line-soft">
                  {data.inspections.map((i) => (
                    <div key={i.ref} className="flex items-center justify-between py-2 font-mono text-[11px]">
                      <div className="flex items-center gap-3">
                        <span className="text-muted">
                          {new Date(i.startedAt).toLocaleString()}
                        </span>
                        <span className="text-ash">{i.sourceLabel ?? "payload"}</span>
                      </div>
                      <div className="flex items-center gap-3">
                        {i.criticalCount > 0 && (
                          <span className="text-[var(--color-gravity-0)]">
                            {i.criticalCount} critical
                          </span>
                        )}
                        <span className="text-muted">{i.weaknessCount} findings</span>
                        {i.costUsd !== null && (
                          <span className="text-muted">{money(i.costUsd)}</span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Card>

            <Card title="Recent security events">
              {data.events.length === 0 ? (
                <p className="font-mono text-xs text-muted">Nothing recorded yet.</p>
              ) : (
                <div className="flex flex-col divide-y divide-line-soft">
                  {data.events.map((e, i) => (
                    <div key={i} className="flex items-center justify-between py-2 font-mono text-[11px]">
                      <div className="flex items-center gap-3">
                        <span className="text-muted">
                          {new Date(e.ts).toLocaleString()}
                        </span>
                        <span style={{ color: SEVERITY_COLOR[e.severity] ?? undefined }}>
                          {e.severity}
                        </span>
                        <span className="text-ash">{e.event}</span>
                      </div>
                      <span className="text-muted">{e.ip}</span>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
