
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

interface EventLogEntry {
  ref: string;
  occurredAt: string;
  sourceType: string;
  sourceName: string;
  class: string;
  activity: string;
  actor: string | null;
  srcIp: string | null;
  outcome: string | null;
  severity: number;
  message: string | null;
}

interface EventFilters {
  eventClass: string;
  actor: string;
  srcIp: string;
  q: string;
}

const NO_FILTERS: EventFilters = { eventClass: "", actor: "", srcIp: "", q: "" };
const EVENTS_PAGE = 25;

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

  const [events, setEvents] = useState<EventLogEntry[] | null>(null);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [eventClasses, setEventClasses] = useState<string[]>([]);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [eventOffset, setEventOffset] = useState(0);
  const [pendingFilters, setPendingFilters] = useState<EventFilters>(NO_FILTERS);
  const [activeFilters, setActiveFilters] = useState<EventFilters>(NO_FILTERS);

  async function fetchEvents(offset: number, filters: EventFilters) {
    setEventsLoading(true);
    setEventsError(null);
    try {
      const params = new URLSearchParams({ limit: String(EVENTS_PAGE), offset: String(offset) });
      if (filters.eventClass) params.set("class", filters.eventClass);
      if (filters.actor) params.set("actor", filters.actor);
      if (filters.srcIp) params.set("srcIp", filters.srcIp);
      if (filters.q) params.set("q", filters.q);

      const res = await fetch(`/api/events/log?${params}`, { credentials: "same-origin" });
      if (!res.ok) throw new Error(`Event log request failed (${res.status}).`);
      const body = await res.json();

      setEvents(body.items);
      setEventsTotal(body.total);
      setEventClasses(body.classes ?? []);
      setEventOffset(offset);
      setActiveFilters(filters);
    } catch (err) {
      setEventsError(err instanceof Error ? err.message : "Failed to load events.");
    } finally {
      setEventsLoading(false);
    }
  }

  useEffect(() => {
    void fetchEvents(0, NO_FILTERS);

  }, []);

  function pivot(field: "actor" | "srcIp", value: string) {
    const filters: EventFilters = { ...NO_FILTERS, [field]: value };
    setPendingFilters(filters);
    void fetchEvents(0, filters);
  }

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
                  {data.events.map((e, i) => {
                    const attack =
                      typeof e.details?.attack === "string" ? e.details.attack : null;
                    return (
                      <div key={i} className="flex items-center justify-between py-2 font-mono text-[11px]">
                        <div className="flex items-center gap-3">
                          <span className="text-muted">
                            {new Date(e.ts).toLocaleString()}
                          </span>
                          <span style={{ color: SEVERITY_COLOR[e.severity] ?? undefined }}>
                            {e.severity}
                          </span>
                          <span className="text-ash">{e.event}</span>
                          {attack && (
                            <a
                              href={`https://attack.mitre.org/techniques/${attack.replace(".", "/")}/`}
                              target="_blank"
                              rel="noreferrer noopener"
                              className="text-muted underline"
                              title="MITRE ATT&CK technique"
                            >
                              ATT&amp;CK {attack}
                            </a>
                          )}
                        </div>
                        <span className="text-muted">{e.ip}</span>
                      </div>
                    );
                  })}
                </div>
              )}
            </Card>

            <Card title="Ingested log events">
              <div className="mb-3 flex flex-wrap items-end gap-2">
                <div className="flex flex-col gap-1">
                  <label className="text-[9px] uppercase tracking-wider text-muted">Class</label>
                  <select
                    value={pendingFilters.eventClass}
                    onChange={(e) =>
                      setPendingFilters((f) => ({ ...f, eventClass: e.target.value }))
                    }
                    className="h-7 border border-line bg-ground px-1.5 font-mono text-[11px] text-bone"
                  >
                    <option value="">any</option>
                    {eventClasses.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label className="text-[9px] uppercase tracking-wider text-muted">Actor</label>
                  <input
                    value={pendingFilters.actor}
                    onChange={(e) => setPendingFilters((f) => ({ ...f, actor: e.target.value }))}
                    className="h-7 w-28 border border-line bg-ground px-1.5 font-mono text-[11px] text-bone"
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label className="text-[9px] uppercase tracking-wider text-muted">Source IP</label>
                  <input
                    value={pendingFilters.srcIp}
                    onChange={(e) => setPendingFilters((f) => ({ ...f, srcIp: e.target.value }))}
                    className="h-7 w-32 border border-line bg-ground px-1.5 font-mono text-[11px] text-bone"
                  />
                </div>
                <div className="flex flex-1 flex-col gap-1">
                  <label className="text-[9px] uppercase tracking-wider text-muted">Search message</label>
                  <input
                    value={pendingFilters.q}
                    onChange={(e) => setPendingFilters((f) => ({ ...f, q: e.target.value }))}
                    className="h-7 w-full border border-line bg-ground px-1.5 font-mono text-[11px] text-bone"
                  />
                </div>
                <button
                  onClick={() => void fetchEvents(0, pendingFilters)}
                  className="h-7 bg-eyeshine px-3 font-mono text-[10.5px] font-bold uppercase tracking-wider text-ground hover:bg-eyeshine-dim"
                >
                  Filter
                </button>
                <button
                  onClick={() => {
                    setPendingFilters(NO_FILTERS);
                    void fetchEvents(0, NO_FILTERS);
                  }}
                  className="h-7 border border-line px-3 font-mono text-[10.5px] uppercase tracking-wider text-muted hover:text-ash"
                >
                  Clear
                </button>
              </div>

              {eventsError && (
                <p className="font-mono text-xs text-[var(--color-gravity-0)]">{eventsError}</p>
              )}

              {eventsLoading && !events ? (
                <p className="font-mono text-xs text-muted">Loading...</p>
              ) : events && events.length === 0 ? (
                <p className="font-mono text-xs text-muted">
                  Nothing ingested yet matching these filters - events arrive via the syslog
                  receiver or POST /api/events.
                </p>
              ) : (
                events && (
                  <>
                    <div className="flex flex-col divide-y divide-line-soft">
                      {events.map((e) => (
                        <div key={e.ref} className="py-2 font-mono text-[11px]">
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                            <span className="text-muted">
                              {new Date(e.occurredAt).toLocaleString()}
                            </span>
                            <span className="text-eyeshine-dim">
                              {e.class}/{e.activity}
                            </span>
                            <span className="text-muted">{e.sourceName}</span>
                            {e.actor && (
                              <button
                                onClick={() => pivot("actor", e.actor!)}
                                className="text-ash underline decoration-dotted hover:text-eyeshine"
                                title="Filter to this actor"
                              >
                                {e.actor}
                              </button>
                            )}
                            {e.srcIp && (
                              <button
                                onClick={() => pivot("srcIp", e.srcIp!)}
                                className="text-ash underline decoration-dotted hover:text-eyeshine"
                                title="Filter to this source IP"
                              >
                                {e.srcIp}
                              </button>
                            )}
                          </div>
                          {e.message && (
                            <p className="mt-0.5 text-muted">{e.message}</p>
                          )}
                        </div>
                      ))}
                    </div>

                    <div className="mt-3 flex items-center justify-between font-mono text-[10.5px] text-muted">
                      <span>
                        {eventsTotal === 0
                          ? "0 events"
                          : `${eventOffset + 1}-${eventOffset + events.length} of ${eventsTotal}`}
                      </span>
                      <div className="flex gap-2">
                        <button
                          onClick={() =>
                            void fetchEvents(Math.max(0, eventOffset - EVENTS_PAGE), activeFilters)
                          }
                          disabled={eventOffset === 0 || eventsLoading}
                          className="border border-line px-2 py-1 uppercase tracking-wider disabled:opacity-30 hover:text-ash"
                        >
                          Prev
                        </button>
                        <button
                          onClick={() => void fetchEvents(eventOffset + EVENTS_PAGE, activeFilters)}
                          disabled={eventOffset + events.length >= eventsTotal || eventsLoading}
                          className="border border-line px-2 py-1 uppercase tracking-wider disabled:opacity-30 hover:text-ash"
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  </>
                )
              )}
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
