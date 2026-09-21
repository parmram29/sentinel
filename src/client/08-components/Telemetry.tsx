/**
 * ===========================================================================
 *  C8.9  TELEMETRY STRIP - the cockpit's numbers, at a glance
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The thin row under the command bar: FILES, AUDITED, SKIPPED, PENDING,
 *    TOKENS, EST COST, ENGINE. Label in small caps above, the value in tabular
 *    mono below so counts never jitter as they change. Anything "live" (the
 *    audited count while a run is going, the engine) reads phosphor green;
 *    everything else is bone.
 *
 *  WHY A STRIP AND NOT A CARD GRID
 *    A cockpit privileges density. Seven numbers in one 46px band tell an
 *    operator the state of the run without a scroll or a click, and the strip
 *    scrolls sideways on a phone rather than wrapping into a second row that
 *    would push the work down.
 *
 *  EDIT THIS FILE WHEN
 *    - a stat is added or the "live" rule for a stat changes.
 */
interface Stat {
  label: string;
  value: string;
  /** Phosphor green when true - reserved for genuinely live values. */
  live?: boolean;
}

interface Props {
  files: number;
  audited: number;
  skipped: number;
  pending: number;
  /** Pending output tokens, already summed by the cost hook. */
  tokens?: number;
  /** Estimated or spent USD; hidden for non-operators (showCost=false). */
  costUsd?: number | null;
  engine: string;
  isAuditing: boolean;
}

function human(n: number): string {
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

export default function Telemetry(p: Props) {
  const stats: Stat[] = [
    { label: "Files", value: human(p.files) },
    { label: "Audited", value: human(p.audited), live: p.isAuditing && p.audited > 0 },
    { label: "Skipped", value: human(p.skipped) },
    { label: "Pending", value: human(p.pending) },
  ];
  if (p.tokens != null) stats.push({ label: "Tokens", value: human(p.tokens) });
  if (p.costUsd != null)
    stats.push({ label: "Est Cost", value: `$${p.costUsd.toFixed(3)}` });
  stats.push({ label: "Engine", value: p.engine, live: true });

  return (
    <div
      className="flex items-stretch shrink-0 overflow-x-auto bg-surface border-b border-line"
      aria-label="audit statistics"
    >
      {stats.map((s) => (
        <div
          key={s.label}
          className="flex flex-1 basis-0 min-w-[92px] flex-col items-center justify-center gap-1 px-3 py-2.5 border-r border-line last:border-r-0 whitespace-nowrap"
        >
          <span className="font-sans text-[9px] font-medium uppercase tracking-[0.14em] text-muted">
            {s.label}
          </span>
          <strong
            className={`font-mono text-[15px] font-medium tabular-nums ${
              s.live ? "text-live" : "text-bone"
            }`}
          >
            {s.value}
          </strong>
        </div>
      ))}
    </div>
  );
}
