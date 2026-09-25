
interface Stat {
  label: string;
  value: string;
  
  live?: boolean;
}

interface Props {
  files: number;
  audited: number;
  skipped: number;
  pending: number;
  
  tokens?: number;
  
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
