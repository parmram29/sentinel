
interface Props {
  engine: string;
  isAuditing: boolean;
  
  findingCount: number;
  pending: number;
  spentUsd?: number | null;
  
  target?: string | null;
}

export default function ConsoleStrip(p: Props) {
  const line = p.isAuditing
    ? `audit --engine ${p.engine} ${p.target ? `--target ${p.target}` : ""} ...`
    : p.findingCount > 0
      ? `audit complete - ${p.findingCount} finding${p.findingCount === 1 ? "" : "s"}${p.target ? ` on ${p.target}` : ""}`
      : "ready - hunt the weakness";

  return (
    <footer
      className="flex items-center gap-3.5 shrink-0 h-[30px] px-3 bg-surface border-t border-line font-mono text-[11px] leading-none text-muted whitespace-nowrap overflow-hidden"
      aria-label="system console"
    >
      <span className={`flex items-center gap-1.5 ${p.isAuditing ? "text-eyeshine" : "text-live"}`}>
        <span
          className="inline-block w-1.5 h-1.5 rounded-full bg-current"
          style={p.isAuditing ? { animation: "breathe 1.2s ease-in-out infinite" } : undefined}
        />
        CORE
      </span>
      <span className="hidden sm:inline">engine {p.engine}</span>
      <span className="hidden md:inline">pending {p.pending}</span>
      {p.spentUsd != null && <span className="hidden md:inline">spend ${p.spentUsd.toFixed(3)}</span>}
      <span className="text-eyeshine">$</span>
      <span className="truncate">{line}</span>
      <span
        className="inline-block w-1.5 h-[11px] bg-eyeshine align-[-2px]"
        style={{ animation: "kblink 1.2s steps(2, start) infinite" }}
        aria-hidden="true"
      />
    </footer>
  );
}
