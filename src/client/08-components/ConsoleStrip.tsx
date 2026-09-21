/**
 * ===========================================================================
 *  C8.10  CONSOLE STRIP - the always-on terminal band
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The 30px band pinned to the bottom. It is the cockpit's pulse: a green
 *    CORE light, the engine in use, the last latency, token spend, pending
 *    count, and a `$` prompt with the current command line and a blinking gold
 *    block cursor. It feels alive because it shows real state, not a canned
 *    animation.
 *
 *  WHY IT IS ALWAYS VISIBLE
 *    An operator should never wonder whether the tool is working. One glance at
 *    this strip answers it - the light is green, the engine is named, the
 *    cursor blinks. When an audit runs, the command line reflects it.
 *
 *  EDIT THIS FILE WHEN
 *    - a new piece of live state earns a place in the band.
 */
interface Props {
  engine: string;
  isAuditing: boolean;
  /** Findings on the current report, for the summary command line. */
  findingCount: number;
  pending: number;
  spentUsd?: number | null;
  /** A short target label, e.g. the active file or "payload". */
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
