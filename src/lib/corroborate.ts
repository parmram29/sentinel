/**
 * ===========================================================================
 *  L.6  CORROBORATION - a finding two detectors agree on is worth more
 * ===========================================================================
 *
 *  THE IDEA, IN ONE LINE
 *    A finding that survived an independent check is worth more than one that
 *    did not. Exploitation (Shannon's approach) is the strongest form of that
 *    check and is out of scope here for the reasons in docs/CORROBORATION.md;
 *    agreement between two of Sentinel's own detectors is a much weaker form,
 *    and it is free. This module finds those agreements. risk.ts turns them
 *    into a small, bounded nudge on the ranking.
 *
 *  MATCHING IS THE HARD PART, AND IT IS DELIBERATELY CONSERVATIVE
 *    Two findings corroborate only when they are claims about the SAME
 *    underlying fact. Joining two findings that are not about the same fact is
 *    worse than doing nothing: it amplifies noise while looking rigorous. So a
 *    pair is matched only on a strong, shared coordinate:
 *
 *      port     both name the same TCP/UDP port (host config vs a scan)
 *      package  both name the same name@version (a lockfile vs installed)
 *      location both sit on overlapping, SPECIFIC source lines (model vs
 *               secret on the same line)
 *
 *    and never two findings from the SAME detector - a detector agreeing with
 *    itself is not corroboration.
 *
 *  THE TIER IS THE ACTUAL INTELLECTUAL CONTENT
 *    Not all agreement is equal. Two detectors reading the same file share an
 *    input, so they can be wrong together - a misleading fixture fools both.
 *    A config file read on the machine and a TCP handshake completed from OFF
 *    it are separate observations that can only agree by accident if the fact
 *    is true. So:
 *
 *      same-input       both observed the same artifact       weaker
 *      different-input  one on the machine, one over the network   stronger
 *
 *    The only genuinely independent pair Sentinel has today is host + scanner,
 *    which is why "spans the network boundary" is exactly the tier rule below.
 *
 *  THIS DOES NOT SHIP INTO THE RANKING YET, ON PURPOSE
 *    docs/CORROBORATION.md is explicit: build the mechanism, then MEASURE on
 *    the corpus whether corroborated findings are actually more often real,
 *    and only wire it into the default ranking if they are. Until then the
 *    multiplier lives in exposureOf but the pipeline keeps calling plain
 *    byRisk. See RESUME(corroboration-measured).
 *
 *  EDIT THIS FILE WHEN
 *    - a new shared-fact coordinate is worth matching on (add a key extractor,
 *      keep it conservative), or the tier rule changes.
 */
import type { Detector, Finding } from "../types.js";

export type CorroborationTier = "same-input" | "different-input";

export interface Corroboration {
  tier: CorroborationTier;
  /** The other detectors whose findings agree on the same fact. */
  partners: Detector[];
  /** The shared fact, in words, so the nudge is interrogable. */
  on: string;
}

/**
 * Detectors that observe from OFF the machine. Agreement across this boundary
 * is the only genuinely independent evidence Sentinel has - see the header and
 * docs/CORROBORATION.md sec 5. It is a set so a second network detector (a
 * future one) joins the rule without touching tierFor.
 */
const NETWORK_DETECTORS: ReadonlySet<Detector> = new Set<Detector>(["scanner"]);

function tierFor(a: Detector, b: Detector): CorroborationTier {
  // Spans the on-machine/off-machine boundary exactly when one side is a
  // network detector and the other is not.
  const spansBoundary = NETWORK_DETECTORS.has(a) !== NETWORK_DETECTORS.has(b);
  return spansBoundary ? "different-input" : "same-input";
}

/** different-input is the stronger tier; keep it when a finding matches both. */
function stronger(a: CorroborationTier, b: CorroborationTier): CorroborationTier {
  return a === "different-input" || b === "different-input"
    ? "different-input"
    : "same-input";
}

/**
 * A source line range is only usable as a match coordinate when it is
 * SPECIFIC. A finding that spans half a file would otherwise "agree" with
 * everything in it, which is the false-pair failure the header warns about.
 */
const MAX_LOCATION_SPAN = 25;

interface Indexed {
  detector: Detector;
  tokens: string[];
  line?: { start: number; end: number };
}

/**
 * The shared-fact tokens a finding exposes. Empty when it names no coordinate
 * strong enough to match on - which is the common case and the safe default.
 */
function factTokens(f: Finding): string[] {
  const tokens: string[] = [];
  const code = (f.affectedCode ?? "").toLowerCase();

  // name@version, e.g. "lodash@4.17.15" or "requests@2.19.0 (pip)". The same
  // package flagged from a lockfile and from the installed set is one fact.
  const pkg = code.match(/([a-z0-9@._/-]+@\d[\w.\-]*)/);
  if (pkg) tokens.push(`pkg:${pkg[1]}`);

  // A TCP/UDP port. Three forms are seen across detectors: "host:22" (the
  // scanner and host both write this), "22/tcp" (nmap/nikto raw text), and
  // "port 22" (prose). The host config naming a port and a scan finding the
  // same port open is the strong, network-spanning pair.
  for (const re of [/(?::)(\d{1,5})\b/g, /\b(\d{1,5})\/(?:tcp|udp)\b/g, /\bport\s+(\d{1,5})\b/g]) {
    for (const m of code.matchAll(re)) {
      const n = Number(m[1]);
      if (n > 0 && n <= 65535) tokens.push(`port:${n}`);
    }
  }

  return tokens;
}

function lineRange(f: Finding): { start: number; end: number } | undefined {
  if (typeof f.lineStart !== "number") return undefined;
  const start = f.lineStart;
  const end = typeof f.lineEnd === "number" ? f.lineEnd : f.lineStart;
  return { start, end };
}

/** Two ranges overlap, and both are specific enough to trust as a coordinate. */
function locationsMatch(
  a: { start: number; end: number },
  b: { start: number; end: number },
): boolean {
  if (a.end - a.start > MAX_LOCATION_SPAN) return false;
  if (b.end - b.start > MAX_LOCATION_SPAN) return false;
  return a.start <= b.end && b.start <= a.end;
}

/**
 * Find which findings corroborate which. Returns an array aligned to the
 * input: entry i is the corroboration for findings[i], or null if nothing
 * independent agreed with it.
 *
 * O(n^2) on purpose - a single report's finding count is small (tens), and the
 * pairwise check is the honest one. If a report ever carried thousands of
 * findings this would be indexed by token, but that is not today's problem and
 * pretending it is would be the wrong complexity to add now.
 */
export function corroborate(findings: Finding[]): (Corroboration | null)[] {
  const items: Indexed[] = findings.map((f) => ({
    detector: f.detector ?? "model",
    tokens: factTokens(f),
    line: lineRange(f),
  }));

  const out: (Corroboration | null)[] = findings.map(() => null);

  const add = (i: number, partner: Detector, tier: CorroborationTier, on: string) => {
    const existing = out[i];
    if (!existing) {
      out[i] = { tier, partners: [partner], on };
      return;
    }
    existing.tier = stronger(existing.tier, tier);
    if (!existing.partners.includes(partner)) existing.partners.push(partner);
  };

  for (let i = 0; i < items.length; i++) {
    for (let j = i + 1; j < items.length; j++) {
      // A detector agreeing with itself is not corroboration.
      if (items[i].detector === items[j].detector) continue;

      let on: string | null = null;

      // Shared fact token (port or package).
      const shared = items[i].tokens.find((t) => items[j].tokens.includes(t));
      if (shared) on = shared.replace(/^pkg:/, "package ").replace(/^port:/, "port ");

      // Otherwise, overlapping specific source lines.
      if (!on && items[i].line && items[j].line && locationsMatch(items[i].line!, items[j].line!))
        on = `line ${Math.max(items[i].line!.start, items[j].line!.start)}`;

      if (!on) continue;

      const tier = tierFor(items[i].detector, items[j].detector);
      add(i, items[j].detector, tier, on);
      add(j, items[i].detector, tier, on);
    }
  }

  return out;
}
