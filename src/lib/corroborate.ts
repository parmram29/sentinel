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
  
  partners: Detector[];
  
  on: string;
}


const NETWORK_DETECTORS: ReadonlySet<Detector> = new Set<Detector>(["scanner"]);

function tierFor(a: Detector, b: Detector): CorroborationTier {
  
  
  const spansBoundary = NETWORK_DETECTORS.has(a) !== NETWORK_DETECTORS.has(b);
  return spansBoundary ? "different-input" : "same-input";
}


function stronger(a: CorroborationTier, b: CorroborationTier): CorroborationTier {
  return a === "different-input" || b === "different-input"
    ? "different-input"
    : "same-input";
}


const MAX_LOCATION_SPAN = 25;

interface Indexed {
  detector: Detector;
  tokens: string[];
  line?: { start: number; end: number };
}


function factTokens(f: Finding): string[] {
  const tokens: string[] = [];
  const code = (f.affectedCode ?? "").toLowerCase();

  
  
  const pkg = code.match(/([a-z0-9@._/-]+@\d[\w.\-]*)/);
  if (pkg) tokens.push(`pkg:${pkg[1]}`);

  
  
  
  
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


function locationsMatch(
  a: { start: number; end: number },
  b: { start: number; end: number },
): boolean {
  if (a.end - a.start > MAX_LOCATION_SPAN) return false;
  if (b.end - b.start > MAX_LOCATION_SPAN) return false;
  return a.start <= b.end && b.start <= a.end;
}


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
      
      if (items[i].detector === items[j].detector) continue;

      let on: string | null = null;

      
      const shared = items[i].tokens.find((t) => items[j].tokens.includes(t));
      if (shared) on = shared.replace(/^pkg:/, "package ").replace(/^port:/, "port ");

      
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
