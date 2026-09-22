/**
 * ===========================================================================
 *  6.1  MODEL LADDER - the cheapest model that suits this payload
 * ===========================================================================
 *
 *  THE PROBLEM
 *    Three models are available at wildly different prices. Opus costs roughly
 *    100x qwen-flash's input rate and 60x its output rate. Using one model for
 *    everything means either overpaying constantly or under-serving big jobs.
 *
 *  THE FORMULA
 *
 *      tier = floor( log10( chars / LADDER_BASE_CHARS ) )      clamped
 *
 *    The default ladder is a SINGLE tier, qwen-plus, so every file gets the
 *    same model worth shipping analysis on (see 6.1.1 for why not qwen-flash).
 *    The formula matters once you configure more than one tier. With a two-tier
 *    "qwen-plus,qwen-max" ladder and the default 2,000-character base:
 *      under 20,000 chars  ->  tier 0  ->  qwen-plus
 *      over  20,000 chars  ->  tier 1  ->  qwen-max
 *
 *  WHY LOGARITHMIC AND NOT LINEAR
 *    Difficulty does not grow the way size grows. A 2 KB file and a 20 KB file
 *    are both "small" next to a 200 KB one. Spacing tiers by ORDERS OF
 *    MAGNITUDE means each rung covers a range ten times wider than the one
 *    below, so the expensive rung is reached rarely BY CONSTRUCTION rather
 *    than because someone guessed a threshold and tuned it.
 *
 *  WHY THE CHEAP MODEL GETS THE *SMALL* FILES (this looks backwards)
 *    Every audit emits a full report, so OUTPUT tokens are near-fixed per
 *    call. Total cost is therefore driven by the NUMBER of calls, not their
 *    size - and small files are the overwhelming majority of calls in any real
 *    repository. Putting the expensive model on small files puts it on most of
 *    the bill: measured at 12x worse on a realistic repo.
 *
 *    (If your workload were only a handful of very large files, the opposite
 *    ordering would be correct. Both answers are right for their own
 *    workload; knowing which one you have is the skill.)
 *
 *  BIG-O
 *    O(1). One logarithm, not a scan - which is exactly why log10 was chosen
 *    over walking a list of thresholds.
 *
 *  EDIT THIS FILE WHEN
 *    - you want a different set of tiers (set MODEL_LADDER in .env)
 *    - the spacing between tiers should change (LADDER_BASE_CHARS)
 */
import { envList, envNum, hasAnthropicKey, hasQwenKey, providerFor } from "../01-config/env.js";
import { OPERATOR_MODEL, withRegion } from "../01-config/models.js";

// ---------------------------------------------------------------------------
// 6.1.1  Build the ladder from configuration
// ---------------------------------------------------------------------------
// qwen-plus by default, NOT qwen-flash. The old default led with qwen-flash on
// small files, and that is the weakest tier: on the 100-case corpus it measured
// ~54% precision (1.3) - a coin flip that produced shallow, sometimes
// malformed-JSON reads on exactly the small source files most repos are made
// of. qwen-plus is the floor worth shipping analysis on; a single strong tier
// beats a ladder that starts dumb. It stays qwen-only - a Claude tier is one
// call away in cost terms, so it is opt-in through MODEL_LADDER rather than a
// default anyone pays for by accident. Widen it back to a size-graded ladder
// (e.g. "qwen-plus,qwen-max") in .env when a workload wants one.
export const MODEL_LADDER = envList("MODEL_LADDER", "qwen-plus")
  // Apply the region suffix - see the bug described in 1.3.
  .map(withRegion)
  // A tier whose provider has no key would fail every request that reached it.
  .filter((m) => (providerFor(m) === "qwen" ? hasQwenKey() : hasAnthropicKey()));

export const LADDER_BASE_CHARS = envNum("LADDER_BASE_CHARS", 2000);

// ---------------------------------------------------------------------------
// 6.1.2  Pick a tier
// ---------------------------------------------------------------------------
/**
 * The cheapest ladder tier suited to a payload of this size.
 * Falls back to the configured operator model if the ladder ended up empty.
 */
export function selectModel(chars: number): string {
  if (MODEL_LADDER.length === 0) return OPERATOR_MODEL;

  const step = Math.floor(
    Math.log10(Math.max(chars, 1) / Math.max(LADDER_BASE_CHARS, 1)),
  );
  const index = Math.min(Math.max(step, 0), MODEL_LADDER.length - 1);
  return MODEL_LADDER[index];
}

/** Ladder thresholds, for display: the payload size at which each tier starts. */
export function ladderTiers(): { model: string; fromChars: number }[] {
  return MODEL_LADDER.map((model, i) => ({
    model,
    fromChars: i === 0 ? 0 : LADDER_BASE_CHARS * Math.pow(10, i),
  }));
}
