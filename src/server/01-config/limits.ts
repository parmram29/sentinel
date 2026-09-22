/**
 * ===========================================================================
 *  1.2  LIMITS - every number that decides "how much" or "how many"
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Collects every tunable ceiling in one place: payload sizes, token caps,
 *    dollar budgets, and the public-demo switch.
 *
 *  WHY IT EXISTS
 *    These numbers used to be scattered through a 2,000-line file, which made
 *    two questions hard to answer: "what are all the limits?" and "if I change
 *    this, what else moves?" Both are now answered by reading one screen.
 *
 *  THE TWO-TIER RULE
 *    Almost everything here comes in pairs - a PUBLIC_ value and an operator
 *    value. Anonymous visitors spend the owner's money, so they get the
 *    smaller half of every pair. Keep that shape when adding a limit.
 *
 *  EDIT THIS FILE WHEN
 *    - you want the demo to be more or less generous
 *    - you are tuning cost (AUDIT_MAX_TOKENS is the strongest lever - output
 *      tokens dominate the bill; see docs/COST-MODEL.md)
 */
import { envNum, envStr } from "./env.js";

// ---------------------------------------------------------------------------
// 1.2.1  Public demo mode
// ---------------------------------------------------------------------------
// Reading a payload and returning findings is safe to expose; running commands
// on the host is not. Those are separate capabilities and get separate gates:
// analysis routes open up under PUBLIC_DEMO, /api/execute never does.
export const PUBLIC_DEMO = envStr("PUBLIC_DEMO", "false") === "true";

// Anonymous analysis spends real money on every request, so public traffic is
// bounded by an actual dollar budget rather than a request count: cost per
// audit varies with payload size, so "N requests" is not a spend limit.
export const PUBLIC_DAILY_BUDGET_USD = envNum("PUBLIC_DAILY_BUDGET_USD", 1.0);

// ---------------------------------------------------------------------------
// 1.2.2  Payload ceilings (characters of input accepted)
// ---------------------------------------------------------------------------
export const PUBLIC_MAX_PAYLOAD = envNum("PUBLIC_MAX_PAYLOAD", 50_000);

// The operator ceiling. Multi-megabyte source files are a real input for a
// production audit (a minified bundle or a vendored dependency is easily past
// half a megabyte), so this is tunable and defaults high. It is a guard rail,
// not the spend limit: what an operator's audit actually costs is bounded by
// the budget governor (6.2), and a larger file simply costs more tokens. Public
// traffic stays on the much smaller PUBLIC_MAX_PAYLOAD above.
export const MAX_PAYLOAD = envNum("MAX_PAYLOAD", 5_000_000);

// The raw HTTP body ceiling for JSON requests, in BYTES - the wall express.json
// enforces before any route runs. It has to sit ABOVE the character cap, not at
// it: one character can be up to four UTF-8 bytes and JSON string escaping
// inflates further, so a body carrying MAX_PAYLOAD characters can weigh well
// more than MAX_PAYLOAD bytes. If the parser wall were at the char cap, a
// legitimate max-size file would be refused with a generic "request entity too
// large" before the audit route could return its friendlier, specific
// "exceeds the N character limit" message. The default gives that headroom and
// scales with MAX_PAYLOAD; a hardened public demo can pin it lower via env to
// shrink the pre-auth parse surface. The batch route (7.x) posts several files
// in one body, so a server built for large batches raises this further.
export const JSON_BODY_LIMIT_BYTES = envNum(
  "JSON_BODY_LIMIT_BYTES",
  MAX_PAYLOAD * 2 + 1_000_000,
);

// ---------------------------------------------------------------------------
// 1.2.3  Output ceilings (tokens of report generated)
// ---------------------------------------------------------------------------
export const PUBLIC_MAX_TOKENS = envNum("PUBLIC_MAX_TOKENS", 4_000);

// A large payload with many findings can genuinely need a long report, and the
// providers differ a lot in what they allow - Qwen accepts roughly 64k output
// tokens against a ~1M context, well above this default.
export const MAX_TOKENS = envNum("AUDIT_MAX_TOKENS", 16_000);

// ---------------------------------------------------------------------------
// 1.2.4  Dollar budgets
// ---------------------------------------------------------------------------
// Ceiling on what one "audit all" run may cost. Auditing a folder is one call
// per file, so a careless batch is the easiest way to spend real money here -
// the run stops before crossing this rather than after.
export const AUDIT_RUN_BUDGET_USD = envNum("AUDIT_RUN_BUDGET_USD", 1.0);

// The hard monthly ceiling across everything - demo and operator alike, since
// it is one API bill regardless of who triggered the call. Enforced by the
// governor in 6.2.
export const MONTHLY_BUDGET_USD = envNum("MONTHLY_BUDGET_USD", 10);

// ---------------------------------------------------------------------------
// 1.2.5  Rate limits - [requests, window in ms]
// ---------------------------------------------------------------------------
export const RATE_LIMITS = {
  // The audit limit is the ANONYMOUS ceiling: it stops a stranger hammering the
  // API, and a signed-in operator is exempt from it (they are not the abuse
  // case, and their real cost is bounded by the budget governor 6.2, not by a
  // request count). The default of 10/min was too low for an operator running a
  // batch - "Stopped after 10 files" - which is exactly why the exemption
  // exists. Tune the anonymous number for a production demo via env.
  audit: [envNum("AUDIT_RATE_MAX", 10), envNum("AUDIT_RATE_WINDOW_MS", 60_000)] as const,
  execute: [20, 60_000] as const,
  webhook: [30, 60_000] as const,
};
