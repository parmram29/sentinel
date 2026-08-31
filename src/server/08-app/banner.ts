/**
 * ===========================================================================
 *  8.2  STARTUP BANNER - what this process actually decided
 * ===========================================================================
 *
 *  WHY THIS EARNS ITS PLACE
 *    Almost every setting here has a default, so what is RUNNING and what is
 *    in your .env can differ - and when they do, nothing else tells you.
 *
 *    This has caught real bugs in this project: a banner reading
 *    "AI provider : anthropic" when .env said qwen is what revealed that
 *    dotenv was never imported, and later that a stale process was still
 *    holding the port. Print the resolved configuration, not the intended one.
 */
import { AI_PROVIDER, CLI_EXECUTION_ENABLED, IS_PRODUCTION } from "../01-config/env.js";
import {
  PUBLIC_DEMO,
  PUBLIC_DAILY_BUDGET_USD,
  PUBLIC_MAX_PAYLOAD,
  RATE_LIMITS,
} from "../01-config/limits.js";
import { OPERATOR_MODEL, PUBLIC_MODEL } from "../01-config/models.js";
import { MODEL_LADDER, ladderTiers } from "../06-ai/ladder.js";
import { ALLOWED_OPERATORS } from "../05-auth/access.js";
import { HONEYPOT_PATHS } from "../03-security/honeypot.js";
import { THREAT_SIGNATURES } from "../03-security/threats.js";
import { CB_THRESHOLD } from "../03-security/circuit.js";
import { crowdSecEnabled } from "../03-security/crowdsec.js";
import { MAX_LOG } from "../02-observability/siem.js";

const row = (label: string, value: string) =>
  console.log(`[Sentinel] ${label.padEnd(16)}: ${value}`);

function ladderSummary(): string {
  if (MODEL_LADDER.length === 0) return `(none available) using ${OPERATOR_MODEL}`;
  return ladderTiers()
    .map((t) =>
      t.fromChars === 0
        ? t.model
        : `${t.model} >${(t.fromChars / 1000).toLocaleString()}k`,
    )
    .join("  ->  ");
}

export function printBanner(port: number) {
  console.log(`[Sentinel] Server          -> http://localhost:${port}`);
  row("Mode", IS_PRODUCTION ? "production" : "development");
  row("AI provider", AI_PROVIDER);
  row("Model ladder", ladderSummary());
  row("Demo model", PUBLIC_MODEL);
  // Not "Supabase JWT" any more. Phase 2 replaced it with argon2id and a
  // sessions table this project owns, and a banner that names a dependency
  // the server no longer has is worse than no banner: the first thing an
  // operator does with a login problem is read this line.
  row(
    "Auth",
    `argon2id sessions + ${ALLOWED_OPERATORS.size} allowlisted operator(s)`,
  );

  if (ALLOWED_OPERATORS.size === 0)
    console.warn(
      `[Sentinel] ! ALLOWED_OPERATORS is empty - every account will be denied. Set it in .env.`,
    );

  row(
    "Public demo",
    PUBLIC_DEMO
      ? `ON - ${PUBLIC_MODEL}, $${PUBLIC_DAILY_BUDGET_USD.toFixed(2)}/day, ${PUBLIC_MAX_PAYLOAD.toLocaleString()} char cap`
      : "off (login required)",
  );
  row(
    "CLI execution",
    CLI_EXECUTION_ENABLED ? "ENABLED (operators only)" : "disabled",
  );
  row("CrowdSec", crowdSecEnabled() ? "active" : "disabled (no API key)");
  row(
    "Rate limits",
    `${RATE_LIMITS.audit[0]} audits/min | ${RATE_LIMITS.execute[0]} exec/min | ${RATE_LIMITS.webhook[0]} webhook/min`,
  );
  row("Honeypot paths", `${HONEYPOT_PATHS.size} traps armed`);
  row("Threat sigs", `${THREAT_SIGNATURES.length} patterns loaded`);
  row("Circuit breaker", `CLOSED (threshold: ${CB_THRESHOLD} failures)`);
  row("SIEM", `active (max ${MAX_LOG} events in-memory)`);
}
