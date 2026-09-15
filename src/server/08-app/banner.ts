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
import { networkInterfaces } from "node:os";
import { captchaMisconfigured, captchaStatus } from "../03-security/captcha.js";
import {
  AI_PROVIDER,
  CLI_EXECUTION_ENABLED,
  HOST,
  IS_PRODUCTION,
  SCANNING_ENABLED,
  envList,
} from "../01-config/env.js";
import {
  PUBLIC_DEMO,
  PUBLIC_DAILY_BUDGET_USD,
  PUBLIC_MAX_PAYLOAD,
  RATE_LIMITS,
} from "../01-config/limits.js";
import {
  FALLBACK_RATE,
  OPERATOR_MODEL,
  PRICING,
  PUBLIC_MODEL,
} from "../01-config/models.js";
import { MODEL_LADDER, ladderTiers } from "../06-ai/ladder.js";
import { hasDatabase } from "../02-data/pool.js";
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

/**
 * The addresses this process is actually reachable on.
 *
 *  WHY THE BANNER ENUMERATES INTERFACES
 *    Two reasons, and they pull in opposite directions, which is why both are
 *    worth printing.
 *
 *    The useful one: connecting from a second machine needs an address, and
 *    "what is my Kali box's IP" is a question people go and look up. The
 *    server already knows.
 *
 *    The uncomfortable one: on 0.0.0.0 these are exactly the addresses OTHER
 *    people on that network can reach, over plain HTTP, including the login
 *    form. Printing them makes the exposure concrete rather than theoretical
 *    - "reachable on 10.5.12.88" is a different sentence from "binds to all
 *    interfaces", and it is the same sentence.
 */
function reachableAddresses(): string[] {
  const out: string[] = [];
  for (const addrs of Object.values(networkInterfaces())) {
    for (const a of addrs ?? []) {
      if (a.family === "IPv4" && !a.internal) out.push(a.address);
    }
  }
  return out;
}

export function printBanner(port: number) {
  console.log(`[Sentinel] Server          -> http://localhost:${port}`);
  row("Mode", IS_PRODUCTION ? "production" : "development");

  const wide = HOST === "0.0.0.0" || HOST === "::";
  const lan = wide ? reachableAddresses() : [];
  row("Bound to", wide ? `${HOST} (every interface)` : HOST);

  if (lan.length > 0) {
    row("Reachable at", lan.map((a) => `http://${a}:${port}`).join("  "));
    // Not a warning when it is deliberate, and always a warning when it is
    // not obvious. Session cookies and bearer tokens cross this network in
    // the clear, so anybody on the same wifi can read them.
    console.warn(
      `[Sentinel] ! Anybody on this network can reach the addresses above, over ` +
        `plain HTTP - the login form and the session cookie included. On a network ` +
        `you do not control, set HOST=127.0.0.1 and reach it through an SSH tunnel ` +
        `instead. See docs/TWO-MACHINES.md.`,
    );
  }
  row("AI provider", AI_PROVIDER);
  row("Model ladder", ladderSummary());
  row("Demo model", PUBLIC_MODEL);
  // Not "Supabase JWT" any more. Phase 2 replaced it with argon2id and a
  // sessions table this project owns, and a banner that names a dependency
  // the server no longer has is worse than no banner: the first thing an
  // operator does with a login problem is read this line.
  // THE DATABASE BELONGS ON THE AUTH ROW, NOT SOMEWHERE FURTHER DOWN.
  //
  //   Accounts and sessions are Postgres tables (phase 2). With no
  //   DATABASE_URL there is no analyst table to look an email up in, so every
  //   login returns 503 and nothing else in this banner hints at why.
  //
  //   The old line read "argon2id sessions + 1 allowlisted operator(s)" on a
  //   server where logging in was impossible, which is the precise failure
  //   the note above warns about: the first thing anybody does with a login
  //   problem is read this line, and it was reassuring them.
  row(
    "Auth",
    hasDatabase()
      ? `argon2id sessions + ${ALLOWED_OPERATORS.size} allowlisted operator(s)`
      : `UNAVAILABLE - no DATABASE_URL, every login will return 503`,
  );

  // A challenge that is off looks exactly like a challenge that nobody has
  // tripped, which is why it is stated rather than left to be inferred (3.16).
  row("Challenge", captchaStatus());

  if (captchaMisconfigured())
    console.warn(
      `[Sentinel] ! TURNSTILE_SECRET_KEY is set but TURNSTILE_SITE_KEY is not, ` +
        `so the challenge cannot be displayed and no login or demo audit can ` +
        `pass it. Set both, or remove the secret to switch the challenge off.`,
    );

  if (!hasDatabase())
    console.warn(
      `[Sentinel] ! DATABASE_URL is not set. Accounts and sessions live in ` +
        `Postgres, so nobody can log in. Auditing still works. To fix: set ` +
        `DATABASE_URL in .env, run "npm run migrate", then create an account ` +
        `with "npm run analyst -- --create you@example.com --duty operator".`,
    );

  if (ALLOWED_OPERATORS.size === 0)
    console.warn(
      `[Sentinel] ! ALLOWED_OPERATORS is empty - every account will be denied. Set it in .env.`,
    );

  // AUDIT_MODEL AND THE LADDER CAN DISAGREE, AND NOTHING ELSE WOULD SAY SO.
  //
  //   They are read by different callers. scripts/evaluate.ts measures
  //   OPERATOR_MODEL directly, while the audit route and the queue pick from
  //   MODEL_LADDER (6.1) - and MODEL_LADDER has its own default, so leaving
  //   it blank does not make it follow AUDIT_MODEL.
  //
  //   Set AUDIT_MODEL=deepseek-v4-pro and forget the ladder, and the
  //   evaluation measures DeepSeek while every real audit is served by Qwen.
  //   Both halves work. The published precision figure simply describes a
  //   model the application does not run, and nothing anywhere reports a
  //   problem - which makes it the most expensive kind of quiet.
  //   AN EMPTY LADDER IS NOT A MISMATCH, and warning about it would be
  //   crying wolf. selectModel() returns OPERATOR_MODEL when the ladder is
  //   empty (6.1), so leaving MODEL_LADDER blank is the configuration where
  //   the two CANNOT disagree. Only a populated ladder that omits the audit
  //   model is the trap. Caught by testing the warning rather than trusting
  //   it - the first version fired on the safe case.
  if (
    OPERATOR_MODEL &&
    MODEL_LADDER.length > 0 &&
    !MODEL_LADDER.includes(OPERATOR_MODEL)
  )
    console.warn(
      `[Sentinel] ! AUDIT_MODEL="${OPERATOR_MODEL}" is not in MODEL_LADDER ` +
        `(${MODEL_LADDER.join(", ")}). npm run evaluate would measure ` +
        `"${OPERATOR_MODEL}" while real audits are served from the ladder. ` +
        `Add it to MODEL_LADDER in .env, or the number describes a model ` +
        `nobody runs.`,
    );

  // AN UNTABULATED MODEL IS PRICED AT THE MOST EXPENSIVE RATE IN THE TABLE.
  //
  //   That is the safe direction to be wrong in - a model nobody priced must
  //   never UNDER-charge a budget - but it is still wrong, and it is wrong
  //   silently. Swapping AUDIT_MODEL to a model that is not in PRICING makes
  //   the budget drain several times faster than the real cost, and audits
  //   then start being refused for a ceiling that was never actually
  //   reached. The symptom looks like a bug in the governor.
  //
  //   Nothing said so until somebody switched to DeepSeek and had to be told
  //   in a chat window. Now the banner says it, at the moment it becomes
  //   true, beside the model it is true about.
  for (const [role, model] of [
    ["AUDIT_MODEL", OPERATOR_MODEL],
    ["PUBLIC_MODEL", PUBLIC_MODEL],
  ] as const) {
    if (model && !(model in PRICING))
      console.warn(
        `[Sentinel] ! ${role}="${model}" is not in the pricing table, so it is ` +
          `charged at the fallback rate of $${FALLBACK_RATE.input}/$${FALLBACK_RATE.output} ` +
          `per million tokens. Add its real rates to PRICING in 1.3.3, or the ` +
          `budget will be consumed faster than the money actually is.`,
      );
  }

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
  row(
    "Net scanning",
    SCANNING_ENABLED ? "ENABLED (operators only)" : "disabled",
  );

  // THE BANNER SAYS WHAT THIS MACHINE MAY POINT A SCANNER AT.
  //
  //   Scanning a host you do not own can be a criminal offence, and the
  //   realistic mistake is a typo rather than malice. Printing the permitted
  //   set at startup means an operator sees a widened boundary at the moment
  //   they widen it, instead of discovering it from somebody else's abuse
  //   report.
  if (SCANNING_ENABLED) {
    const extra = envList("SCAN_ALLOWED_TARGETS", "");
    console.warn(
      `[Sentinel] ! Network scanning is ON. Private ranges only` +
        (extra.length ? `, plus: ${extra.join(", ")}` : "") +
        `. Scan only what you own or are authorised to test.`,
    );
  }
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
