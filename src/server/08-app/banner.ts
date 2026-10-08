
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
import { allowedOperators } from "../05-auth/access.js";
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
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  row(
    "Auth",
    hasDatabase()
      ? `argon2id sessions + ${allowedOperators().size} allowlisted operator(s)`
      : `UNAVAILABLE - no DATABASE_URL, every login will return 503`,
  );

  
  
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

  if (allowedOperators().size === 0)
    console.warn(
      `[Sentinel] ! ALLOWED_OPERATORS is empty - every account will be denied. Set it in .env.`,
    );

  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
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
