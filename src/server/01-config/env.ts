/**
 * ===========================================================================
 *  1.1  ENVIRONMENT - read settings, then refuse to start if they are wrong
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Loads .env, picks the AI provider, and validates that the settings the
 *    server cannot run without are actually present.
 *
 *  WHY IT EXISTS
 *    A missing setting should stop the server with a sentence naming the
 *    setting - not crash later, deep inside a library, thousands of lines
 *    from the real mistake. Everything here runs once, at import time.
 *
 *  WHY IT IS FIRST
 *    Every other module reads its configuration from here, so this is the
 *    root of the dependency tree. It must not import from anywhere else in
 *    src/server, or the validation could run after the thing it validates.
 *
 *  WHY VALIDATION IS A FUNCTION, NOT AN IMPORT SIDE EFFECT
 *    It used to run - and call process.exit(1) - the moment this module was
 *    imported. That made the whole server untestable: importing ANY module,
 *    however pure, transitively reached this one and killed the test process.
 *
 *    The test suite found that on its first run. It is a good example of a
 *    general rule: a module that DOES something when you import it cannot be
 *    reasoned about in isolation. Reading configuration at import time is
 *    fine; acting on it is not. The entry point now calls
 *    validateEnvironment() explicitly, so the exit is a decision the program
 *    makes rather than a side effect of a file being loaded.
 *
 *  EDIT THIS FILE WHEN
 *    - a new setting becomes mandatory (add it to REQUIRED_VARS)
 *    - you add a third AI provider (extend AI_PROVIDERS and providerFor)
 */
import "dotenv/config";

/** The providers this server knows how to talk to. */
const AI_PROVIDERS = ["anthropic", "qwen"] as const;
export type AiProvider = (typeof AI_PROVIDERS)[number];

function fatal(...lines: string[]): never {
  for (const line of lines) console.error(`[Sentinel] ${line}`);
  process.exit(1);
}


// ---------------------------------------------------------------------------
// 1.1.0  Reading settings safely - blank means ABSENT
// ---------------------------------------------------------------------------
/**
 * .env files are edited by hand, and "leave it blank to use the default" is
 * the natural way to turn a setting off. .env.example says exactly that.
 *
 * But `process.env.X ?? fallback` only falls back on UNDEFINED. A blank line
 * in .env produces "", which is defined, so the default never applies:
 *
 *     PUBLIC_MODEL=          ->  ""     -> the server asks for a model named ""
 *     AUDIT_MAX_TOKENS=      ->  Number("") === 0  -> a zero-token ceiling
 *     MONTHLY_BUDGET_USD=    ->  0      -> every audit refused, budget exhausted
 *
 * The first of those shipped: a banner reading "Demo model :" with nothing
 * after it, and audits failing on an empty model name. The documented way to
 * use the setting was the way to break it.
 *
 * These helpers treat blank and whitespace as absent, and - for numbers -
 * treat unparseable values as absent too, since NaN silently poisons every
 * comparison it touches.
 */
export function envStr(name: string, fallback: string): string {
  const raw = process.env[name]?.trim();
  return raw ? raw : fallback;
}

export function envNum(name: string, fallback: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) return fallback;
  const n = Number(raw);
  return Number.isFinite(n) ? n : fallback;
}

/** A comma-separated setting, with blank entries dropped. */
export function envList(name: string, fallback: string): string[] {
  return envStr(name, fallback)
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

// ---------------------------------------------------------------------------
// 1.1.1  Which provider is primary
// ---------------------------------------------------------------------------
// The audit is one structured-output call, so the provider is swappable. Qwen
// is reached through its OpenAI-compatible endpoint, which supports the forced
// function call the audit relies on. Which key is required depends on this.
export const AI_PROVIDER = envStr("AI_PROVIDER", "qwen").toLowerCase() as AiProvider;

/**
 * Which provider serves a model, inferred from its name.
 *
 * Dispatching on the MODEL rather than on AI_PROVIDER is deliberate: the model
 * ladder (6.1) can span both providers within one session, so a single global
 * setting cannot answer "who serves this particular call".
 */
/**
 * Model-name prefixes served by the OPENAI-COMPATIBLE client.
 *
 * "qwen" is not the only thing that path can serve, and treating it as such
 * was a real trap. Alibaba Model Studio hosts DeepSeek from the same endpoint
 * with the same key, so switching AUDIT_MODEL to a deepseek name is correct
 * in every visible way - and it failed with "No ANTHROPIC_API_KEY
 * configured", because the dispatch below fell through to Anthropic on a name
 * that did not begin with "qwen".
 *
 * The error named the wrong provider, the wrong variable, and a key the user
 * had no reason to own. Add a prefix here when pointing at another
 * OpenAI-compatible vendor whose names do not start with one of these.
 */
// kimi/moonshot join qwen and deepseek: Alibaba Model Studio resells Moonshot's
// Kimi models on the SAME OpenAI-compatible endpoint and the SAME key, so a
// switch to a Kimi model is a pure AUDIT_MODEL change - but only if its name
// routes here rather than falling through to Anthropic. The match is
// case-insensitive because vendors spell these inconsistently (e.g. a
// "Moonshot-Kimi-..." name would miss a case-sensitive "moonshot" prefix).
const OPENAI_COMPATIBLE_PREFIXES = ["qwen", "deepseek", "kimi", "moonshot"];

export function providerFor(model: string): AiProvider {
  const lower = model.toLowerCase();
  return OPENAI_COMPATIBLE_PREFIXES.some((p) => lower.startsWith(p))
    ? "qwen"
    : "anthropic";
}

// ---------------------------------------------------------------------------
// 1.1.2  Which keys we actually have
// ---------------------------------------------------------------------------
/**
 * FUNCTIONS, NOT CONSTANTS - and the bug that made the difference matter.
 *
 * These used to be `const hasQwenKey = Boolean(process.env.QWEN_API_KEY)`,
 * evaluated the instant this module was imported. Anything that reached
 * 01-config transitively - which is nearly everything - froze the answer
 * before a caller had a chance to set the variable.
 *
 * That is the SAME mistake environmentProblems() made and this file already
 * documents: reading configuration at import time rather than when someone
 * asks. It was found by an end-to-end test that set QWEN_API_KEY in its
 * setup, after the import graph had already been walked, and got "No
 * QWEN_API_KEY configured" from a process where the variable was plainly set.
 *
 * In production it looks harmless because nothing changes the environment
 * after startup. It is still the wrong shape, and the wrong shape is what
 * makes a thing untestable.
 */
export const hasQwenKey = () => Boolean(process.env.QWEN_API_KEY?.trim());
export const hasAnthropicKey = () => Boolean(process.env.ANTHROPIC_API_KEY?.trim());

/** Can this server run an audit at all? Reported at startup, enforced at call time. */
export const hasAnyProviderKey = () => hasQwenKey() || hasAnthropicKey();

// ---------------------------------------------------------------------------
// 1.1.3  Fail fast, with the fix in the message
// ---------------------------------------------------------------------------
/**
 * Nothing is unconditionally required any more.
 *
 * SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY used to be. Authentication is
 * now argon2id plus a sessions table this project owns (5.5, 5.6), so a
 * third-party service is no longer part of starting up.
 */
const REQUIRED_VARS: readonly string[] = [];

/**
 * Every reason this server must refuse to start, as a list of sentences.
 *
 * Pure: it reads process.env and returns problems. It never exits, never
 * logs, and can therefore be tested. `validateEnvironment` below is the thin
 * wrapper that turns those problems into an exit.
 */
export function environmentProblems(): string[] {
  const problems: string[] = [];

  // Read process.env HERE rather than using the module-level constants above.
  // Those are captured once at import, so a function that consulted them would
  // return the same answer forever regardless of its input - which is not what
  // "pure" means, and made this untestable. The constants stay for the rest of
  // the app, which reads configuration once at startup by design.
  const provider = envStr("AI_PROVIDER", "qwen").toLowerCase();

  if (!AI_PROVIDERS.includes(provider as AiProvider))
    problems.push(
      `AI_PROVIDER must be one of ${AI_PROVIDERS.join(" | ")}, got "${provider}".`,
    );

  const missing = REQUIRED_VARS.filter((k) => !process.env[k]);
  if (missing.length > 0)
    problems.push(
      `Missing required environment variable(s): ${missing.join(", ")}. ` +
        `Copy .env.example to .env and fill these in before starting.`,
    );

  // A MISSING PROVIDER KEY IS NO LONGER FATAL, and that is a deliberate
  // change rather than a relaxation of standards.
  //
  // This check made sense when calling a model was the whole of the backend.
  // It is not any more: authentication, history, budgets, tokens, the event
  // log and every database route work without ever contacting a provider. So
  // refusing to boot punished the operator for a capability most requests
  // never touch - and blocked development entirely whenever a key was being
  // rotated.
  //
  // Audits now refuse at CALL time, with a message naming the missing
  // variable, which is where the problem actually is. Startup says so once,
  // loudly, in the banner (8.2), so nobody is surprised later.
  //
  // The general rule: fail fast on what makes the service WRONG, not on what
  // makes one feature unavailable.

  // A model name is only usable if ITS provider has a key.
  //
  // The ladder drops tiers it cannot serve (6.1), but PUBLIC_MODEL and
  // AUDIT_MODEL bypass that filter entirely - so setting them to Claude models
  // while AI_PROVIDER=qwen used to start cleanly, print
  //
  //     Model ladder : qwen-flash -> qwen-plus >20k     (correct)
  //     Demo model   : claude-haiku-4-5                 (impossible)
  //
  // ...and then 404 on every single request, because DashScope was being asked
  // for a Claude model. The banner showed the contradiction and nothing
  // objected. Two settings that cannot both be true is exactly what startup
  // validation is for.
  for (const name of ["PUBLIC_MODEL", "AUDIT_MODEL"] as const) {
    const model = process.env[name]?.trim();
    if (!model) continue; // blank means "use the provider default" - fine
    const served = providerFor(model);
    const keyVar = served === "qwen" ? "QWEN_API_KEY" : "ANTHROPIC_API_KEY";
    if (!process.env[keyVar])
      problems.push(
        `${name} is "${model}", which is served by ${served}, but ${keyVar} is not set. ` +
          `Leave ${name} blank to use the default for AI_PROVIDER=${provider}, or set ${keyVar}.`,
      );
  }

  // The same trap one level down: if every ladder tier is dropped for want of a
  // key, the ladder silently becomes empty and everything falls back to one
  // model. Better to say so than to let it look like the ladder is working.
  const ladder = envList("MODEL_LADDER", "");
  if (ladder.length > 0) {
    const usable = ladder.filter((m) =>
      providerFor(m) === "qwen"
        ? Boolean(process.env.QWEN_API_KEY)
        : Boolean(process.env.ANTHROPIC_API_KEY),
    );
    if (usable.length === 0)
      problems.push(
        `MODEL_LADDER lists only models whose provider has no key (${ladder.join(", ")}). ` +
          `Every tier would be dropped, leaving no ladder at all.`,
      );
  }

  return problems;
}

/**
 * Refuse to start if anything is wrong. Called once, explicitly, by the entry
 * point - see the header for why this is not an import side effect.
 */
export function validateEnvironment(): void {
  const problems = environmentProblems();
  if (problems.length === 0) return;
  fatal("FATAL: cannot start.", ...problems);
}

// ---------------------------------------------------------------------------
// 1.1.4  Plain flags other modules read
// ---------------------------------------------------------------------------
export const IS_PRODUCTION = process.env.NODE_ENV === "production";
/**
 * Exactly `npm run dev` (which forces NODE_ENV=development). Deliberately NOT
 * "anything but production": the test runner sets NODE_ENV=test, and tests must
 * see production-like security behaviour, not the dev conveniences keyed here.
 */
export const IS_DEVELOPMENT = process.env.NODE_ENV === "development";
export const PORT = process.env.PORT ? parseInt(process.env.PORT) : 3000;

/**
 * The interface to bind to.
 *
 *  THE DEFAULT IS 0.0.0.0, AND THAT IS WIDER THAN MOST PEOPLE EXPECT.
 *    Every interface: loopback, ethernet, wifi. On a laptop joined to a
 *    university or coffee-shop network, the application is reachable by
 *    everyone else on it, and the login form is served over plain HTTP.
 *
 *  IT STAYS 0.0.0.0 ANYWAY, deliberately, because the container needs it.
 *    Inside Docker, binding to 127.0.0.1 binds to the CONTAINER's loopback,
 *    so the published port maps to nothing and the service is unreachable
 *    with no error to explain it. Changing this default to be safer on a
 *    laptop would silently break every deployment.
 *
 *    So the default is the one that cannot break, and the banner says loudly
 *    what it means. HOST=127.0.0.1 is the right setting for development on a
 *    machine on somebody else's network.
 */
export const HOST = envStr("HOST", "0.0.0.0");
export const TRUST_PROXY_HOPS = envNum("TRUST_PROXY_HOPS", 0);
export const CLI_EXECUTION_ENABLED =
  process.env.ENABLE_CLI_EXECUTION === "true";

/**
 * The interactive operator shell (a real PTY over a WebSocket, 8.5). This is a
 * DELIBERATE hole in the no-arbitrary-commands posture (3.6), so it is its own
 * switch, separate from CLI_EXECUTION_ENABLED, and OFF by default. It is for a
 * trusted, non-public host the operator owns (e.g. a box reached only over a
 * private tailnet). It never widens for a public visitor - the socket still
 * demands an allowlisted operator session - but where the allowlisted scanner
 * runner refuses anything but a fixed command, this runs whatever is typed. Turn
 * it on only where "an operator can run any command" is a thing you intend.
 */
export const OPERATOR_SHELL_ENABLED =
  process.env.ENABLE_OPERATOR_SHELL === "true";

/**
 * The operator terminal's second password (client-side UX lock, C8.11). NOT a
 * security boundary - /api/execute enforces an operator session regardless - so
 * it lives in plain .env and is served only to operators via /api/runtime, not
 * built into the public bundle and never prefixed VITE_. Default keeps the
 * historical value so an install that sets nothing behaves as before.
 */
export const TERMINAL_PASSPHRASE = envStr(
  "TERMINAL_PASSPHRASE",
  "hunt-the-weakness",
);

/**
 * Network scanning (7.9, 3.14).
 *
 *  SEPARATE FROM CLI_EXECUTION_ENABLED ON PURPOSE. They are different
 *  permissions with different consequences: one runs dependency auditors
 *  against this project's own files, the other sends packets to other
 *  machines. Somebody who wants `npm audit` from the interface should not
 *  get a port scanner as a side effect of the same switch.
 *
 *  === true, not a truthiness check. Any other value, including "1" or
 *  "yes", leaves it off - the safe direction for a flag whose consequence is
 *  traffic aimed at other people's computers.
 */
export const SCANNING_ENABLED = process.env.SCANNING_ENABLED === "true";

/**
 * Host self-audit (7.13, 3.15-3.19).
 *
 *  READS THIS MACHINE, THE ONE RUNNING SENTINEL. Separate from SCANNING_ENABLED
 *  because the consequence is different again: this sends no packets to anyone
 *  and touches no other host, it runs fixed read-only probes against the local
 *  box (its sshd config, listening ports, file modes, installed packages). It
 *  is still off by default and operator-only, because the report it produces -
 *  where the private keys are, which ports face the network - is a map an
 *  attacker would value, and because it names Sentinel's own .env.
 *
 *  === true, not a truthiness check, for the same reason as the others: only
 *  the exact word turns it on.
 */
export const HOST_AUDIT_ENABLED = process.env.HOST_AUDIT_ENABLED === "true";
