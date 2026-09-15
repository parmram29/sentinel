/**
 * Preflight check: `npm run doctor`
 *
 * Answers "why isn't this working" without reading server logs. Checks the
 * environment the server will actually see, then makes two real provider
 * calls:
 *
 *   1. a trivial forced function call, which proves the key, the region, and
 *      the endpoint; and
 *   2. the actual audit request - the real system prompt, the real nested
 *      response schema, the real AUDIT_MAX_TOKENS, against the model the
 *      ladder would pick.
 *
 * The second call exists because the first one passing proves less than it
 * looks like it does. A provider can accept a two-property ping schema and
 * reject a nested one, or moderate a security-auditing prompt it would never
 * see in a ping. Every audit then fails while the preflight stays green.
 *
 * Never prints a secret: keys are shown masked, only to confirm which one is
 * loaded.
 */
import "dotenv/config";
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import fs from "fs";
import path from "path";
import { networkInterfaces } from "node:os";
import { execFileSync } from "node:child_process";
import { SYSTEM_INSTRUCTION, AUDIT_RESPONSE_SCHEMA } from "../src/constants.js";

// FROM THE CONFIG LAYER, NOT FROM process.env.
//   This script used to resolve every setting itself, with ?? defaults. That
//   is the bug envStr (1.1) exists to prevent: a blank line in .env is an
//   empty STRING, which is defined, so ?? keeps it. Every blank the user had
//   left at its documented default arrived here as "".
//
//   The damage was not a wrong label. baseURL became "", so the OpenAI SDK
//   fell back to api.openai.com and the DashScope key was rejected by
//   OpenAI - and doctor then blamed the user's region. A diagnostic that
//   misdiagnoses is worse than one that says nothing, because it is believed.
import { MAX_TOKENS } from "../src/server/01-config/limits.js";
import {
  OPERATOR_MODEL,
  PUBLIC_MODEL,
  qwenBaseUrl,
  withRegion,
} from "../src/server/01-config/models.js";
import { MODEL_LADDER } from "../src/server/06-ai/ladder.js";
import { needsThinkingDisabled, supportsForcedToolCall } from "../src/server/06-ai/audit.js";

const ok = (m: string) => console.log(`  \x1b[32m[ok]\x1b[0m ${m}`);
const bad = (m: string) => console.log(`  \x1b[31m[!!]\x1b[0m ${m}`);
const warn = (m: string) => console.log(`  \x1b[33m*\x1b[0m ${m}`);
const head = (m: string) => console.log(`\n\x1b[1m${m}\x1b[0m`);

/** Enough of a key to identify it, never enough to use it. */
function mask(v: string): string {
  if (v.length <= 12) return "*".repeat(v.length);
  return `${v.slice(0, 6)}...${v.slice(-4)}`;
}

/**
 * WHAT KIND OF THING FIXES THIS.
 *
 *   The footer used to end every run with "Fix in .env", which is true of
 *   about half of what this script checks and actively misleading about the
 *   rest. Somebody whose real problem was an unrun migration, a missing nmap,
 *   or a variable exported in their shell got sent to edit a file where the
 *   answer was never going to be - and the one place they were told to look
 *   was the one place that looked correct.
 *
 *   So each failure now says what SORT of fix it needs, and the footer names
 *   only the sorts that actually came up.
 */
type Remedy = "env" | "command" | "install";

let failures = 0;
const remedies = new Set<Remedy>();

const fail = (m: string, remedy: Remedy = "env") => {
  bad(m);
  failures++;
  remedies.add(remedy);
};

// ---------------------------------------------------------------
// THE MACHINE ITSELF, checked before anything that depends on it.
//
//   On a fresh install the first failures are not configuration, they are
//   absence: Node too old for the syntax this code uses, no psql to create a
//   database with, no nmap when scanning is switched on. Each produces an
//   error somewhere far from its cause - a syntax error deep in a dependency,
//   a connection refused, an ENOENT from a route.
//
//   Checking here means the answer is "install this" rather than a stack
//   trace to interpret.
head("This machine");

{
  const major = Number(process.versions.node.split(".")[0]);
  if (major >= 20) ok(`Node                  v${process.versions.node}`);
  else
    fail(
      `Node v${process.versions.node} is too old - this needs v20 or newer.\n` +
        `                        On Kali the packaged Node is often older than the project needs:\n` +
        `                          curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash\n` +
        `                          nvm install 22`,
      "install",
    );
}

// ---------------------------------------------------------------
// DOES argon2 ACTUALLY LOAD UNDER THE NODE THAT IS RUNNING NOW?
//
//   argon2 is a native addon. npm install compiles or downloads a binary for
//   the Node ABI present AT THAT MOMENT, and nothing rechecks it afterwards.
//   Switch Node major versions later - nvm makes that a one-word action - and
//   the binary no longer matches the runtime that is loading it.
//
//   THE FAILURE MODE IS THE REASON THIS CHECK EXISTS. It is not an exception.
//   The process takes SIGSEGV and dies with exit 139 and no output at all, so:
//
//     npm run analyst -- --create you@example.com --duty operator
//
//   prompts for a password, accepts it, and returns to the shell having
//   printed nothing and created nothing. Every visible signal says the machine
//   is fine. This cost real time to diagnose by hand.
//
//   IN A CHILD PROCESS, and that is not incidental: a segfault cannot be
//   caught. Probing argon2 in this process would kill doctor with the same
//   silence it exists to explain. The child dies, doctor reads the signal.
{
  const probe =
    "import('argon2')" +
    ".then(m => m.default.hash('doctor-probe'))" +
    ".then(() => process.exit(0))" +
    ".catch(() => process.exit(3))";

  let status: number | null = 0;
  let signal: string | null = null;
  let message = "";

  try {
    execFileSync(process.execPath, ["-e", probe], { stdio: "ignore", timeout: 30_000 });
  } catch (err: any) {
    status = err?.status ?? null;
    signal = err?.signal ?? null;
    message = String(err?.message ?? err);
  }

  const crashed = signal === "SIGSEGV" || signal === "SIGBUS" || status === 139;

  if (crashed)
    fail(
      `argon2                built for a DIFFERENT Node than the v${process.versions.node} running now.\n` +
        `                        It is a native addon, so it crashes the process outright rather\n` +
        `                        than raising an error - which is why creating an account exits\n` +
        `                        silently and does nothing. Rebuild it against this Node:\n` +
        `                          rm -rf node_modules && npm install`,
      "command",
    );
  else if (status === 3)
    fail(
      `argon2                installed but will not load, so nobody can log in and no\n` +
        `                        account can be created. Rebuild it:\n` +
        `                          rm -rf node_modules && npm install`,
      "command",
    );
  else if (status !== 0 || signal)
    // A timeout, or something else entirely. Say what happened rather than
    // guessing at a remedy for it.
    warn(`argon2                probe did not finish cleanly: ${message.split("\n")[0]}`);
  else ok("argon2                loads and hashes");
}

/** Is a binary on PATH? execFileSync so no shell is involved, per 3.6. */
function onPath(binary: string): boolean {
  try {
    execFileSync("which", [binary], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

if (onPath("psql")) ok("psql                  present");
else
  warn(
    "psql                  not on PATH - you can still run the server, but not\n" +
      "                        createdb, and not the backup script.\n" +
      "                          sudo apt install postgresql postgresql-client",
  );

// Only worth mentioning when the feature that needs them is on. A warning
// about a missing nmap on a machine that will never scan is noise, and a
// warning nobody needs is a warning nobody reads.
if (process.env.SCANNING_ENABLED === "true") {
  for (const binary of ["nmap", "nikto"]) {
    if (onPath(binary)) ok(`${binary.padEnd(21)} present`);
    else
      fail(
        `${binary.padEnd(21)} missing, and SCANNING_ENABLED is true. Any scan using it\n` +
          `                        returns 503 until:  sudo apt install ${binary}`,
        "install",
      );
  }
}

// The host self-audit (7.13) degrades instead of failing: a missing probe
// binary becomes a reported GAP, not a 503, so these are warnings, not
// blockers. The point is to tell the operator WHICH parts of the audit will
// be blind before they run it, rather than after they read a thin report.
if (process.env.HOST_AUDIT_ENABLED === "true") {
  for (const binary of ["ss", "dpkg-query", "ufw", "pip3", "npm"]) {
    if (onPath(binary)) ok(`${binary.padEnd(21)} present (host audit)`);
    else
      warn(
        `${binary.padEnd(21)} missing - the host audit will report its checks as a\n` +
          `                        gap rather than fail. Install it to close that blind spot.`,
      );
  }
  if (process.env.DEPENDENCY_SCAN !== "true")
    warn(
      "DEPENDENCY_SCAN is off, so the host audit will not check installed\n" +
        "                        packages against OSV (it reports that as a gap).",
    );
}

// ---------------------------------------------------------------
head("Environment");

const provider = process.env.AI_PROVIDER ?? "anthropic";
if (!["anthropic", "qwen"].includes(provider))
  fail(`AI_PROVIDER is "${provider}" - must be "anthropic" or "qwen"`);
else ok(`AI_PROVIDER            ${provider}`);

// SUPABASE IS GONE, AND THIS USED TO INSIST ON IT.
//   Phase 2 replaced it with argon2id and a sessions table this project owns.
//   The check stayed, reporting "missing - the server will not start" about
//   two variables the server has not read since. The server starts fine
//   without them.
//
//   That is worse than a cosmetic lie. A diagnostic exists to be believed, so
//   a false blocker sends somebody to provision an account they do not need,
//   and teaches them that this tool's failures can be ignored - which is
//   exactly when it reports a real one. Same lesson as the startup banner
//   that still named Supabase in 8.2.


const providerKeyName =
  provider === "qwen" ? "QWEN_API_KEY" : "ANTHROPIC_API_KEY";
const providerKey = process.env[providerKeyName];
if (!providerKey)
  fail(`${providerKeyName.padEnd(21)} missing - required for AI_PROVIDER=${provider}`);
else ok(`${providerKeyName.padEnd(21)} ${mask(providerKey)}`);

const operators = (process.env.ALLOWED_OPERATORS ?? "")
  .split(",")
  .map((e) => e.trim())
  .filter(Boolean);
const publicDemo = process.env.PUBLIC_DEMO === "true";

if (operators.length) ok(`ALLOWED_OPERATORS     ${operators.join(", ")}`);
else if (publicDemo)
  warn("ALLOWED_OPERATORS     empty - anyone can use the demo, nobody gets operator access");
else
  fail(
    "ALLOWED_OPERATORS     empty and PUBLIC_DEMO is off - every request will be denied",
  );

ok(`PUBLIC_DEMO           ${publicDemo ? "on" : "off (login required)"}`);

// THE CHALLENGE, AND THE ONE WAY IT CAN BE HALF-CONFIGURED.
//   A secret with no site key means the widget cannot render, so nobody can
//   obtain a token and every guarded request is refused - a locked door with
//   no handle. It is silent from the outside, which is exactly the sort of
//   thing a preflight exists to say out loud.
{
  const secret = process.env.TURNSTILE_SECRET_KEY?.trim();
  const site = process.env.TURNSTILE_SITE_KEY?.trim();

  if (!secret) {
    ok("CAPTCHA               (off - no TURNSTILE_SECRET_KEY, so nothing is challenged)");
    if (site)
      warn(
        "TURNSTILE_SITE_KEY is set but TURNSTILE_SECRET_KEY is not, so the\n" +
          "                        challenge is OFF. The site key alone verifies nothing.",
      );
  } else if (!site) {
    fail(
      "CAPTCHA               TURNSTILE_SECRET_KEY is set but TURNSTILE_SITE_KEY is not.\n" +
        "                        The widget cannot render without it, so NOBODY can log in\n" +
        "                        or use the demo. Set it, or remove the secret.",
    );
  } else {
    ok(`CAPTCHA               Turnstile on (site key ${mask(site)})`);
    if (publicDemo)
      ok("                      anonymous audits are challenged; operators are not");
  }
}

// ---------------------------------------------------------------
// CAN ANYBODY ACTUALLY LOG IN?
//
//   doctor checked the provider thoroughly and said NOTHING about the
//   database, so "why can't I log in on my site" was unanswerable by the
//   tool built to answer exactly that. The server returns:
//
//     Authentication requires a database. DATABASE_URL is not set.
//
//   and that message is the whole truth, but it only appears at the moment
//   somebody tries to log in - which on a deployed site is after the demo.
//
//   Logging in needs FOUR things true at once, and any one of them missing
//   produces a site that looks completely healthy. Three of the four were
//   invisible until now, so a preflight that skipped them was answering the
//   easy half of the question.
const databaseUrl = process.env.DATABASE_URL?.trim();

if (!databaseUrl) {
  // A warning and not a failure: auditing works fine without a database, and
  // the evaluation harness runs with none at all. It is only login,
  // persistence and the budget ledger that need it.
  warn(
    "DATABASE_URL          not set - NOBODY CAN LOG IN. Accounts and sessions " +
      "are Postgres tables.\n" +
      "                        Auditing still works. To enable login:\n" +
      "                          1. set DATABASE_URL in .env\n" +
      "                          2. npm run migrate\n" +
      "                          3. npm run analyst -- --create you@example.com --duty operator\n" +
      "                          4. put that same email in ALLOWED_OPERATORS",
  );
} else {
  ok(`DATABASE_URL          ${databaseUrl.replace(/:\/\/[^@]*@/, "://***@")}`);

  // A '/' IN THE PASSWORD SILENTLY TRUNCATES THE DSN.
  //   postgres://user:pa/ss@host/db parses with the host wrong and no error
  //   worth reading. This is why the docs say `openssl rand -hex 32` and
  //   specifically not -base64, which emits '/' about half the time.
  const credentials = databaseUrl.match(/:\/\/[^:]*:([^@]*)@/)?.[1] ?? "";
  if (credentials.includes("/") || credentials.includes("@"))
    fail(
      "DATABASE_URL password contains '/' or '@', which breaks the connection " +
        "string. Percent-encode it, or regenerate with: openssl rand -hex 32",
    );
}

// ---------------------------------------------------------------
// WHERE THIS WILL LISTEN, which decides whether a second machine can reach
// it and whether anybody else on the network can too.
{
  const host = process.env.HOST?.trim() || "0.0.0.0";
  const port = process.env.PORT?.trim() || "3000";

  if (host === "127.0.0.1" || host === "localhost") {
    ok(`HOST                  ${host} - this machine only (use an SSH tunnel to reach it)`);
  } else {
    const addrs: string[] = [];
    for (const list of Object.values(networkInterfaces()))
      for (const a of list ?? []) if (a.family === "IPv4" && !a.internal) addrs.push(a.address);

    // A warning rather than a failure. It is the correct setting inside a
    // container, and the wrong one on a laptop joined to a network somebody
    // else runs - doctor cannot tell which this is, so it says what it means
    // and lets the operator decide.
    warn(
      `HOST                  ${host} - every interface` +
        (addrs.length
          ? `, so anybody on this network can reach\n` +
            `                        ${addrs.map((a) => `http://${a}:${port}`).join(", ")}\n` +
            `                        over plain HTTP, session cookie included.\n` +
            `                        See docs/TWO-MACHINES.md - an SSH tunnel is less work than TLS.`
          : ""),
    );
  }
}

// ---------------------------------------------------------------
// VULNERABILITY DATA. Both of these are optional and both are silent when
// absent, which is exactly why they belong in a preflight: a signal that is
// off looks identical to a signal that found nothing.
if (process.env.NVD_API_KEY?.trim())
  ok("NVD_API_KEY           set - CVSS enrichment on for CVEs OSV does not score");
else
  ok(
    "NVD_API_KEY           (unset - OSV's own CVSS vectors only, which covers most advisories)",
  );

try {
  const { kevCatalogue } = await import("../src/server/03-detect/kev.js");
  const kev = kevCatalogue();
  if (!kev) {
    ok("CISA KEV              (no snapshot - run \"npm run kev\" to switch the signal on)");
  } else {
    const age = Math.floor(
      (Date.now() - Date.parse(kev.released)) / 86_400_000,
    );
    const line = `CISA KEV              ${kev.entries.size} entries, released ${kev.released}`;
    // CISA adds entries most weeks, so a stale snapshot reports a
    // vulnerability being exploited today as though nobody had used it.
    if (Number.isFinite(age) && age > 30)
      warn(`${line} (${age} days old - run "npm run kev")`);
    else ok(line);
  }
} catch {
  // Never let a diagnostic's own enrichment check fail the diagnostic.
}

// ---------------------------------------------------------------
// Model overrides, and WHERE each value came from.
//
// "I changed .env and nothing happened" has three causes, and two of them are
// invisible without this block:
//
//   1. the edit went into .env.example, which is never read;
//   2. the variable is exported in the SHELL, and dotenv does not override an
//      existing process.env value - so the shell silently wins forever;
//   3. a stale server process is still running with its own older copy.
//
// Printing the resolved value next to its source turns all three from a
// mystery into a line of output.
head("Model settings");

/** Values as written in .env, so shell overrides can be spotted. */
/**
 * A key set twice in .env, with the LAST one winning.
 *
 * WHY THIS IS WORTH ITS OWN CHECK.
 *   dotenv parses top to bottom into an object, so a later assignment
 *   silently replaces an earlier one. Nothing warns. That turns an ordinary
 *   editing mistake - pasting a setting into a new section while the
 *   original is still further down - into a configuration that is quietly
 *   not what anybody wrote.
 *
 *   Seen for real: AUDIT_MODEL and PUBLIC_MODEL were both set to DeepSeek
 *   models, and PUBLIC_MODEL= appeared blank again in a later section. The
 *   blank won, PUBLIC_MODEL fell back to the AI_PROVIDER default, and the
 *   demo served a different vendor from the audits with nothing anywhere
 *   saying so.
 *
 *   The blank case is the nastiest, because the value that wins is not even
 *   visible in the file - it comes from a default in the code.
 */
function duplicateKeys(text: string): Map<string, number[]> {
  const lines = new Map<string, number[]>();
  text.split("\n").forEach((line, i) => {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=/);
    if (!m) return;
    lines.set(m[1], [...(lines.get(m[1]) ?? []), i + 1]);
  });
  return new Map([...lines].filter(([, at]) => at.length > 1));
}

function readDotEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  try {
    const text = fs.readFileSync(path.join(process.cwd(), ".env"), "utf8");

    for (const [key, at] of duplicateKeys(text)) {
      bad(
        `${key} is set ${at.length} times in .env (lines ${at.join(", ")}). ` +
          `The LAST one wins, so line ${at[at.length - 1]} is the value in ` +
          `effect. Delete the others.`,
      );
    }

    for (const line of text.split("\n")) {
      const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)$/);
      if (m) out[m[1]] = m[2].trim().replace(/^["']|["']$/g, "");
    }
  } catch {
    warn("no .env file found in the project root");
  }
  return out;
}

const dotEnv = readDotEnv();

for (const key of ["PUBLIC_MODEL", "AUDIT_MODEL", "MODEL_LADDER", "AUDIT_MAX_TOKENS"]) {
  const live = process.env[key];
  const inFile = dotEnv[key];

  if (!live) {
    ok(`${key.padEnd(21)} (unset - using the default for AI_PROVIDER=${provider})`);
    continue;
  }

  // dotenv never overwrites a variable the shell already set, so a mismatch
  // means the shell is winning and editing .env will change nothing.
  if (inFile !== undefined && inFile !== live) {
    fail(
      `${key.padEnd(21)} ${live}  <- FROM YOUR SHELL, overriding .env ("${inFile}"). ` +
        `Run:  unset ${key}`,
      // NOT an .env fix, and this was the case that made the old footer
      // actively harmful: the file already says the right thing.
      "command",
    );
    continue;
  }

  if (inFile === undefined) {
    fail(
      `${key.padEnd(21)} ${live}  <- FROM YOUR SHELL, not from .env. Run:  unset ${key}`,
      "command",
    );
    continue;
  }

  ok(`${key.padEnd(21)} ${live}  (from .env)`);
}

// ---------------------------------------------------------------
// The "Provider" heading is printed by main(), not here. This block runs at
// import time while the provider calls are async, so a heading at this point
// appeared before the database section that main() prints, and every provider
// result landed under the wrong one.

const AUDIT_TOOL = {
  name: "ping",
  description: "Reply that you are reachable.",
  schema: {
    type: "object" as const,
    properties: { status: { type: "string" } },
    required: ["status"],
    additionalProperties: false,
  },
};

// A trivial ping proves the key, the region, and the endpoint. It does not
// prove the audit works: the real call carries a 5 KB system prompt, a nested
// response schema, and a much larger output ceiling, and a provider can accept
// the first and reject the second. That gap is exactly what made an audit
// failure hard to diagnose, so the real request shape is tested too.
const SAMPLE_PAYLOAD = `Audit the following payload:

const DB_PASSWORD = "hunter2";
app.get("/u/:id", (req, res) => db.query("SELECT * FROM users WHERE id = " + req.params.id));`;

const JSON_MODE_INSTRUCTION = `RESPONSE FORMAT
Return ONLY a single JSON object conforming exactly to this JSON Schema. No prose, no explanation, no markdown code fences.

${JSON.stringify(AUDIT_RESPONSE_SCHEMA)}`;

function qwenModels() {
  // Every value below is what the SERVER will use, because it comes from the
  // same functions the server calls. Doctor's whole promise is that it tests
  // the real configuration, and it can only keep that by refusing to have an
  // opinion of its own about what a setting means.
  const baseURL = qwenBaseUrl();
  const region = /dashscope-us\./.test(baseURL)
    ? "US (Virginia)"
    : /dashscope-intl\./.test(baseURL)
      ? "Singapore / International"
      : "Beijing / China";

  const demo = withRegion(PUBLIC_MODEL);

  // Every tier gets tested, not just the first. The ladder picks by payload
  // size, so a repo of small files can pass for weeks on the cheap tier and
  // then fail the first time someone audits a 20 KB file on the expensive one
  // - a tier that had never once been exercised.
  //
  // An empty ladder is not an error: selectModel() falls back to
  // OPERATOR_MODEL for it (6.1), so that is what gets tested.
  const ladder = MODEL_LADDER.map(withRegion);
  const audit = ladder.length > 0 ? ladder : [withRegion(OPERATOR_MODEL)];

  return { baseURL, region, demo, audit };
}

async function checkQwen(apiKey: string) {
  const { baseURL, region, demo, audit } = qwenModels();

  console.log(`  region  ${region}`);
  console.log(`  demo model    ${demo}`);
  console.log(
    `  audit ladder  ${audit.join(" -> ")}  (max_tokens ${MAX_TOKENS.toLocaleString()})`,
  );
  console.log(`  calling ${baseURL} ...`);

  const client = new OpenAI({ apiKey, baseURL });

  // 1. Reachability - ASKED THE WAY THE SERVER WOULD ASK.
  //
  //   This used to force a tool call unconditionally, and then reported a
  //   hard failure for DeepSeek with the advice "try a different model".
  //   That was wrong twice over: the server did not force a tool call for
  //   these models, so the thing doctor tested was not the thing that runs;
  //   and the audit worked perfectly well through JSON mode, so the model
  //   needed no changing.
  //
  //   A diagnostic that tests a path the product does not take will
  //   eventually condemn a working configuration. That is worse than no
  //   check, because somebody acts on it.
  //
  //   THE SAME RULE APPLIES TO enable_thinking, and it is why the parameter
  //   is spread in below rather than left out. The server now sends it to
  //   deepseek so it can force a tool call; doctor omitting it would
  //   reproduce the original 400 and report a broken configuration that
  //   works. Whatever runAudit sends, this has to send.
  const forced = supportsForcedToolCall(demo);
  const t0 = Date.now();

  if (forced) {
    const resp = await client.chat.completions.create({
      model: demo,
      max_tokens: 100,
      messages: [{ role: "user", content: "Reply using the ping tool." }],
      tools: [
        {
          type: "function",
          function: {
            name: AUDIT_TOOL.name,
            description: AUDIT_TOOL.description,
            parameters: AUDIT_TOOL.schema as any,
          },
        },
      ],
      tool_choice: { type: "function", function: { name: AUDIT_TOOL.name } },
      ...(needsThinkingDisabled(demo) ? { enable_thinking: false } : {}),
    } as any);
    const call = resp.choices[0]?.message?.tool_calls?.[0];
    if (!call) throw new Error("Model replied but returned no tool call.");
    JSON.parse((call as any).function.arguments);
    ok(`reachable - forced function call succeeded in ${Date.now() - t0}ms`);
  } else {
    const resp = await client.chat.completions.create({
      model: demo,
      max_tokens: 100,
      messages: [
        {
          role: "user",
          content: 'Reply with only this JSON object: {"status":"ok"}',
        },
      ],
    });
    const text = resp.choices[0]?.message?.content ?? "";
    if (!/\{[\s\S]*\}/.test(text))
      throw new Error(`Model replied without a JSON object: ${text.slice(0, 80)}`);
    ok(
      `reachable - JSON mode succeeded in ${Date.now() - t0}ms ` +
        `(${demo} does not accept forced tool calls, and the server does not ask it to)`,
    );
  }

  for (const tier of audit) {
    // 2. The real audit request, once per ladder tier.
    const t1 = Date.now();

    // A tier the server would not force a tool call on is not tested with
    // one either. Doing so produced a warning on every run for a
    // configuration that works, and a warning that is always there is a
    // warning nobody reads.
    if (!supportsForcedToolCall(tier)) {
      try {
        const j = await client.chat.completions.create({
          model: tier,
          max_tokens: MAX_TOKENS,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: `${SYSTEM_INSTRUCTION}\n\n${JSON_MODE_INSTRUCTION}` },
            { role: "user", content: SAMPLE_PAYLOAD },
          ],
        });
        const text = j.choices[0]?.message?.content ?? "";
        const first = text.indexOf("{");
        const last = text.lastIndexOf("}");
        if (first === -1 || last <= first)
          throw new Error(`no JSON object in the reply: ${text.slice(0, 80)}`);
        JSON.parse(text.slice(first, last + 1));
        ok(
          `${tier}: real audit request succeeded in ${Date.now() - t1}ms via JSON mode ` +
            `(${j.usage?.prompt_tokens ?? "?"} in / ${j.usage?.completion_tokens ?? "?"} out)`,
        );
      } catch (err: any) {
        bad(`${tier}: JSON mode failed: ${err?.error?.message ?? err?.message ?? err}`);
      }
      continue;
    }

    try {
      const real = await client.chat.completions.create({
        model: tier,
        max_tokens: MAX_TOKENS,
        messages: [
          { role: "system", content: SYSTEM_INSTRUCTION },
          { role: "user", content: SAMPLE_PAYLOAD },
        ],
        tools: [
          {
            type: "function",
            function: {
              name: "audit_report",
              description: "Return the structured security audit report.",
              parameters: AUDIT_RESPONSE_SCHEMA as any,
            },
          },
        ],
        tool_choice: { type: "function", function: { name: "audit_report" } },
        ...(needsThinkingDisabled(tier) ? { enable_thinking: false } : {}),
      } as any);
      if (real.choices[0]?.finish_reason === "length")
        throw new Error(
          `report truncated at ${MAX_TOKENS} tokens - lower AUDIT_MAX_TOKENS is not the fix here, raise it`,
        );
      const rc = real.choices[0]?.message?.tool_calls?.[0];
      if (!rc) throw new Error("no tool call returned for the real audit schema");
      JSON.parse((rc as any).function.arguments);
      ok(
        `${tier}: real audit request succeeded in ${Date.now() - t1}ms ` +
          `(${real.usage?.prompt_tokens ?? "?"} in / ${real.usage?.completion_tokens ?? "?"} out)`,
      );
    } catch (err: any) {
      warn(`${tier}: real audit request failed: ${err?.error?.message ?? err?.message ?? err}`);
      console.log("      falling back to JSON mode, the same way the server does ...");
      const j = await client.chat.completions.create({
        model: tier,
        max_tokens: MAX_TOKENS,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: `${SYSTEM_INSTRUCTION}\n\n${JSON_MODE_INSTRUCTION}` },
          { role: "user", content: SAMPLE_PAYLOAD },
        ],
      });
      JSON.parse(j.choices[0]?.message?.content ?? "");
      ok(`${tier}: JSON fallback succeeded - audits will work, on the degraded path`);
      warn(
        `${tier} does not accept the audit's forced function call; every audit will use the fallback.`,
      );
    }

  }
}

async function checkAnthropic(apiKey: string) {
  const model = process.env.PUBLIC_MODEL ?? "claude-haiku-4-5";
  const audit = process.env.AUDIT_MODEL ?? model;
  console.log(`  demo model    ${model}`);
  console.log(`  audit model   ${audit}  (max_tokens ${MAX_TOKENS.toLocaleString()})`);
  console.log(`  calling api.anthropic.com ...`);

  const client = new Anthropic({ apiKey });
  const t0 = Date.now();
  const resp = await client.messages.create({
    model,
    max_tokens: 100,
    messages: [{ role: "user", content: "Reply using the ping tool." }],
    tools: [
      {
        name: AUDIT_TOOL.name,
        description: AUDIT_TOOL.description,
        input_schema: AUDIT_TOOL.schema as any,
      },
    ],
    tool_choice: { type: "tool", name: AUDIT_TOOL.name },
  });
  if (!resp.content.some((b) => b.type === "tool_use"))
    throw new Error("Model replied but returned no tool call.");
  ok(`reachable - forced function call succeeded in ${Date.now() - t0}ms`);

  const t1 = Date.now();
  const real = await client.messages.create({
    model: audit,
    max_tokens: MAX_TOKENS,
    system: SYSTEM_INSTRUCTION,
    messages: [{ role: "user", content: SAMPLE_PAYLOAD }],
    tools: [
      {
        name: "audit_report",
        description: "Return the structured security audit report.",
        input_schema: AUDIT_RESPONSE_SCHEMA as any,
      },
    ],
    tool_choice: { type: "tool", name: "audit_report" },
  });
  if (!real.content.some((b) => b.type === "tool_use"))
    throw new Error("no tool call returned for the real audit schema");
  ok(
    `real audit request succeeded in ${Date.now() - t1}ms ` +
      `(${real.usage.input_tokens} in / ${real.usage.output_tokens} out)`,
  );
}

/** Turns a provider error into the specific thing to go change. */
function explain(err: any): string[] {
  const status = err?.status ?? err?.statusCode;
  const msg = String(err?.message ?? err);

  if (status === 401 || /invalid.?api.?key|InvalidApiKey|authentication/i.test(msg))
    return provider === "qwen"
      ? [
          "The key was rejected.",
          "Most often this means the key belongs to a different region than QWEN_BASE_URL.",
          "A Singapore key only works against the Singapore endpoint.",
          "Check the region selector in the Model Studio console matches your base URL.",
        ]
      : ["The key was rejected. Check ANTHROPIC_API_KEY at console.anthropic.com."];

  if (status === 404 || /model.*not.*(found|exist)|InvalidParameter.*model/i.test(msg)) {
    // Distinguish the two very different reasons a model 404s. Telling someone
    // to add a "-us" suffix when they have actually pointed a Claude model at
    // a Qwen endpoint sends them the wrong way entirely - which is exactly
    // what this used to do.
    const claudeOnQwen = /claude/i.test(msg) && provider === "qwen";
    const qwenOnClaude = /qwen/i.test(msg) && provider === "anthropic";

    if (claudeOnQwen || qwenOnClaude)
      return [
        `The model named in the error belongs to a DIFFERENT provider than AI_PROVIDER=${provider}.`,
        "Almost always this is PUBLIC_MODEL or AUDIT_MODEL left set to the other provider's model.",
        "Leave both blank in .env to use the default for the provider you chose.",
      ];

    return [
      "The model name was not recognised for this endpoint.",
      "The US (Virginia) region requires \"-us\" suffixed names, e.g. qwen-flash-us.",
      "Set PUBLIC_MODEL/AUDIT_MODEL, or point QWEN_BASE_URL at the matching region.",
    ];
  }

  if (status === 429 || /rate.?limit|quota|Throttling/i.test(msg))
    return ["Rate limited or out of quota. Check your provider account's usage."];

  if (/ENOTFOUND|ECONNREFUSED|ETIMEDOUT|Connection error|fetch failed/i.test(msg))
    return [
      "Could not reach the provider at all - a network or DNS problem, not a key problem.",
      "Check connectivity, and any VPN or proxy.",
    ];

  if (/data_inspection|inappropriate|content.?(filter|policy|moderation)|risk control/i.test(msg))
    return [
      "The provider's content filter rejected the request.",
      "Sentinel's system prompt describes offensive-security tooling, and payloads look like exploits.",
      "Alibaba Model Studio moderates both. Try a smaller payload, or AI_PROVIDER=anthropic.",
    ];

  if (/tool|function|schema/i.test(msg))
    return [
      "The provider rejected the function-call request shape.",
      "The audit depends on forced function calling; this model may not support it.",
      "Try a different model via PUBLIC_MODEL.",
    ];

  return ["Unrecognised error - the raw message above is the best clue."];
}

/**
 * The login path, end to end, against the real database.
 *
 *  WHY THE ENV CHECK ABOVE IS NOT ENOUGH
 *    DATABASE_URL being present proves nothing. The three ways a login fails
 *    on a correctly configured URL are all silent, and all of them look
 *    identical from the browser - the site loads, the form submits, and the
 *    credentials are refused:
 *
 *      migrations never ran      no analyst table to query
 *      no account exists         "Email or password is incorrect", correctly
 *                                and unhelpfully, since login must not reveal
 *                                which accounts exist (5.4)
 *      account not allowlisted   authenticates, then gets denied everywhere
 *
 *    The last one is the cruellest, because the password WAS right. doctor is
 *    allowed to say all three plainly: it runs on the machine, for the person
 *    who owns it, so there is nobody to leak account existence to.
 */
async function checkDatabase(url: string) {
  head("Database and login");

  const { query, closeDatabase } = await import("../src/server/02-data/pool.js");

  try {
    await query("SELECT 1");
    ok("reachable");
  } catch (err: any) {
    fail(`cannot connect: ${err?.message ?? err}`, "command");
    console.log(
      `\n      Is Postgres running? Locally that is usually:\n` +
        `        brew services start postgresql@16\n` +
        `      and the database has to exist:  createdb sentinel_dev\n`,
    );
    return;
  }

  try {
    // query() returns the rows themselves, not a pg result object.
    //
    // email_address, NOT email. The column names are the domain vocabulary
    // chosen in phase 0, and guessing at them produced "column 'email' does
    // not exist" - a check that reported a broken database on a perfectly
    // good one. Copied from the login query in 07-routes/auth.ts so the two
    // cannot drift.
    const rows = await query<{ email_address: string; duty: string }>(
      "SELECT email_address, duty FROM analyst ORDER BY analyst_id",
    );

    if (rows.length === 0) {
      fail("no accounts exist - there is nothing to log in as", "command");
      console.log(
        `\n      npm run analyst -- --create you@example.com --duty operator\n`,
      );
    } else {
      ok(`${rows.length} account(s): ${rows.map((r) => `${r.email_address} (${r.duty})`).join(", ")}`);

      // AUTHENTICATED IS NOT AUTHORISED, and this is the gap that produces a
      // correct password followed by a refusal on every page.
      const stranded = rows.filter((r) => !operators.includes(r.email_address));
      if (stranded.length && operators.length)
        warn(
          `not in ALLOWED_OPERATORS: ${stranded.map((r) => r.email_address).join(", ")} - ` +
            `these accounts can log in and then be denied everywhere`,
        );

      const ghosts = operators.filter((e) => !rows.some((r) => r.email_address === e));
      if (ghosts.length)
        warn(
          `allowlisted but no account exists: ${ghosts.join(", ")} - ` +
            `create one with: npm run analyst -- --create ${ghosts[0]} --duty operator`,
        );
    }
  } catch (err: any) {
    // 42P01 is undefined_table. Any other error here is a real surprise and
    // its own message is more useful than a guess.
    if (err?.code === "42P01") {
      fail("the analyst table does not exist - migrations have not been run", "command");
      console.log(`\n      npm run migrate\n`);
    } else {
      fail(`could not read accounts: ${err?.message ?? err}`, "command");
    }
  }

  await closeDatabase();
}

async function main() {
  if (databaseUrl) {
    try {
      await checkDatabase(databaseUrl);
    } catch (err: any) {
      fail(`database check failed: ${err?.message ?? err}`, "command");
    }
  }

  head("Provider");

  if (!providerKey) {
    bad(`skipped - ${providerKeyName} is not set`);
  } else {
    try {
      if (provider === "qwen") await checkQwen(providerKey);
      else await checkAnthropic(providerKey);
    } catch (err: any) {
      failures++;
      // A provider call fails on a key, a region, a model name or a base URL,
      // and all four of those live in .env.
      remedies.add("env");
      const status = err?.status ?? err?.statusCode;
      bad(`call failed${status ? ` (HTTP ${status})` : ""}: ${err?.message ?? err}`);
      console.log("");
      for (const line of explain(err)) console.log(`      ${line}`);
    }
  }

  head("Result");
  if (failures === 0) {
    ok("Everything checks out - start the server with: npm start");
    process.exit(0);
  }
  // THE FOOTER NAMES ONLY THE KINDS OF FIX THAT CAME UP.
  //
  //   It used to say "Fix in .env" after every failing run, whatever failed.
  //   Told that after an unrun migration or a Node version mismatch, somebody
  //   reads a file that is entirely correct and concludes the tool is wrong -
  //   and the remedy was printed directly under the failure the whole time.
  bad(`${failures} problem${failures === 1 ? "" : "s"} above.`);
  console.log("");

  if (remedies.has("install"))
    console.log("      Some need software installed. The install command is on the line that reported it.");
  if (remedies.has("command"))
    console.log("      Some need a command run. It is printed with the line that reported it.");
  if (remedies.has("env")) {
    console.log("      Some need a change in .env.");
    console.log("      .env must be in the project root; editing .env.example has no effect.");
  }

  console.log("\n      Then re-run: npm run doctor\n");
  process.exit(1);
}

main();
