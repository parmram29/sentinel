/**
 * ===========================================================================
 *  6.5  THE AUDIT CALL - the only place this app talks to an AI model
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Sends a payload to a model and returns a structured report, plus the
 *    token counts the provider reported.
 *
 *  HOW THE ANSWER IS FORCED INTO A FIXED SHAPE
 *    The model is handed a "tool" - a named function whose parameters are the
 *    report schema (src/constants.ts) - and tool_choice REQUIRES it to reply
 *    by calling that function. The answer arrives as arguments rather than
 *    prose, so a program can read it.
 *
 *  THE TWO-ATTEMPT DESIGN - and why
 *    Forced function calling is the cleanest way to get structured output and
 *    also the part most likely to be refused by an OpenAI-compatible gateway.
 *    Making the audit depend on it absolutely means one provider quirk takes
 *    down the whole product. So:
 *
 *      Attempt 1   forced function call            (path: "tool")
 *      Attempt 2   plain JSON mode, schema in the  (path: "json")
 *                  prompt - ONLY if attempt 1 was
 *                  refused for a SHAPE reason
 *
 *    Auth, model-name, quota, moderation and network failures are never
 *    retried: asking differently cannot fix a wrong API key.
 *
 *  SCALE (5k users)
 *    Every call is cold, resending the full ~5 KB system prompt. Two changes
 *    cut cost hard at volume: prompt caching (~90% off the repeated prefix)
 *    and dedup by content hash, so the same file audited twice is served from
 *    a store rather than re-billed.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a provider (add a toolCall + jsonMode pair and a dispatch arm)
 *    - the report schema changes (that lives in src/constants.ts)
 */
import {
  SYSTEM_INSTRUCTION,
  AUDIT_RESPONSE_SCHEMA,
} from "../../constants.js";
import { providerFor } from "../01-config/env.js";
import { anthropicClient, qwenClient } from "./providers.js";
import { classifyAuditError, RECOVERABLE } from "./errors.js";
import type { TokenUsage } from "./budget.js";
import { scanForSecrets } from "../03-detect/secret.js";
import { scanDependencies, DEPENDENCY_SCAN } from "../03-detect/dependency.js";
import { rulePackFor, rulePackEnabled, selectRules } from "./rules.js";
import {
  newLedger,
  stepNotRun,
  stepRan,
  timeStep,
  type Ledger,
} from "./ledger.js";
import type { AuditResult, Finding } from "../../types.js";

export interface AuditOutcome {
  report: unknown;
  usage: TokenUsage;
  /**
   * What the pipeline did to produce this report (6.10).
   *
   * Optional because the two low-level call helpers below build an outcome
   * before any detector has run, and only runAudit is in a position to fill
   * it in. A caller with no database can ignore it entirely.
   */
  ledger?: Ledger;
  /**
   * Which request shape produced this report. "json" means forced function
   * calling was rejected and the fallback carried the audit - a working result
   * on a degraded path, which the operator should be able to see.
   */
  path: "tool" | "json";
}

// The schema is restated in the prompt for the JSON fallback, since that path
// has no tool definition to carry it.
const JSON_MODE_INSTRUCTION = `RESPONSE FORMAT
Return ONLY a single JSON object conforming exactly to this JSON Schema. No prose, no explanation, no markdown code fences.

${JSON.stringify(AUDIT_RESPONSE_SCHEMA)}`;

export const TOOL_NAME = "audit_report";
const TOOL_DESCRIPTION = "Return the structured security audit report.";

// ---------------------------------------------------------------------------
// 6.5.1  Shared helpers
// ---------------------------------------------------------------------------
/**
 * A report cut off at the token ceiling leaves truncated JSON, so parsing it
 * fails with a SyntaxError that says nothing about the real cause. Name the
 * actual problem instead - it is a settings issue, not a bug.
 */
function truncationError(maxTokens: number): Error {
  return new Error(
    `Report exceeded the ${maxTokens.toLocaleString()} output token limit and was truncated. ` +
      `Raise AUDIT_MAX_TOKENS or audit a smaller payload.`,
  );
}

/**
 * Models whose reasoning mode has to be switched OFF to force a tool call.
 *
 *  THE FAILURE, FROM A REAL doctor RUN AGAINST deepseek-v4-flash. The last
 *  three words are the entire diagnosis and were misread the first time:
 *
 *    <400> InternalError.Algo.InvalidParameter: The tool_choice parameter
 *    does not support being set to required or object IN THINKING MODE
 *
 *  THAT IS NOT "THIS MODEL HAS NO TOOLS". It is two features that cannot be
 *  combined: the model has tools, thinking mode is on by default, and the
 *  gateway will not accept a forced tool_choice beside it. Nothing here was
 *  sending enable_thinking at all, so the vendor's default settled a
 *  conflict nobody had noticed was a conflict.
 *
 *  This file previously answered by giving up - deepseek skipped the tool
 *  path entirely and went straight to JSON mode. That stopped paying for a
 *  call guaranteed to fail, which was worth doing, but it surrendered the
 *  provider-enforced schema, and the measured price of that was 5 of 100
 *  files returning output that would not parse.
 *
 *  `npm run probe` asked the provider directly rather than guessing:
 *
 *    forced tool call                  400, thinking mode conflict
 *    forced tool call, thinking off    OK
 *    optional tool call                OK
 *
 *  So the schema is recoverable, for one extra request parameter.
 *
 *  WHY A LIST AND NOT A PROBE AT RUNTIME.
 *    Learning it per process means one wasted call each time, and a cache
 *    that is wrong after a vendor changes something. A named list is
 *    explicit, costs nothing, and is checkable against the vendor's docs -
 *    the same argument as the issuer patterns in 3.9. `npm run probe` is
 *    how the list gets checked, deliberately by hand.
 *
 *  ADD TO THIS when a model rejects tool_choice while reasoning. The symptom
 *  is a warning about retrying in JSON mode on EVERY audit rather than
 *  occasionally. Run `npm run probe` before adding anything: if thinking-off
 *  does not fix it, the model belongs in NO_FORCED_TOOL_CALL instead.
 */
const NEEDS_THINKING_DISABLED = [/^deepseek-v4/];

export function needsThinkingDisabled(model: string): boolean {
  return NEEDS_THINKING_DISABLED.some((p) => p.test(model));
}

/**
 * Models that refuse a forced tool call NO MATTER WHAT, so the first attempt
 * is wasted and is skipped.
 *
 *  The escape hatch is the point: a model may reject tool_choice for a reason
 *  that switching reasoning off does not fix. `npm run probe` distinguishes the
 *  two cases - if no forced shape passes, the model goes here.
 *
 *  qwen2.5-coder:* is served locally by Ollama, whose OpenAI-compatible layer
 *  ACCEPTS tool_choice but does not HONOUR it: the small coder models answer in
 *  prose and never emit the tool call. `npm run probe` against qwen2.5-coder:1.5b
 *  measured this directly - all three tool-call shapes came back "accepted, but
 *  answered in prose", and only JSON mode passed - so forcing a tool call only
 *  wastes the first request before the fallback runs. The pattern matches the
 *  Ollama tag family (qwen2.5-coder:1.5b, :3b, :7b, :14b) - the colon in the
 *  tag is what separates it from the cloud qwen-* namespace.
 *
 *  qwen-max is here for a DIFFERENT failure, on the cloud side. The DashScope
 *  International (Singapore) compatible-mode gateway ACCEPTS the forced call for
 *  qwen-max but returns a tool-call argument string that is valid JSON followed
 *  by trailing content (a second object, or commentary), so the parser trips on
 *  EVERY audit with "Unexpected non-whitespace character after JSON" and falls
 *  back to JSON mode anyway. `npm run doctor` and a full `npm run evaluate
 *  --model` on qwen-max both showed the forced call never producing a usable
 *  report, so skipping it removes a wasted paid request and the warning spam it
 *  printed on every file. qwen-flash and qwen-plus are NOT listed - they have
 *  not shown the same; add them here (confirm with `npm run probe`) if they do.
 */
const NO_FORCED_TOOL_CALL: RegExp[] = [/^qwen2\.5-coder/, /^qwen-max/];

export function supportsForcedToolCall(model: string): boolean {
  return !NO_FORCED_TOOL_CALL.some((p) => p.test(model));
}

/** Signal that the request SHAPE was refused, so the fallback should run. */

/**
 * Did this JSON stop in the middle rather than being malformed all through?
 *
 *  Counts brackets outside of string literals. An object that opens and never
 *  closes was cut off; one that closes and then has trailing rubbish is a
 *  different problem and is deliberately NOT reported as truncation, because
 *  telling somebody to raise a token limit that is not the cause wastes their
 *  time and their money.
 *
 *  Escapes matter: a quote inside a string must not be read as the end of it,
 *  or a report containing code with quotes in it looks unbalanced.
 */
export function looksTruncated(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return false;

  let depth = 0;
  let inString = false;
  let escaped = false;

  for (const ch of trimmed) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inString) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
      continue;
    }
    if (inString) continue;
    if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") depth--;
  }

  // Still inside a string, or still nested, means the text ran out early.
  return inString || depth > 0;
}

function shapeError(message: string): Error & { status: number } {
  const err = new Error(message) as Error & {
    status: number;
    sentinelShapeFailure: boolean;
  };
  err.status = 400;
  // Marks this as OUR parser's complaint rather than the provider's, so
  // classifyAuditError can tell them apart without reading the wording. See
  // the note on the flag in 06-ai/errors.ts for what breaking that cost.
  err.sentinelShapeFailure = true;
  return err;
}

/**
 * Escape the raw control characters a model leaves inside JSON strings.
 *
 *  WHY THIS IS THE COMMON FAILURE AND NOT AN EDGE CASE
 *    JSON forbids an unescaped character below 0x20 inside a string. A
 *    literal newline has to be written \n. Models know this and mostly do it
 *    - until they are quoting somebody's source code, at which point they
 *    paste the lines as they found them, newlines and all.
 *
 *    Every finding this tool produces carries an affectedCode field. QUOTING
 *    MULTI-LINE CODE IS THE ENTIRE JOB, so the one thing most likely to
 *    break the JSON is the thing the schema asks for on every finding.
 *
 *  WHY REPAIRING IS SAFE HERE, WHEN REPAIRING JSON USUALLY IS NOT
 *    This only rewrites bytes that are ILLEGAL WHERE THEY APPEAR. A raw
 *    newline inside a string literal cannot be valid JSON under any reading,
 *    so replacing it with \n cannot change the meaning of a document that
 *    would otherwise have parsed. Nothing outside a string is touched, and a
 *    document that already parses never reaches this function.
 */
function escapeControlCharsInStrings(json: string): string {
  let out = "";
  let inString = false;
  let escaped = false;

  for (const ch of json) {
    if (escaped) {
      out += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inString) {
      out += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
      out += ch;
      continue;
    }

    const code = ch.charCodeAt(0);
    if (inString && code < 0x20) {
      out +=
        ch === "\n" ? "\\n" : ch === "\r" ? "\\r" : ch === "\t" ? "\\t"
        : `\\u${code.toString(16).padStart(4, "0")}`;
      continue;
    }

    out += ch;
  }

  return out;
}

/**
 * Models asked for raw JSON still sometimes wrap it in a fence or add a
 * sentence around it. Take the outermost object rather than failing on it.
 */
function parseJsonReport(text: string): unknown {
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const body = (fenced ? fenced[1] : text).trim();
  const first = body.indexOf("{");
  const last = body.lastIndexOf("}");
  // shapeError, NOT a plain Error, AND THE JSON PATH GOT THIS WRONG TOO.
  //
  //   The tool path was fixed to throw shapeError. This one was left
  //   throwing plain Errors, so when the FALLBACK failed, a production log
  //   read:
  //
  //     [unknown] The audit call failed.
  //       (provider said: "Model returned a malformed report.")
  //
  //   Wrong twice in one line. The provider never said that - Sentinel did,
  //   about the provider - and 'unknown' is the classification for an error
  //   nobody recognised, when this is the most recognised failure in the
  //   file. errors.ts carries a comment warning about precisely this
  //   misattribution; only half of it had been fixed.
  if (first === -1 || last <= first)
    throw shapeError("Model returned no JSON report.");

  const candidate = body.slice(first, last + 1);

  try {
    return JSON.parse(candidate);
  } catch (err: any) {
    // ONE MORE ATTEMPT, at the single most likely cause. See above for why
    // this repair cannot turn a valid document into a different one.
    try {
      return JSON.parse(escapeControlCharsInStrings(candidate));
    } catch {
      // KEEP THE PARSER'S OWN WORDS. This catch used to be bare `catch {}`,
      // which threw away the only precise information anybody had.
      //
      //   "Model returned a malformed report" was true and led nowhere. It
      //   sent a real debugging session after truncation, and after a token
      //   ceiling that was raised from 16k to 24k for nothing, because the
      //   message described the SYMPTOM and V8 had already described the
      //   CAUSE - down to the character position.
      //
      //   The parser's message names the fault and its position and contains
      //   none of the document, so it is safe to print: a report can quote a
      //   credential out of somebody's source, and this never quotes the
      //   report.
      throw shapeError(
        `Model returned a malformed report. The parser said: ${
          err?.message ?? "unknown parse error"
        }`,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// 6.5.2  Entry point - dispatch, then fall back if the shape was refused
// ---------------------------------------------------------------------------
export async function runAudit(
  payload: string,
  model: string,
  maxTokens: number,
  /**
   * The file this payload came from, when the caller knows it.
   *
   * Optional because most callers do not: a pasted snippet has no filename.
   * It is worth threading through anyway, because the dependency scan is
   * triggered BY the name - package-lock.json and requirements.txt are
   * recognised as lockfiles, and a lockfile pasted without its name is just
   * a large JSON document.
   */
  sourceLabel?: string | null,
): Promise<AuditOutcome> {
  const userMessage = `Audit the following payload:\n\n${payload}`;
  const isQwen = providerFor(model) === "qwen";

  // THE RULE PACK GOES IN THE SYSTEM INSTRUCTION, NOT THE USER MESSAGE.
  //   It is the same text on every call for a given language, so it belongs
  //   in the stable prefix where prompt caching can absorb it. Putting it
  //   beside the payload would make the prefix differ on every request and
  //   pay full price for the repetition every time.
  //
  //   6.9 explains why the whole pack is sent rather than retrieved: at
  //   roughly 2,450 tokens it is 2.4% of a 100k context, and retrieval that
  //   misses a rule loses a finding silently.
  const ledger = newLedger();

  // WHICH RULES, RECORDED BEFORE THE CALL THAT USES THEM.
  //
  //   The pack is selected deterministically from the file extension, so it
  //   is reproducible in principle - but only if you still have the corpus
  //   that was in force at the time. rules/corpus.json is edited; a report
  //   from three months ago was produced under a pack that no longer exists,
  //   and nothing recorded which one.
  const rules = rulePackFor(sourceLabel);
  if (!rulePackEnabled()) {
    stepNotRun(ledger, "rules", "off", "RULEPACK=false");
  } else {
    const selected = selectRules({ sourceLabel });
    stepRan(ledger, "rules", selected.length, undefined, {
      ids: selected.map((r) => r.id),
      chars: rules.length,
    });
  }

  if (isQwen && !qwenClient())
    throw new Error(`No QWEN_API_KEY configured for model "${model}".`);
  if (!isQwen && !anthropicClient())
    throw new Error(`No ANTHROPIC_API_KEY configured for model "${model}".`);

  const toolCall = isQwen ? qwenToolCall : anthropicToolCall;
  const jsonMode = isQwen ? qwenJsonMode : anthropicJsonMode;

  let outcome: AuditOutcome;

  // A model that cannot accept a forced tool call goes straight to JSON
  // mode. Attempting it anyway would work - the fallback below catches it -
  // and would double the cost of every audit to learn something already
  // known.
  //
  // ONE CALL, and the first draft of this made two: it awaited jsonMode
  // twice, once for the outcome and once inside the merge. That would have
  // doubled the cost this branch exists to halve, which is the kind of
  // mistake that hides behind a correct-looking result.
  if (!supportsForcedToolCall(model)) {
    outcome = await jsonMode(model, maxTokens, userMessage, rules);
  } else {
    try {
      outcome = await toolCall(model, maxTokens, userMessage, rules);
    } catch (err: any) {
      const { kind, message } = classifyAuditError(err, model);
      if (!RECOVERABLE.includes(kind)) throw err;
      // "rejected" WAS THE WRONG WORD AND SENT THE READER TO THE WRONG PLACE.
      //
      //   This branch catches every recoverable failure, but the text named
      //   only one of them. In production it printed
      //
      //     deepseek-v4-pro rejected the forced tool call; retrying in JSON
      //     mode. Sentinel could not read the response: Model returned a
      //     malformed report.
      //
      //   and those two halves contradict each other. A rejected call returns
      //   no report to be malformed. What actually happened was the opposite:
      //   the provider ACCEPTED the forced call and the report came back
      //   unreadable - which, given the enable_thinking fix, is now the
      //   likelier of the two and was the one the message did not describe.
      //
      //   The detail after the semicolon was right all along. The prefix was
      //   overwriting it with a guess.
      console.warn(
        `[Sentinel] ${model}: the forced tool call did not produce a usable ` +
          `report; retrying in JSON mode. ${message}`,
      );
      outcome = await jsonMode(model, maxTokens, userMessage, rules);
    }
  }

  // Deterministic detectors run alongside the model, not instead of it.
  // Neither can do the other's job: the model cannot know what advisories
  // were published this week, and no pattern can reason about whether a
  // value reaching a query is attacker-controlled.
  // THE MODEL'S OWN STEP. Its errors are handled above and do not reach
  // here, so by this point it has produced a report one way or the other -
  // and WHICH way is worth recording, because the JSON fallback is a weaker
  // guarantee than the forced schema and the operator should be able to see
  // that a run took it.
  stepRan(
    ledger,
    "model",
    Array.isArray((outcome.report as any)?.findings)
      ? (outcome.report as any).findings.length
      : 0,
    undefined,
    { model, route: outcome.path },
  );

  const secrets = await timeStep(
    ledger,
    "secret",
    (found: Finding[]) => found.length,
    async () => scanForSecrets(payload, { sourceLabel }),
    [],
  );

  // THE FOUR OUTCOMES THIS TABLE EXISTS TO TELL APART.
  //   No source label means no way to know whether this is a lockfile, so
  //   the scan does not apply rather than being switched off. Both produce
  //   zero findings and they are not the same fact.
  let dependencies: Finding[] = [];
  if (!DEPENDENCY_SCAN) {
    stepNotRun(ledger, "dependency", "off", "DEPENDENCY_SCAN is not true");
  } else if (!sourceLabel) {
    stepNotRun(
      ledger,
      "dependency",
      "skipped",
      "no filename, so a lockfile cannot be recognised",
    );
  } else {
    dependencies = await timeStep(
      ledger,
      "dependency",
      (r: { findings: Finding[] }) => r.findings.length,
      () => scanDependencies(sourceLabel, payload),
      { findings: [] },
    ).then((r) => r.findings);
  }

  const deterministic = [...secrets, ...dependencies];

  // THE MERGE IS A STEP TOO, and the count it records is the one that cannot
  // be recovered afterwards: how many model findings were dropped for
  // duplicating a deterministic one. That overlap is precisely what phase 11
  // wants to reason about (docs/CORROBORATION.md), and without this row it
  // is gone the moment the report is written.
  const before = Array.isArray((outcome.report as any)?.findings)
    ? (outcome.report as any).findings.length
    : 0;
  const merged = merge(outcome.report, deterministic);
  const after = Array.isArray((merged as any)?.findings)
    ? (merged as any).findings.length
    : 0;

  stepRan(ledger, "merge", after, undefined, {
    modelFindings: before,
    deterministicFindings: deterministic.length,
    supersededByDeterministic: Math.max(0, before + deterministic.length - after),
  });

  return { ...outcome, ledger, report: merged };
}

/**
 * Merge the deterministic findings into the model's report.
 *
 * WHY HERE, AND NOT IN THE ROUTE
 *   Four callers reach runAudit: the audit route, the queue worker, the
 *   batch endpoint and the GitHub webhook. Merging in the route would give
 *   secret detection to one of them, and the other three would silently lack
 *   it - a gap nobody would notice until a webhook missed a committed key.
 *   One place, every caller.
 *
 * WHY THE SCAN READS THE WHOLE PAYLOAD
 *   The model receives a truncated excerpt when a file is large. This does
 *   not: it costs nothing to read every byte, so a key on line 4000 is found
 *   even though the model never saw it.
 *
 * ON DUPLICATES
 *   The model finds some of these too, and its version is an opinion with
 *   the secret quoted in full. The deterministic version supersedes it: same
 *   credential, higher confidence, redacted value. Dropping the model's
 *   overlapping finding stops the same key appearing twice at two
 *   confidences, which would leave a reader unsure whether it is one problem
 *   or two.
 */
function merge(report: unknown, secrets: Finding[]): unknown {
  if (!report || typeof report !== "object") return report;
  const result = report as AuditResult;

  if (secrets.length === 0) return result;

  // The model's own secret findings, identified by it having quoted the
  // credential this scanner already found. Comparing on the raw value works
  // because the scanner redacts and the model does not.
  const raw = new Set(
    secrets
      .map((s) => s.affectedCode?.split(/\*/)[0]?.trim())
      .filter((v): v is string => Boolean(v) && v!.length >= 4),
  );

  const modelFindings: Finding[] = (result.findings ?? []).filter((f) => {
    const code = f.affectedCode ?? "";
    return !Array.from(raw).some((prefix) => code.includes(prefix));
  });

  return {
    ...result,
    // A payload with a committed credential is not secure, whatever the
    // model concluded about the rest of it. Leaving isSecure true beside a
    // Critical finding would be the single most misleading thing this system
    // could render.
    isSecure: false,
    Secure: false,
    // Secrets first: they are Critical, certain, and the only findings here
    // that are live until somebody acts on them.
    findings: [...secrets, ...modelFindings],
  };
}

// ---------------------------------------------------------------------------
// 6.5.3  Qwen (OpenAI-compatible wire format)
// ---------------------------------------------------------------------------
async function qwenToolCall(
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await qwenClient()!.chat.completions.create({
    model,
    max_tokens: maxTokens,
    messages: [
      { role: "system", content: SYSTEM_INSTRUCTION + rules },
      { role: "user", content: userMessage },
    ],
    tools: [
      {
        type: "function",
        function: {
          name: TOOL_NAME,
          description: TOOL_DESCRIPTION,
          parameters: AUDIT_RESPONSE_SCHEMA as any,
        },
      },
    ],
    // Not "you may use this tool" - "you MUST".
    tool_choice: { type: "function", function: { name: TOOL_NAME } },

    // THE PARAMETER THAT BUYS BACK THE SCHEMA.
    //
    //   deepseek-v4 runs with reasoning on by default, and this gateway
    //   refuses a forced tool_choice beside it. Switching reasoning off is
    //   what makes the two compatible; see NEEDS_THINKING_DISABLED above for
    //   the error that says so and the probe that confirmed it.
    //
    //   Spread rather than set unconditionally, because it is a DashScope
    //   extension to the OpenAI-compatible body. Sending it to a provider
    //   that has never heard of it is a good way to earn a 400 from a model
    //   that was working fine, so it goes only to the models that need it.
    ...(needsThinkingDisabled(model) ? { enable_thinking: false } : {}),
  } as any);

  if (resp.choices[0]?.finish_reason === "length")
    throw truncationError(maxTokens);

  const call = resp.choices[0]?.message?.tool_calls?.[0];
  // Some gateways accept the tool definition and then answer in prose anyway.
  // Treat that as a refused shape so the fallback picks it up, rather than
  // failing an audit the model was perfectly able to perform.
  if (!call || call.type !== "function")
    throw shapeError("Model accepted the tool definition but returned no tool call.");

  let report;
  try {
    // parseJsonReport, NOT JSON.parse, AND THIS COSTS REAL MONEY.
    //
    //   The JSON-mode fallback below has always parsed tolerantly: it strips
    //   a code fence, ignores prose around the object, and takes the
    //   outermost {...}. This path used bare JSON.parse. Same content, two
    //   parsers, one of them strict for no reason.
    //
    //   So whenever qwen-plus wrapped its tool arguments in a fence or added
    //   a sentence, the tool call "failed" and the fallback then parsed the
    //   very same text successfully. On a real 100-file evaluation that
    //   fired on roughly every other file, and every fallback is a SECOND
    //   BILLED CALL - about 1.5x the cost of the run, for nothing.
    //
    //   Some gateways also hand back `arguments` already decoded rather than
    //   as a string, which JSON.parse turns into "[object Object]".
    const args: unknown = call.function.arguments;
    report =
      typeof args === "string" ? parseJsonReport(args) : (args as unknown);
    if (!report || typeof report !== "object")
      throw new Error("The tool arguments parsed, but not into an object.");
  } catch (parseErr: any) {
    // shapeError, NOT a plain Error, and the difference is the whole audit.
    //
    //   A few lines up, "the model returned no tool call" throws shapeError
    //   and is retried in JSON mode. This threw a plain Error with no
    //   status, which classifies as 'unknown', is not in RECOVERABLE, and
    //   propagates all the way out - so the identical class of failure was
    //   recovered in one branch and fatal in the other.
    //
    //   Both mean the same thing: the model produced the wrong SHAPE, which
    //   is exactly what the JSON-mode fallback was built for. The model
    //   usually gets it right on the retry.
    //
    //   Found by a real evaluation run against qwen-plus, which died on the
    //   sixth file of twenty-five and reported nothing - after the first
    //   five had already been paid for.
    // TRUNCATION AND GIBBERISH ARE THE SAME MESSAGE, AND THEY NEED
    // DIFFERENT ACTIONS.
    //
    //   Seen in production on a 49KB payload routed to deepseek-v4-pro: the
    //   tool call was accepted, the arguments came back cut off mid-object,
    //   and the log said "Model returned a malformed report" - which reads
    //   as the model producing nonsense. The fix for nonsense is to retry
    //   or change model. The fix for a truncated report is to raise
    //   AUDIT_MAX_TOKENS, and nothing in that message pointed there.
    //
    //   finish_reason above catches the honest case, but a gateway that sets
    //   finish_reason to "tool_calls" while still cutting the arguments
    //   short slips past it. So the text itself is inspected: JSON that
    //   opens an object and never closes it did not get finished.
    //
    //   The fallback still runs either way - this only changes what the
    //   operator is told, which is the whole difference between a fixable
    //   problem and a mysterious one.
    const raw = call.function.arguments;
    if (typeof raw === "string" && looksTruncated(raw))
      throw shapeError(
        `Model's report was cut off after ${raw.length.toLocaleString()} characters, ` +
          `which usually means the ${maxTokens.toLocaleString()} output token limit. ` +
          `Raise AUDIT_MAX_TOKENS or audit a smaller payload.`,
      );

    // AND CARRY THE REASON OUT WITH IT.
    //
    //   This threw a fixed string, so parseJsonReport's diagnosis - which
    //   names the fault and its character position - was produced and then
    //   discarded one frame later. The operator saw "malformed report" and
    //   had nothing to act on, which is how a token ceiling ended up being
    //   raised twice for a fault that had nothing to do with tokens.
    throw shapeError(parseErr?.message ?? "Model returned a malformed report.");
  }

  return {
    report,
    usage: {
      input_tokens: resp.usage?.prompt_tokens,
      output_tokens: resp.usage?.completion_tokens,
    },
    path: "tool",
  };
}

async function qwenJsonMode(
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await qwenClient()!.chat.completions.create({
    model,
    max_tokens: maxTokens,
    response_format: { type: "json_object" },
    messages: [
      {
        role: "system",
        content: `${SYSTEM_INSTRUCTION}${rules}\n\n${JSON_MODE_INSTRUCTION}`,
      },
      { role: "user", content: userMessage },
    ],
  });

  if (resp.choices[0]?.finish_reason === "length")
    throw truncationError(maxTokens);

  return {
    report: parseJsonReport(resp.choices[0]?.message?.content ?? ""),
    usage: {
      input_tokens: resp.usage?.prompt_tokens,
      output_tokens: resp.usage?.completion_tokens,
    },
    path: "json",
  };
}

// ---------------------------------------------------------------------------
// 6.5.4  Anthropic
// ---------------------------------------------------------------------------
async function anthropicToolCall(
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await anthropicClient()!.messages.create({
    model,
    max_tokens: maxTokens,
    system: SYSTEM_INSTRUCTION + rules,
    messages: [{ role: "user", content: userMessage }],
    tools: [
      {
        name: TOOL_NAME,
        description: TOOL_DESCRIPTION,
        input_schema: AUDIT_RESPONSE_SCHEMA as any,
      },
    ],
    tool_choice: { type: "tool", name: TOOL_NAME },
  });

  if (resp.stop_reason === "max_tokens") throw truncationError(maxTokens);

  const block = resp.content.find((b) => b.type === "tool_use");
  if (!block || block.type !== "tool_use")
    throw shapeError("Model accepted the tool definition but returned no tool call.");

  return { report: block.input, usage: resp.usage, path: "tool" };
}

async function anthropicJsonMode(
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await anthropicClient()!.messages.create({
    model,
    max_tokens: maxTokens,
    system: `${SYSTEM_INSTRUCTION}${rules}\n\n${JSON_MODE_INSTRUCTION}`,
    messages: [{ role: "user", content: userMessage }],
  });

  if (resp.stop_reason === "max_tokens") throw truncationError(maxTokens);

  const text = resp.content
    .filter((b) => b.type === "text")
    .map((b: any) => b.text)
    .join("");
  return { report: parseJsonReport(text), usage: resp.usage, path: "json" };
}
