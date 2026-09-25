/**
 * ===========================================================================
 *  6.9  THE RULE PACK - what the model is told before it reads anything
 * ===========================================================================
 *
 *  RESUME(rulepack-effect) BLOCKED
 *    Whether this pack actually improves precision has never been measured.
 *    The --no-rules switch exists so the claim can be tested rather than
 *    assumed:
 *
 *        npm run evaluate -- --model
 *        npm run evaluate -- --model --no-rules
 *
 *    Compare the precision lower bounds. IF THE PACK DOES NOT MOVE THEM IT
 *    IS COSTING TOKENS FOR NOTHING AND SHOULD BE CUT - that is the honest
 *    outcome, not a failure. Needs a provider key.
 *
 *  WHAT THIS IS FOR
 *    The model already knows what SQL injection is. Repeating the definition
 *    buys nothing. What it does NOT reliably know is when something is NOT a
 *    finding: that a parameterised query is the fix rather than the bug, that
 *    SHA-256 over a server-generated token is correct, that a handler with no
 *    inline guard usually has one applied centrally where the excerpt cannot
 *    show it.
 *
 *    So every rule in rules/corpus.json carries a `notFinding` field, and it
 *    is the reason the corpus exists. The model's weakness is over-reporting,
 *    not failing to look, and precision is what decides whether anybody keeps
 *    the tool switched on.
 *
 *  ===========================================================================
 *  CAG OR RAG: THE DECISION, WITH THE NUMBER THAT MAKES IT
 *  ===========================================================================
 *
 *    RAG   retrieve the few rules most relevant to this file, usually by
 *          embedding both and comparing vectors, and send only those.
 *    CAG   put the whole pack in the prompt every time and let prompt
 *          caching absorb the repetition.
 *
 *  THE MEASUREMENT
 *    The entire corpus is 20 rules and about 2,450 tokens. A model with a
 *    100k context spends 2.4% of it carrying every rule there is.
 *
 *    Retrieval exists to solve "the corpus does not fit". This corpus fits
 *    thirty times over. Building retrieval here would mean adding an
 *    embedding model, a vector index, and a similarity threshold, in order
 *    to save two thousand tokens.
 *
 *  AND RETRIEVAL WOULD MAKE IT WORSE, NOT JUST UNNECESSARY
 *    Every one of these is a real cost, and none is hypothetical:
 *
 *      IT CAN MISS.        A retriever that does not surface the path
 *                          traversal rule for a file containing path
 *                          traversal loses that finding entirely. The failure
 *                          is silent - a clean report - which is the worst
 *                          failure mode a security tool has.
 *
 *      IT IS NOT STABLE.   Approximate nearest neighbour search and a
 *                          changed embedding model both move results. The
 *                          same file could be audited twice with different
 *                          rules in scope, which breaks the claim that a
 *                          re-audit is comparable to the last one - and the
 *                          whole fingerprint design in 180 rests on that.
 *
 *      IT CANNOT BE EXPLAINED. "Cosine distance 0.71" is not an answer to
 *                          "why was this rule applied and not that one". A
 *                          language match is.
 *
 *      IT ADDS A SECOND     Embeddings must be regenerated when the model
 *      THING TO KEEP        changes. A corpus embedded with one model and
 *      IN SYNC.             rules added under another rank against each
 *                          other silently. That is the same shape as the
 *                          import-time snapshot bugs in 1.1 and 6.4.
 *
 *  WHAT IS ACTUALLY DONE
 *    CAG, with a DETERMINISTIC filter on language.
 *
 *    Sending Python rules while auditing TypeScript is not merely wasteful,
 *    it is misleading: a rule about `assert` being stripped under -O invites
 *    the model to look for a Python idiom in a file that has none. Filtering
 *    by file extension is exact, instant, free, and explainable in one
 *    sentence.
 *
 *    That is retrieval in structure - select the relevant subset - with a
 *    retriever that cannot be wrong about what a .py file is.
 *
 *  WHEN TO REVISIT THIS
 *    When the pack stops fitting comfortably. A reasonable line is 20% of
 *    the smallest context in use, roughly 20k tokens or about 160 rules at
 *    the current size. Past that, retrieval starts earning its complexity -
 *    and the honest first move even then is lexical retrieval on the CWE and
 *    the language, not embeddings.
 *
 *  EDIT THIS FILE WHEN
 *    - the injected format changes
 *    - a new language needs mapping from a file extension
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { envNum, envStr } from "../01-config/env.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CORPUS_PATH = path.resolve(HERE, "../../../rules/corpus.json");


export interface RuleReference {
  title: string;
  url: string;
}

export interface Rule {
  id: string;
  cwe: string;
  title: string;
  
  languages: string[];
  suspect: string;
  confirm: string;
  notFinding: string;
  fix: string;
  
  references: RuleReference[];
}


let cached: Rule[] | null = null;

export function allRules(): Rule[] {
  if (cached) return cached;
  try {
    const raw = JSON.parse(readFileSync(CORPUS_PATH, "utf8"));
    cached = (raw.rules ?? []) as Rule[];
  } catch (err) {
    
    
    
    console.warn(
      `[Sentinel] rule corpus unavailable, auditing without it: ${err instanceof Error ? err.message : err}`,
    );
    cached = [];
  }
  return cached;
}


export function resetRules(): void {
  cached = null;
}


export function languageOf(sourceLabel: string | null | undefined): string | null {
  if (!sourceLabel) return null;

  const base = sourceLabel.split("/").pop()?.toLowerCase() ?? "";
  if (base === "dockerfile" || base.startsWith("dockerfile.")) return "dockerfile";

  const ext = base.includes(".") ? base.split(".").pop()! : "";
  const MAP: Record<string, string> = {
    ts: "ts", tsx: "tsx", js: "js", jsx: "jsx", mjs: "js", cjs: "js",
    py: "py", go: "go", rb: "rb", php: "php", java: "java",
    cs: "cs", rs: "rs", kt: "kt", swift: "swift",
  };
  return MAP[ext] ?? null;
}

export interface SelectOptions {
  sourceLabel?: string | null;
  
  maxTokens?: number;
}


const estimateTokens = (text: string) => Math.ceil(text.length / 4);

export function selectRules(options: SelectOptions = {}): Rule[] {
  const rules = allRules();
  if (rules.length === 0) return [];

  const language = languageOf(options.sourceLabel);

  const relevant = rules.filter(
    (r) =>
      r.languages.includes("*") ||
      (language !== null && r.languages.includes(language)),
  );

  
  
  
  
  
  const ordered = [
    ...relevant.filter((r) => !r.languages.includes("*")),
    ...relevant.filter((r) => r.languages.includes("*")),
  ];

  const budget = options.maxTokens ?? envNum("RULEPACK_MAX_TOKENS", 4_000);

  const kept: Rule[] = [];
  let used = 0;
  for (const rule of ordered) {
    const cost = estimateTokens(renderRule(rule));
    if (used + cost > budget) break;
    kept.push(rule);
    used += cost;
  }

  return kept;
}

/**
 * REFERENCES ARE DELIBERATELY NOT SENT TO THE MODEL.
 *
 *   They are for the person reading the report, who may want to check the
 *   advice against a standard. The model gains nothing from a URL it cannot
 *   fetch, and every rule shipped with one would add tokens to every audit
 *   for no change in output.
 *
 *   That matters more than usual right now: RESUME(rulepack-effect) at the
 *   top of this file records that the pack's benefit has never been
 *   measured. Growing the pack before measuring it would make the
 *   comparison harder to read, not easier.
 */
function renderRule(rule: Rule): string {
  return [
    `${rule.id} (${rule.cwe}) ${rule.title}`,
    `  LOOK FOR: ${rule.suspect}`,
    `  ONLY REPORT IF: ${rule.confirm}`,
    `  NOT A FINDING: ${rule.notFinding}`,
    `  FIX: ${rule.fix}`,
  ].join("\n");
}


export function renderRulePack(rules: Rule[]): string {
  if (rules.length === 0) return "";

  return [
    "",
    "REFERENCE RULES",
    "These sharpen the categories above. NOT A FINDING is binding: if a case",
    "matches one, do not report it, however strongly the pattern otherwise",
    "resembles the weakness. A false positive costs a developer real time and",
    "teaches them to ignore you.",
    "",
    rules.map(renderRule).join("\n\n"),
  ].join("\n");
}


export function rulePackEnabled(): boolean {
  return envStr("RULEPACK", "true") !== "false";
}


export function rulePackFor(sourceLabel: string | null | undefined): string {
  if (!rulePackEnabled()) return "";
  return renderRulePack(selectRules({ sourceLabel }));
}
