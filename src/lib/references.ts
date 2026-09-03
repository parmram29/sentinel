/**
 * ===========================================================================
 *  L.8  REFERENCES - where a finding's remediation comes from
 * ===========================================================================
 *
 *  THE PROBLEM THIS FIXES
 *    The report already looked sourced. Every finding carried a CWE,
 *    rendered as a link to cwe.mitre.org, and it was reasonable to read that
 *    as "this is where the fix came from".
 *
 *    It was not. That link is generated from the CWE string for the reader's
 *    convenience and nothing has ever read from it. CWE is a TAXONOMY: it
 *    names and classifies a weakness. It does not tell anybody what to
 *    change.
 *
 *    The remediation actually came from two places, neither cited: the
 *    twenty `fix` fields in rules/corpus.json, and whatever the model
 *    recalled from training. A tool that tells a developer to rewrite their
 *    authentication code should be able to say on whose authority.
 *
 *  WHAT THIS MODULE DOES
 *    Maps a finding's CWE to the references of any rule covering that CWE,
 *    so the report can show them next to the advice.
 *
 *    ONE SOURCE OF TRUTH. The corpus already exists and is already
 *    maintained; a second table of citations would drift from it. So this
 *    indexes the corpus rather than restating it.
 *
 *  WHAT THIS DELIBERATELY CANNOT DO
 *    It cannot cite a finding the corpus does not cover. A model finding
 *    with a CWE no rule mentions gets no references, and the interface says
 *    so rather than substituting a CWE link and letting it look sourced.
 *    That honest gap is the point: it shows exactly how much of the output
 *    rests on the model alone.
 *
 *  EDIT THIS FILE WHEN
 *    - a finding gains a better key than its CWE to cite against
 */
import type { RuleReference } from "../server/06-ai/rules.js";

export type { RuleReference };

/**
 * The CWE catalogue page for a weakness id.
 *
 * Lives here rather than inline in the report component, where it was, so
 * that `npm run refs` can check these pages too. A URL built in a JSX
 * attribute is a URL no checker can see.
 */
export function cweUrl(cwe: string | null | undefined): string | null {
  if (!cwe) return null;
  const id = String(cwe).trim().replace(/^CWE-/i, "");
  if (!/^\d+$/.test(id)) return null;
  return `https://cwe.mitre.org/data/definitions/${id}.html`;
}

/** Rules, in the shape this module needs. Kept minimal so tests can build one. */
export interface CitableRule {
  id: string;
  cwe: string;
  references: RuleReference[];
}

/**
 * Every reference for a CWE, deduplicated by URL.
 *
 * More than one rule can share a CWE, and several share a cheat sheet, so
 * both directions need collapsing or a reader gets the same link three
 * times under one finding.
 */
export function referencesForCwe(
  cwe: string | null | undefined,
  rules: CitableRule[],
): RuleReference[] {
  if (!cwe) return [];
  const want = String(cwe).trim().toUpperCase();

  const seen = new Set<string>();
  const out: RuleReference[] = [];

  for (const rule of rules) {
    if (rule.cwe.toUpperCase() !== want) continue;
    for (const ref of rule.references ?? []) {
      if (seen.has(ref.url)) continue;
      seen.add(ref.url);
      out.push(ref);
    }
  }

  return out;
}
