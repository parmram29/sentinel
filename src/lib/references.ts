
import type { RuleReference } from "../server/06-ai/rules.js";

export type { RuleReference };


export function cweUrl(cwe: string | null | undefined): string | null {
  if (!cwe) return null;
  const id = String(cwe).trim().replace(/^CWE-/i, "");
  if (!/^\d+$/.test(id)) return null;
  return `https://cwe.mitre.org/data/definitions/${id}.html`;
}


export interface CitableRule {
  id: string;
  cwe: string;
  references: RuleReference[];
}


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
