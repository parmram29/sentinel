
import corpus from "../../rules/corpus.json";
import type { CitableRule } from "./references.js";

interface CorpusFile {
  rules: Array<{
    id: string;
    cwe: string;
    references?: Array<{ title: string; url: string }>;
  }>;
}

export const CITABLE_RULES: CitableRule[] = (corpus as CorpusFile).rules.map(
  (rule) => ({
    id: rule.id,
    cwe: rule.cwe,
    references: rule.references ?? [],
  }),
);
