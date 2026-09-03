/**
 * ===========================================================================
 *  L.8b  THE CORPUS, FOR THE BROWSER
 * ===========================================================================
 *
 *  WHY THIS EXISTS RATHER THAN IMPORTING 06-ai/rules.ts
 *    That module reads rules/corpus.json from disk with fs, which is right
 *    on the server and impossible in a browser. Importing it from a React
 *    component would break the build, and working around that by duplicating
 *    the citations into a second table would guarantee they drift.
 *
 *    So the JSON itself is imported, and reduced to the two fields the
 *    report needs. One source of truth, two readers.
 *
 *  WHAT THIS COSTS
 *    The whole corpus lands in the client bundle, since a bundler cannot
 *    drop unused keys from a JSON import - about 10KB before compression for
 *    the roughly 1KB actually used. Worth it to keep one file authoritative.
 *    If the corpus grows past a few hundred rules, serve this from an
 *    endpoint instead.
 *
 *  NOTHING SECRET IS SHIPPED. The corpus is detection methodology in a
 *  public repository, not credentials. It is worth being deliberate about
 *  that rather than discovering it later.
 */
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
