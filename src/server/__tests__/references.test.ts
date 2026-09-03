/**
 * Every rule cites something, and the citations are checkable (L.8).
 *
 * WHY THESE CHECKS AND NOT A LINK CHECKER
 *   Whether a URL still resolves needs the network, so it lives in
 *   `npm run refs` where a train journey cannot fail the build. Everything
 *   here is what can be established offline, and it is the half that stops
 *   the field decaying: a rule added without a reference, or with a citation
 *   to somebody's blog.
 *
 * WHY AN ALLOWLIST OF HOSTS
 *   "Cite a source" degrades into "cite anything" without one. The line this
 *   project draws is between NORMATIVE guidance a reviewer can be held to -
 *   OWASP, NIST, CERT, CWE - and material that teaches well but settles
 *   nothing: training platforms, conference talks, vendor blogs.
 *
 *   That distinction matters more than it looks. A pull request comment
 *   saying "the OWASP Cheat Sheet says parameterise this" ends an argument.
 *   "A DEF CON talk said" does not, however good the talk was.
 */
import { describe, expect, it } from "vitest";
import { allRules } from "../06-ai/rules.js";
import { cweUrl, referencesForCwe } from "../../lib/references.js";

/** Hosts a rule may cite. Adding one is a deliberate decision, not a typo. */
const AUTHORITIES = [
  "cheatsheetseries.owasp.org",
  "owasp.org",
  "pages.nist.gov",
  "csrc.nist.gov",
  "nvd.nist.gov",
  "www.cisa.gov",
  "wiki.sei.cmu.edu",
  "cwe.mitre.org",
];

describe("L.8 every rule says where its fix comes from", () => {
  it("has at least one reference on every rule", () => {
    const naked = allRules().filter((r) => (r.references ?? []).length === 0);
    expect(naked.map((r) => r.id)).toEqual([]);
  });

  it("cites only normative authorities, over https", () => {
    const wrong: string[] = [];

    for (const rule of allRules()) {
      for (const ref of rule.references) {
        if (!ref.url.startsWith("https://"))
          wrong.push(`${rule.id}: not https - ${ref.url}`);

        const host = (() => {
          try {
            return new URL(ref.url).host;
          } catch {
            return "";
          }
        })();

        if (!AUTHORITIES.includes(host))
          wrong.push(`${rule.id}: ${host} is not in AUTHORITIES`);

        // A bare title makes the reference unusable in a printed report,
        // where a URL is a string of characters rather than something to
        // click.
        if (!ref.title || ref.title.length < 8)
          wrong.push(`${rule.id}: reference has no usable title`);
      }
    }

    expect(wrong).toEqual([]);
  });

  it("does not send references to the model", async () => {
    // They are for the reader. A URL the model cannot fetch buys nothing and
    // costs tokens on every audit, which matters while the pack's benefit is
    // still unmeasured - see RESUME(rulepack-effect).
    const { renderRulePack } = await import("../06-ai/rules.js");
    const pack = renderRulePack(allRules());

    expect(pack).toContain("FIX:");
    expect(pack).not.toContain("https://");
  });
});

describe("L.8 the CWE link is built where a checker can see it", () => {
  it("derives the catalogue URL from the id", () => {
    expect(cweUrl("CWE-89")).toBe("https://cwe.mitre.org/data/definitions/89.html");
    expect(cweUrl("89")).toBe("https://cwe.mitre.org/data/definitions/89.html");
  });

  it("returns nothing rather than a broken link", () => {
    // A model can emit anything in that field. Rendering
    // /data/definitions/SQL-injection.html would be a 404 presented as a
    // citation, which is the exact failure this work exists to remove.
    expect(cweUrl(null)).toBe(null);
    expect(cweUrl("")).toBe(null);
    expect(cweUrl("CWE-injection")).toBe(null);
    expect(cweUrl("CWE-89-ish")).toBe(null);
  });
});

describe("L.8 findings are matched to references by CWE", () => {
  const rules = [
    { id: "A", cwe: "CWE-89", references: [{ title: "Sheet one", url: "https://x/1" }] },
    { id: "B", cwe: "CWE-89", references: [{ title: "Sheet one", url: "https://x/1" }] },
    { id: "C", cwe: "CWE-79", references: [{ title: "Sheet two", url: "https://x/2" }] },
  ];

  it("collapses the same source cited by several rules", () => {
    // Two rules share a cheat sheet in the real corpus. Showing a reader the
    // same link twice under one finding looks like a bug in the report.
    expect(referencesForCwe("CWE-89", rules)).toHaveLength(1);
  });

  it("returns nothing for a CWE no rule covers", () => {
    // THE HONEST GAP, and it is deliberate. A model finding outside the
    // corpus rests on the model alone, and the report should show that
    // rather than attaching a CWE link and letting it look sourced.
    expect(referencesForCwe("CWE-1004", rules)).toEqual([]);
    expect(referencesForCwe(null, rules)).toEqual([]);
  });

  it("matches whatever case the model wrote", () => {
    expect(referencesForCwe("cwe-79", rules)).toHaveLength(1);
  });

  it("finds real references for a real corpus CWE", () => {
    // Guards against the index working perfectly on fixtures and matching
    // nothing at all against the file that ships.
    expect(referencesForCwe("CWE-89", allRules()).length).toBeGreaterThan(0);
  });
});
