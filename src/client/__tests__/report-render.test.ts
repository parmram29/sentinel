/**
 * The report panel actually renders what phase 10 added.
 *
 * WHY THIS RENDERS RATHER THAN INSPECTING PROPS
 *   The ordering tests beside this prove byRisk() returns the right order.
 *   They cannot prove the panel calls it, or that the evidence badge reaches
 *   the markup - a component can import a function and never use it, and it
 *   still typechecks.
 *
 * WHY react-dom/server AND NOT A DOM HARNESS
 *   renderToStaticMarkup needs no jsdom and no testing library, both of
 *   which would be new dependencies carried by every future install to
 *   assert on a handful of strings. Nothing here needs events or layout: the
 *   questions are "is the badge in the output" and "is the order right",
 *   and static markup answers both.
 *
 *   createElement rather than JSX keeps this a .ts file, so the vitest
 *   include pattern does not have to change for one test.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import ReportPanel from "../08-components/ReportPanel";
import type { AuditResult, Finding } from "../../types";

const f = (over: Partial<Finding>): Finding => ({
  finding: "something",
  domain: "Test",
  severity: "High",
  remediation: "fix it",
  detector: "model",
  confidence: "probable",
  ...over,
});

const verifiedKey = f({
  finding: "AWS access key committed",
  severity: "High",
  detector: "secret",
  confidence: "certain",
  cwe: "CWE-798",
});

const guessedInjection = f({
  finding: "possible SQL injection",
  severity: "Critical",
  detector: "model",
  confidence: "probable",
  cwe: "CWE-89",
});

/**
 * The same credential, at the same severity as the model's guess.
 *
 * The ordering test below used to contrast a certain HIGH with a probable
 * CRITICAL, and that pair stopped disagreeing when the audit model changed:
 * deepseek-v4-pro's higher measured precision pushed the probable CRITICAL
 * back above the certain HIGH (see the header of src/lib/risk.ts). Both
 * orderings were correct for the evidence at the time, which makes that pair
 * a bad way to demonstrate that byRisk is being called at all.
 *
 * At equal severity, impact cancels and only evidence is left: 0.904 against
 * 0.250. No plausible re-measurement inverts that, so this pair keeps the
 * end-to-end claim pinned to something the next evaluation will not move.
 */
const verifiedKeyCritical = f({
  finding: "AWS access key committed",
  severity: "Critical",
  detector: "secret",
  confidence: "certain",
  cwe: "CWE-798",
});

function render(findings: Finding[]): string {
  const result = { findings } as unknown as AuditResult;
  return renderToStaticMarkup(
    createElement(ReportPanel, {
      auditResult: result,
      isAuditing: false,
      error: null,
    }),
  );
}

describe("C8.6 the panel shows what the system knows", () => {
  it("labels a mechanically matched finding as verified", () => {
    expect(render([verifiedKey])).toContain("Verified");
  });

  it("labels the model's opinion as an assessment", () => {
    const html = render([guessedInjection]);
    expect(html).toContain("Assessed");
    expect(html).not.toContain(">Verified<");
  });

  it("renders the ranking explanation, not just the score", () => {
    // The first row opens by default, so its explanation is in the markup.
    expect(render([verifiedKey])).toContain("P(real)");
  });

  it("links the CWE to the public catalogue", () => {
    // The taxonomy is the whole reason a finding can be cross-referenced
    // against another tool rather than only against itself.
    const html = render([verifiedKey]);
    expect(html).toContain("cwe.mitre.org/data/definitions/798.html");
    expect(html).toContain("CWE-798");
  });

  it("puts the verified finding above the guessed one in the markup", () => {
    // The end-to-end version of the ordering claim: not what byRisk returns,
    // but what a reader actually sees first on the page.
    //
    // The findings arrive guess-first and are rendered evidence-first, which
    // is only possible if the panel ranked them. byGravity would leave them
    // as they came, since a stable sort does not reorder equal severities.
    const html = render([guessedInjection, verifiedKeyCritical]);
    expect(html.indexOf("AWS access key committed")).toBeLessThan(
      html.indexOf("possible SQL injection"),
    );
  });

  it("says what the order means, so a HIGH above a CRITICAL is not a bug", () => {
    expect(render([verifiedKey, guessedInjection])).toContain(
      "ranked by expected loss",
    );
  });

  it("still treats an empty result as good news", () => {
    const html = render([]);
    expect(html).toContain("Nothing found.");
    expect(html).not.toContain("Assessed");
  });
});
