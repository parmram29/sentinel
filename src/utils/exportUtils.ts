/**
 * ===========================================================================
 *  REPORT EXPORT - turn a finished audit into a downloadable Markdown file
 * ===========================================================================
 *
 *  A NOTE ON NAMING, BECAUSE IT WAS WRONG HERE
 *    This file used to write "CompTIA Sentinel" and "No violations of
 *    Security+ or Cloud+ standards detected" into every exported report -
 *    while src/constants.ts explicitly instructs the model to NEVER name
 *    CompTIA, OWASP, Security+, Cloud+, CIS or NIST, and to keep category
 *    labels opaque.
 *
 *    So the product contradicted its own prompt in the one artefact a client
 *    actually keeps. Worth remembering: a rule enforced in one place and
 *    ignored in another is not a rule. If you add branding or framework names,
 *    check constants.ts first.
 *
 *  WHY THE DOWNLOAD WORKS THE WAY IT DOES
 *    A Blob is a file-shaped object in memory. Creating a temporary link,
 *    clicking it programmatically, then revoking the object URL is the
 *    standard way to trigger a download with no server involved - and
 *    revoking matters, or the blob is retained until the tab closes.
 */
import { AuditResult } from "../types";

export function exportReport(auditResult: AuditResult | null) {
  if (!auditResult) return;

  let md = `# Sentinel - Remediation Sheet\n\n`;
  md += `**Audit Trail ID:** ${auditResult.managementSummary.auditTrailId}\n`;
  md += `**Compliance Status:** ${auditResult.managementSummary.complianceStatus}\n`;
  md += `**Legal Jurisdiction:** ${auditResult.managementSummary.legalJurisdiction}\n`;
  md += `**Executive Action Required:** ${auditResult.managementSummary.executiveActionRequired}\n\n`;
  md += `---\n\n`;

  if (auditResult.isSecure) {
    md += `## Scan Complete\nNo violations detected in the provided payload.\n`;
  } else {
    md += `## Detected Vulnerabilities\n\n`;
    auditResult.findings.forEach((f, idx) => {
      md += `### ${idx + 1}. ${f.finding}\n`;
      md += `- **Domain:** ${f.domain}\n`;
      md += `- **Severity:** ${f.severity}\n\n`;

      if (f.affectedCode) {
        md += `**Affected Code / Log Snippet:**\n\`\`\`\n${f.affectedCode}\n\`\`\`\n\n`;
      }

      md += `**Remediation Summary:**\n${f.remediation}\n\n`;

      if (f.detailedSteps && f.detailedSteps.length > 0) {
        md += `**Step-by-Step Fix:**\n`;
        f.detailedSteps.forEach((step, stepIdx) => {
          md += `${stepIdx + 1}. ${step}\n`;
        });
        md += `\n`;
      }
      md += `---\n\n`;
    });
  }

  if (
    auditResult.seniorDeveloperTips &&
    auditResult.seniorDeveloperTips.length > 0
  ) {
    md += `## Senior Developer Tips & Tricks\n\n`;
    auditResult.seniorDeveloperTips.forEach((tip) => {
      md += `- ${tip}\n`;
    });
    md += `\n---\n\n`;
  }

  const blob = new Blob([md], { type: "text/markdown" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `Sentinel_Remediation_Sheet_${auditResult.managementSummary.auditTrailId}.md`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
