/**
 * ===========================================================================
 *  C8.6  REPORT PANEL - render the findings
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Draws whatever the model returned: the verdict banner, each finding, the
 *    senior-developer tips, and the management summary.
 *
 *  WHY THIS CAN BE A DUMB COMPONENT
 *    Because the model is FORCED to answer in a fixed shape (src/constants.ts).
 *    Every field is guaranteed to exist and to have the right type, so this
 *    file never has to ask "did it give me a list this time?" - it just maps
 *    over the data.
 *
 *    That is the whole payoff of forced function calling. If the model replied
 *    in prose, this component could only print a paragraph.
 *
 *  SEVERITY IS A FIXED SET, NOT FREE TEXT
 *    The prompt requires one of Critical | High | Medium | Low | Informational,
 *    which is what makes colour-coding possible. Without that constraint you
 *    would get "quite severe", "HIGH", and "high-ish" as three different
 *    strings meaning the same thing.
 */
import {
  AlertTriangle,
  CheckCircle,
  Code,
  FileText,
  Loader2,
  Shield,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { AuditResult } from "../../types";

interface Props {
  auditResult: AuditResult | null;
  isAuditing: boolean;
  error: string | null;
}

/** Map a severity string to its colour classes. */
function severityStyle(severity: string) {
  const s = severity.toLowerCase();
  const isCritical = s.includes("critical");
  const isHigh = s.includes("high");
  const isMedium = s.includes("medium");

  return {
    badge: isCritical
      ? "text-red-400 bg-red-500/10 border-red-500/20"
      : isHigh
        ? "text-orange-400 bg-orange-500/10 border-orange-500/20"
        : isMedium
          ? "text-amber-400 bg-amber-500/10 border-amber-500/20"
          : "text-blue-400 bg-blue-500/10 border-blue-500/20",
    code:
      isCritical || isHigh
        ? "border-red-500/30 bg-red-500/5 text-red-300"
        : "border-amber-500/30 bg-amber-500/5 text-amber-300",
  };
}

export default function ReportPanel({ auditResult, isAuditing, error }: Props) {
  if (!auditResult && !isAuditing && !error)
    return (
      <div className="flex-1 flex flex-col items-center justify-center text-zinc-600 gap-3 min-h-[200px]">
        <Shield className="w-12 h-12 opacity-20" />
        <p className="font-mono text-sm text-center px-4">
          System idle. Awaiting payload for analysis.
        </p>
      </div>
    );

  return (
    <>
      {isAuditing && (
        <div className="flex-1 flex flex-col items-center justify-center text-emerald-500/70 gap-4 min-h-[200px]">
          <Loader2 className="w-10 h-10 animate-spin" />
          <div className="font-mono text-xs uppercase tracking-widest animate-pulse text-center">
            Analyzing against standards/restrictions...
          </div>
        </div>
      )}

      {error && (
        <div className="p-4 rounded border border-red-500/20 bg-red-500/10 text-red-400 font-mono text-sm flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold mb-1">Audit Failure</div>
            {error}
          </div>
        </div>
      )}

      {auditResult && (
        <>
          {/* ---- verdict ---- */}
          {auditResult.isSecure ? (
            <div className="p-4 rounded border border-emerald-500/20 bg-emerald-500/10 text-emerald-400 font-mono text-sm flex items-center gap-3">
              <ShieldCheck className="w-5 h-5 shrink-0" />
              <span>Scan complete: No violations detected.</span>
            </div>
          ) : (
            <div className="p-4 rounded border border-amber-500/20 bg-amber-500/10 text-amber-400 font-mono text-sm flex items-center gap-3">
              <AlertTriangle className="w-5 h-5 shrink-0" />
              <span>
                Scan complete: Vulnerabilities detected. Immediate remediation required.
              </span>
            </div>
          )}

          {/* ---- findings ---- */}
          {auditResult.findings.length > 0 && (
            <div className="flex flex-col gap-4">
              {auditResult.findings.map((finding, idx) => {
                const style = severityStyle(finding.severity);
                return (
                  <div
                    key={idx}
                    className="rounded-lg border border-zinc-800 bg-zinc-950 overflow-hidden flex flex-col"
                  >
                    <div className="p-4 border-b border-zinc-800/50 bg-zinc-900/30 flex flex-wrap items-start justify-between gap-3">
                      <div className="flex-1 min-w-[200px]">
                        <h3 className="text-sm font-semibold text-zinc-200 mb-1">
                          {finding.finding}
                        </h3>
                        <div className="font-mono text-[10px] text-zinc-500 uppercase tracking-wider">
                          {finding.domain}
                        </div>
                      </div>
                      <span
                        className={`inline-flex items-center px-2 py-1 rounded text-[10px] font-mono uppercase tracking-wider border ${style.badge}`}
                      >
                        {finding.severity}
                      </span>
                    </div>

                    <div className="p-4 flex flex-col gap-4">
                      {/* The prompt demands the EXACT snippet from the input,
                          which is what makes a finding checkable rather than
                          an assertion. */}
                      {finding.affectedCode && (
                        <div className="flex flex-col gap-1.5">
                          <div className="text-xs font-mono uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                            <Code className="w-3.5 h-3.5" />
                            Highlighted Problem Area
                          </div>
                          <pre
                            className={`p-3 rounded border font-mono text-xs overflow-x-auto ${style.code}`}
                          >
                            <code>{finding.affectedCode}</code>
                          </pre>
                        </div>
                      )}

                      <div className="text-sm text-zinc-300">
                        <strong className="text-zinc-400 font-mono text-xs uppercase tracking-wider block mb-1">
                          Remediation:
                        </strong>
                        {finding.remediation}
                      </div>

                      {/* Mandatory for High and Critical - see the prompt. */}
                      {finding.detailedSteps && finding.detailedSteps.length > 0 && (
                        <div className="mt-2 p-4 rounded bg-zinc-900 border border-zinc-800">
                          <h4 className="text-xs font-mono uppercase tracking-wider text-emerald-500 flex items-center gap-2 mb-3">
                            <FileText className="w-4 h-4" />
                            Step-by-Step Remediation Sheet
                          </h4>
                          <ol className="space-y-2">
                            {finding.detailedSteps.map((step, i) => (
                              <li
                                key={i}
                                className="text-sm text-zinc-300 flex items-start gap-2"
                              >
                                <span className="text-emerald-500/50 font-mono text-xs mt-0.5">
                                  {i + 1}.
                                </span>
                                <span className="flex-1">{step}</span>
                              </li>
                            ))}
                          </ol>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* ---- senior developer tips ---- */}
          {auditResult.seniorDeveloperTips?.length > 0 && (
            <div className="mt-4 border-t border-zinc-800 pt-6">
              <h3 className="text-xs font-mono uppercase tracking-widest text-purple-400 mb-4 flex items-center gap-2">
                <Terminal className="w-4 h-4" />
                Pointers / Strategies
              </h3>
              <div className="p-4 rounded-lg bg-purple-900/10 border border-purple-500/20">
                <ul className="space-y-3">
                  {auditResult.seniorDeveloperTips.map((tip, idx) => (
                    <li key={idx} className="text-sm text-zinc-300 flex items-start gap-3">
                      <span className="text-purple-500 mt-0.5">💡</span>
                      <span className="flex-1 leading-relaxed">{tip}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* ---- management summary ---- */}
          <div className="mt-4 border-t border-zinc-800 pt-6">
            <h3 className="text-xs font-mono uppercase tracking-widest text-zinc-400 mb-4 flex items-center gap-2">
              <CheckCircle className="w-4 h-4" />
              Management Workflow Output
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <SummaryCell
                label="1. Compliance Status"
                value={auditResult.managementSummary.complianceStatus}
              />
              <SummaryCell
                label="2. Legal Jurisdiction"
                value={auditResult.managementSummary.legalJurisdiction}
              />
              <SummaryCell
                label="3. Executive Action Required"
                value={auditResult.managementSummary.executiveActionRequired}
              />
              <SummaryCell
                label="4. Audit Trail ID"
                value={auditResult.managementSummary.auditTrailId}
                mono
              />
            </div>
          </div>
        </>
      )}
    </>
  );
}

function SummaryCell({
  label,
  value,
  mono,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="p-3 rounded bg-zinc-950 border border-zinc-800/50">
      <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500 mb-1">
        {label}
      </div>
      <div
        className={
          mono ? "font-mono text-xs text-emerald-500/70" : "font-mono text-sm text-zinc-200"
        }
      >
        {value}
      </div>
    </div>
  );
}
