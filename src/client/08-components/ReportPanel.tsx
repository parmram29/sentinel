
import { useState } from "react";
import { AlertTriangle, ChevronRight, Loader2 } from "lucide-react";
import type { AuditResult, Finding } from "../../types";
import {
  GRAVITY_STYLE,
  gravityCounts,
  normaliseGravity,
} from "../../lib/gravity";
import { byRisk, scoreFinding } from "../../lib/risk";
import { cweUrl, referencesForCwe } from "../../lib/references";
import { CITABLE_RULES } from "../../lib/rule-citations";
import KanaimaMark from "../09-brand/KanaimaMark";

interface Props {
  auditResult: AuditResult | null;
  isAuditing: boolean;
  error: string | null;
}

export default function ReportPanel({ auditResult, isAuditing, error }: Props) {
  if (isAuditing) return <Working />;
  if (error) return <Failed error={error} />;
  if (!auditResult) return <Idle />;

  
  
  
  const findings = byRisk(auditResult.findings ?? []);
  const counts = gravityCounts(findings);

  return (
    <div className="flex flex-col gap-5">
      <Verdict
        clean={findings.length === 0}
        counts={counts}
        total={findings.length}
        status={auditResult.managementSummary?.complianceStatus}
      />

      {findings.length > 0 && (
        <div className="flex flex-col">
          {findings.map((f, i) => (
            
            
            <FindingRow key={i} finding={f} defaultOpen={i === 0} />
          ))}
        </div>
      )}

      {auditResult.seniorDeveloperTips?.length > 0 && (
        <section className="flex flex-col gap-2.5">
          <h2 className="font-mono text-[9.5px] uppercase tracking-[0.2em] text-muted">
            Worth knowing
          </h2>
          <ul className="flex flex-col gap-2">
            {auditResult.seniorDeveloperTips.map((tip, i) => (
              <li key={i} className="flex gap-2.5 text-[13px] leading-relaxed text-ash">
                <span className="text-eyeshine-dim select-none">&rsaquo;</span>
                {tip}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}


function Verdict({
  clean,
  counts,
  total,
  status,
}: {
  clean: boolean;
  counts: ReturnType<typeof gravityCounts>;
  total: number;
  status?: string;
}) {
  if (clean) {
    return (
      <div className="flex items-center gap-3.5 border border-[var(--color-gravity-3)]/30 bg-[var(--color-gravity-3)]/[0.06] px-4 py-3.5">
        <KanaimaMark size={26} />
        <div className="flex flex-col gap-0.5">
          <span className="text-[13.5px] text-bone">Nothing found.</span>
          <span className="font-mono text-[11px] text-muted">
            {status ?? "COMPLIANT"} &middot; that is the good outcome, not an empty result
          </span>
        </div>
      </div>
    );
  }

  const bar = [
    { n: counts.CRITICAL, c: "var(--color-gravity-0)", label: "critical" },
    { n: counts.HIGH, c: "var(--color-gravity-1)", label: "high" },
    { n: counts.MEDIUM, c: "var(--color-gravity-2)", label: "medium" },
    { n: counts.LOW, c: "var(--color-gravity-3)", label: "low" },
    { n: counts.INFO, c: "var(--color-gravity-4)", label: "info" },
  ].filter((s) => s.n > 0);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-baseline gap-3">
        <span className="font-display text-[22px] leading-none uppercase tracking-[-0.015em]">
          {total} finding{total === 1 ? "" : "s"}
        </span>
        <span className="font-mono text-[11px] text-muted">ranked by expected loss</span>
      </div>

      {}
      <div className="flex h-2 w-full" role="img"
           aria-label={bar.map((s) => `${s.n} ${s.label}`).join(", ")}>
        {bar.map((s) => (
          <div
            key={s.label}
            style={{ width: `${(s.n / total) * 100}%`, background: s.c }}
          />
        ))}
      </div>

      <div className="flex flex-wrap gap-x-5 gap-y-1 font-mono text-[10.5px]">
        {bar.map((s) => (
          <span key={s.label} style={{ color: s.c }}>
            {s.n} {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}


function FindingRow({
  finding,
  defaultOpen,
}: {
  finding: Finding;
  defaultOpen: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const gravity = normaliseGravity(finding.severity);
  const style = GRAVITY_STYLE[gravity];

  return (
    <div
      className={`border-b border-line-soft border-l-[3px] ${style.border} ${open ? style.bg : ""}`}
    >
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-baseline gap-3.5 px-4 py-3 text-left hover:bg-raised/60 transition-colors"
      >
        <ChevronRight
          className={`w-3.5 h-3.5 shrink-0 self-center text-muted transition-transform ${open ? "rotate-90" : ""}`}
          aria-hidden
        />
        <span className={`font-mono text-[9.5px] tracking-[0.12em] shrink-0 w-[56px] ${style.text}`}>
          {gravity}
        </span>
        <span className="flex-1 text-[13.5px] text-bone">{finding.finding}</span>
        <Evidence finding={finding} />
        <span className="font-mono text-[10.5px] text-muted shrink-0">
          {finding.domain}
        </span>
      </button>

      {open && (
        <div className="flex flex-col gap-3.5 px-4 pb-4 pl-[52px]">
          {finding.affectedCode && (
            <pre className="overflow-x-auto border border-line bg-ground px-3.5 py-3 font-mono text-[12px] leading-relaxed text-ash">
              {finding.affectedCode}
            </pre>
          )}

          <WhyThisRank finding={finding} />

          <div className="flex flex-col gap-1.5">
            <h3 className="font-mono text-[9.5px] uppercase tracking-[0.2em] text-muted">
              Remedy
            </h3>
            <p className="text-[13px] leading-relaxed text-ash">
              {finding.remediation}
            </p>
          </div>

          {finding.detailedSteps && finding.detailedSteps.length > 0 && (
            <ol className="flex flex-col gap-1.5">
              {finding.detailedSteps.map((step, i) => (
                <li key={i} className="flex gap-3 text-[12.5px] leading-relaxed text-ash">
                  <span className="font-mono text-[11px] text-muted shrink-0">
                    {i + 1}
                  </span>
                  {step}
                </li>
              ))}
            </ol>
          )}
        </div>
      )}
    </div>
  );
}


function Evidence({ finding }: { finding: Finding }) {
  const certain = finding.confidence === "certain";

  return (
    <span
      title={
        certain
          ? "Matched mechanically against a published format. Not inferred."
          : "An assessment. It may be wrong."
      }
      className={`shrink-0 border px-1.5 py-px font-mono text-[9px] uppercase tracking-[0.14em] ${
        certain
          ? "border-[var(--color-gravity-3)]/50 text-[var(--color-gravity-3)]"
          : "border-line text-muted"
      }`}
    >
      {certain ? "Verified" : "Assessed"}
    </span>
  );
}


function WhyThisRank({ finding }: { finding: Finding }) {
  const { explanation } = scoreFinding(finding);

  
  
  
  
  
  
  
  const catalogue = cweUrl(finding.cwe);
  const sources = referencesForCwe(finding.cwe, CITABLE_RULES);

  const link =
    "w-fit font-mono text-[10.5px] text-eyeshine-dim underline decoration-dotted" +
    " underline-offset-4 hover:text-eyeshine focus-visible:outline" +
    " focus-visible:outline-1 focus-visible:outline-eyeshine";

  return (
    <div className="flex flex-col gap-1.5">
      <h3 className="font-mono text-[9.5px] uppercase tracking-[0.2em] text-muted">
        Why this rank
      </h3>
      <p className="text-[12.5px] leading-relaxed text-muted">{explanation}</p>
      {catalogue && (
        <a href={catalogue} target="_blank" rel="noreferrer noopener" className={link}>
          {finding.cwe}
        </a>
      )}

      {}
      {sources.length > 0 && (
        <div className="mt-1 flex flex-col gap-1">
          <h3 className="font-mono text-[9.5px] uppercase tracking-[0.2em] text-muted">
            Remediation guidance from
          </h3>
          {sources.map((ref) => (
            <a
              key={ref.url}
              href={ref.url}
              target="_blank"
              rel="noreferrer noopener"
              className={link}
            >
              {ref.title}
            </a>
          ))}
        </div>
      )}
    </div>
  );
}


function Idle() {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-4 py-16 text-center">
      <KanaimaMark size={44} />
      <div className="flex flex-col gap-1.5">
        <p className="text-[13.5px] text-ash">Nothing to review yet.</p>
        <p className="max-w-[280px] font-mono text-[11.5px] leading-relaxed text-muted">
          Paste code, or drop a file or folder into the panel on the left.
        </p>
      </div>
    </div>
  );
}

function Working() {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-4 py-16">
      <Loader2 className="h-7 w-7 animate-spin text-eyeshine" aria-hidden />
      <span className="font-mono text-[11.5px] uppercase tracking-[0.2em] text-muted">
        Reading
      </span>
    </div>
  );
}


function Failed({ error }: { error: string }) {
  return (
    <div className="flex items-start gap-3 border border-[var(--color-gravity-0)]/30 bg-[var(--color-gravity-0-bg)] px-4 py-3.5">
      <AlertTriangle
        className="mt-0.5 h-4 w-4 shrink-0 text-[var(--color-gravity-0)]"
        aria-hidden
      />
      <div className="flex flex-col gap-1">
        <span className="text-[13px] text-bone">The audit did not run.</span>
        <span className="font-mono text-[11.5px] leading-relaxed text-ash">
          {error}
        </span>
      </div>
    </div>
  );
}
