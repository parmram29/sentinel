/**
 * ===========================================================================
 *  C8.6  REPORT PANEL - findings, ranked by expected loss
 * ===========================================================================
 *
 *  WHAT CHANGED, AND WHY IT IS NOT A COSMETIC CHANGE
 *    This used to render findings in whatever order the model returned them,
 *    as a stack of identical cards. Every finding looked equally important,
 *    which in a security tool is the one thing that must not be true - the
 *    product's entire job is saying what to fix first.
 *
 *    Now it triages. The worst one opens expanded, and a proportional bar
 *    shows the shape of the problem before you read a word.
 *
 *  ===========================================================================
 *  THE ORDER IS EXPECTED LOSS, NOT THE SEVERITY WORD (L.5)
 *  ===========================================================================
 *    This sorted by gravity_order until phase 10, which ranks by the label
 *    the model chose. That cannot answer "which of these four CRITICALs
 *    first", and worse, it treats two very different claims as equal: a
 *    committed AWS key matched against a published issuer prefix, and a
 *    possible injection in the opinion of a language model. Both may be
 *    labelled CRITICAL. One is a fact.
 *
 *    byRisk() ranks by P(real | detector) x impact x exposure, where P(real)
 *    is the Wilson LOWER BOUND of what that detector actually did on the
 *    labelled corpus. The review path (6.7) has ranked this way since phase
 *    7. Until now the maths shipped to GitHub reviewers and not to the person
 *    looking at the screen, which is the wrong way round: the screen is where
 *    most of the triage actually happens.
 *
 *  WHY THE EXPLANATION IS ON SCREEN AND NOT IN A TOOLTIP
 *    Ranking by expected loss means a HIGH can legitimately outrank a
 *    CRITICAL, and to a reader who cannot see why, that is indistinguishable
 *    from a bug. The first thing they will do is stop trusting the order,
 *    which throws away the entire point of computing it.
 *
 *    So every row carries its evidence, and the expanded view carries the
 *    sentence the score came from, with the numbers in it. A ranking a
 *    reviewer cannot interrogate is a ranking they will not trust, and
 *    rightly.
 *
 *  WHY THE COUNTS BAR IS ONE BAR AND NOT FIVE TILES
 *    Five tiles make the reader do arithmetic across boxes to work out
 *    whether this is mostly-fine or on fire. One proportional bar answers
 *    that in a glance, which is what a summary is for.
 *
 *  WHY THIS CAN STILL BE A DUMB COMPONENT
 *    The model is FORCED to answer in a fixed shape (src/constants.ts), so
 *    every field is guaranteed to exist. That is the payoff of forced
 *    function calling: if the model replied in prose, this could only print
 *    a paragraph.
 *
 *  EDIT THIS FILE WHEN
 *    - a finding needs another field shown
 *    - the empty, loading or error states need different words
 */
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

  // ORDERED BY EXPECTED LOSS (L.5), not by the severity word. A reader works
  // from the top and stops when they run out of attention, so the order is
  // the part of the report that decides what actually gets fixed.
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
            // The index is a safe key here: this list is re-sorted as a whole
            // and never reordered in place, so a key cannot outlive its row.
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

/**
 * The verdict, and the shape of the problem.
 *
 * A clean result gets a genuinely different treatment rather than a green
 * version of the same banner: finding nothing is good news, and a report that
 * looks identical whether or not it found anything trains people to skim.
 */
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

      {/* One bar, proportional. Five tiles would make the reader do
          arithmetic to answer "how bad is this". */}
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

/**
 * One finding.
 *
 * Collapsed to a single line by default, because a list of twenty expanded
 * cards is not a list you can scan. The worst one opens automatically, since
 * that is the one being opened anyway.
 */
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

/**
 * Whether this finding is a fact or an opinion.
 *
 * THE MOST IMPORTANT FIVE CHARACTERS ON THE ROW.
 *   A committed AWS key matched against a published issuer prefix and a
 *   possible injection in the opinion of a language model can both arrive
 *   labelled CRITICAL. Showing them identically asks the reader to treat a
 *   measurement and a guess as the same kind of claim.
 *
 *   This is the same 'certain' versus 'probable' distinction that decides
 *   what may fail a build in 6.7, which is exactly why it belongs on screen
 *   too: a reader deciding what to spend an afternoon on is making a smaller
 *   version of the same judgement.
 */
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

/**
 * The sentence the ranking came from.
 *
 * Ranking by expected loss means a HIGH can legitimately sit above a
 * CRITICAL. To a reader who cannot see why, that is indistinguishable from a
 * bug, and the reasonable response to a list you think is broken is to stop
 * reading it in order - which discards the whole point of computing a score.
 *
 * So the numbers are shown, not hidden behind a tooltip. Every one of them is
 * reconstructible from the sentence, which is the property that
 * "similarity 0.71" does not have.
 */
function WhyThisRank({ finding }: { finding: Finding }) {
  const { explanation } = scoreFinding(finding);

  // cweUrl(), not a template literal built here.
  //
  //   Two reasons. A URL assembled inside a JSX attribute is a URL no
  //   checker can find, so `npm run refs` could not verify it. And the old
  //   version pasted whatever the model wrote straight into the path: a
  //   finding with cwe "CWE-injection" rendered a link to a 404 that looked
  //   exactly like a citation. cweUrl returns null instead.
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

      {/*
        WHERE THE REMEDIATION COMES FROM.

          The CWE link above is a classification, not a source: it names the
          weakness and prescribes nothing. Until this block existed the
          report showed only that link, which was easy to read as the
          authority behind the advice.

          When the corpus covers this weakness, the standards its fix was
          written from are named here. When it does not, NOTHING is shown -
          no substitute, no generic link - because a finding resting on the
          model alone should look like one.
      */}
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

/**
 * The idle state.
 *
 * It says what to DO, not merely that nothing has happened. "System idle" is
 * a status; "drop a file in" is an instruction, and an empty screen is the
 * one place a person most needs one.
 */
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

/**
 * The error state.
 *
 * Shows the server's own message rather than a generic one. Every audit
 * failure an operator sees is a configuration or account problem THEY can
 * act on, and "An internal error occurred" is the message that made this
 * class of failure so hard to fix in the first place.
 */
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
