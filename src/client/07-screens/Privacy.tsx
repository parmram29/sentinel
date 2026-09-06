/**
 * ===========================================================================
 *  C7.2  PRIVACY - what leaves this machine, stated once, in public
 * ===========================================================================
 *
 *  WHY THIS PAGE EXISTS, AND WHY IT IS NOT BOILERPLATE
 *    Sentinel asks people to paste their source code into it. That source is
 *    then sent to a third-party model provider. The dependency checker sends
 *    a list of installed packages to a public advisory database. The security
 *    log records IP addresses.
 *
 *    Every one of those is defensible, and the reasoning for each is already
 *    written down carefully - in a code comment, where no user will ever read
 *    it. 3.11 argues at length that "a security tool that quietly exfiltrates
 *    its users' dependency graph to a third party would be a poor
 *    advertisement for itself". That argument was being made to nobody.
 *
 *    So this is that argument, moved to where the person affected by it can
 *    see it. For a tool whose entire pitch is that it tells you the truth
 *    about your own exposure, being vague about its own would be the single
 *    most damaging thing on the site.
 *
 *  IT DESCRIBES THE SOFTWARE, NOT A COMPANY
 *    Sentinel is run by whoever deployed it. This page says what the code
 *    does; it cannot say how long that operator keeps their database, and it
 *    does not pretend to. Where a setting changes the answer, the setting is
 *    named so a reader can ask the operator about it.
 *
 *  EDIT THIS FILE WHEN
 *    - a new outbound request is added anywhere in the server
 *    - a new column stores something about a person
 */
import { ArrowLeft } from "lucide-react";
import KanaimaMark from "../09-brand/KanaimaMark";

/** One row of the "what leaves this machine" table. */
function Outbound({
  to,
  what,
  when,
  setting,
}: {
  to: string;
  what: string;
  when: string;
  setting?: string;
}) {
  return (
    <tr className="border-b border-line-soft last:border-b-0">
      <td className="py-3 pr-4 align-top text-bone font-medium">{to}</td>
      <td className="py-3 pr-4 align-top">{what}</td>
      <td className="py-3 align-top">
        {when}
        {setting && (
          <span className="block mt-1 font-mono text-[11px] text-muted">{setting}</span>
        )}
      </td>
    </tr>
  );
}

export default function Privacy({ onBack }: { onBack: () => void }) {
  return (
    <div className="min-h-screen bg-ground text-ash font-sans">
      <div className="max-w-3xl mx-auto px-6 py-12">
        <div className="flex items-center gap-3 mb-10">
          <KanaimaMark size={34} />
          <div className="flex flex-col">
            <span className="font-display text-[17px] uppercase leading-none tracking-[-0.015em] text-bone">
              Sentinel
            </span>
            <span className="font-mono text-[8px] uppercase tracking-[0.28em] text-muted mt-1">
              Privacy
            </span>
          </div>
        </div>

        <h1 className="font-display text-3xl text-bone leading-tight mb-4">
          What leaves this machine
        </h1>
        <p className="text-[15px] leading-relaxed mb-3">
          Sentinel reads source code, which means it handles the most sensitive
          thing a developer has. This page says exactly where that code goes,
          what is stored about you, and which settings change the answer.
        </p>
        <p className="text-[15px] leading-relaxed mb-10">
          This describes the software. Sentinel is run by whoever deployed it,
          so retention and access on this particular instance are that
          operator&apos;s decisions.
        </p>

        {/* ------------------------------------------------------------- */}
        <h2 className="font-mono text-[11px] uppercase tracking-[0.2em] text-muted mb-4">
          Outbound requests
        </h2>
        <div className="border border-line bg-surface rounded overflow-x-auto mb-4">
          <table className="w-full text-[14px] text-left">
            <thead>
              <tr className="border-b border-line">
                <th className="py-3 px-0 pl-4 font-mono text-[10px] uppercase tracking-[0.16em] text-muted font-medium">
                  Goes to
                </th>
                <th className="py-3 pr-4 font-mono text-[10px] uppercase tracking-[0.16em] text-muted font-medium">
                  What is sent
                </th>
                <th className="py-3 pr-4 font-mono text-[10px] uppercase tracking-[0.16em] text-muted font-medium">
                  When
                </th>
              </tr>
            </thead>
            <tbody className="[&>tr>td:first-child]:pl-4">
              <Outbound
                to="Model provider"
                what="The code or page content you submit, plus the audit instructions."
                when="Every audit. This is the core function and cannot be switched off."
                setting="AI_PROVIDER"
              />
              <Outbound
                to="OSV advisory database"
                what="Package names and versions only. Never the lockfile, never a file path, never a repository name, and with no identifier attached, so queries cannot be linked into a profile over time."
                when="Only when dependency checking is switched on. Off by default."
                setting="DEPENDENCY_SCAN"
              />
              <Outbound
                to="NVD"
                what="A CVE identifier, to fetch a severity score OSV did not carry."
                when="Only when an NVD key is configured. Off by default."
                setting="NVD_API_KEY"
              />
              <Outbound
                to="Cloudflare"
                what="A challenge token and your IP address, to confirm a request came from a person."
                when="Only when a challenge is configured, and only for visitors who are not signed in."
                setting="TURNSTILE_SECRET_KEY"
              />
              <Outbound
                to="A page you name"
                what="A request for that page, from this server rather than from your browser."
                when="Only when you use the URL scan and give it an address."
              />
            </tbody>
          </table>
        </div>
        <p className="text-[14px] leading-relaxed mb-10">
          The exploited-vulnerability catalogue is a file stored on this server
          and is never fetched at audit time, so looking up whether something
          is being actively exploited sends nothing anywhere.
        </p>

        {/* ------------------------------------------------------------- */}
        <h2 className="font-mono text-[11px] uppercase tracking-[0.2em] text-muted mb-4">
          What is stored here
        </h2>
        <ul className="mb-10 border-t border-line">
          {[
            [
              "Your findings, and the code they point at",
              "A report keeps the fragment of source it is about, because a finding you cannot see the code for is not actionable. Parts of the system that only count and rank findings read a database view with that column removed, so they are structurally unable to expose it.",
            ],
            [
              "Your account",
              "An email address and a password hash. The password itself is never stored and cannot be recovered from the hash - argon2id, at the RFC 9106 parameters.",
            ],
            [
              "Your session",
              "A cookie marked HttpOnly and SameSite=Strict, so scripts cannot read it and it is not sent from other sites. Only a SHA-256 hash of the token is stored, so a stolen database does not yield working sessions.",
            ],
            [
              "Security events",
              "Time, severity, event type, request id and IP address, for refused requests and privileged actions. This is what makes an intrusion reconstructable afterwards. If an account is deleted these rows are kept and anonymised rather than removed, because a deleted account must not erase the record of what it did.",
            ],
            [
              "Spending",
              "What each audit cost, as a ledger. Required to enforce a budget, and deliberately protected against deletion.",
            ],
          ].map(([title, body]) => (
            <li key={title} className="border-b border-line-soft py-4">
              <div className="text-bone font-medium text-[15px] mb-1">{title}</div>
              <div className="text-[14px] leading-relaxed">{body}</div>
            </li>
          ))}
        </ul>

        {/* ------------------------------------------------------------- */}
        <h2 className="font-mono text-[11px] uppercase tracking-[0.2em] text-muted mb-4">
          What is not here
        </h2>
        <ul className="mb-10 border-t border-line">
          {[
            "No analytics, no tracking pixels, and no advertising. The only cookie is the one that keeps you signed in.",
            "No third-party fonts or scripts loaded on the page, except the challenge widget when an operator has configured one.",
            "No account creation by strangers. Accounts are created by the operator from a terminal, so there is no signup form collecting anything.",
            "Your code is not used to train anything by Sentinel. What the model provider does with it is governed by their terms, which is a reason to check them before pointing this at code you do not own.",
          ].map((line) => (
            <li key={line} className="border-b border-line-soft py-3 text-[14px] leading-relaxed">
              {line}
            </li>
          ))}
        </ul>

        {/* ------------------------------------------------------------- */}
        <div className="border border-line bg-surface rounded p-5 mb-10">
          <h2 className="font-mono text-[11px] uppercase tracking-[0.2em] text-eyeshine mb-2">
            The honest summary
          </h2>
          <p className="text-[14px] leading-relaxed">
            If you audit a file, its contents reach a model provider. That is
            what the tool does, and no setting avoids it. Everything beyond that
            is either off by default, stored only on this server, or both. If
            you are auditing code you are not permitted to disclose, run
            Sentinel on hardware you control and read the provider&apos;s terms
            first.
          </p>
        </div>

        <button
          onClick={onBack}
          className="flex items-center gap-2 text-[13px] font-mono text-muted hover:text-eyeshine transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to Sentinel
        </button>
      </div>
    </div>
  );
}
