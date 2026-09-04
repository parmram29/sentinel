/**
 * ===========================================================================
 *  C8.9  DEV MODE PANEL - a debugging drawer, and nothing more
 * ===========================================================================
 *
 *  READ THIS BEFORE ADDING ANYTHING HERE
 *    This panel is revealed by clicking the shield in the header. That is a
 *    UI toggle in a browser, which means it is PUBLIC: any visitor can flip
 *    the same state from the console, and the bundle is readable by anyone.
 *
 *    So this may only ever contain things that are already safe to show. It
 *    must never reveal a secret, and it must never be the thing standing
 *    between a user and a privileged action - those decisions belong to the
 *    server (server sections 5.2 and 7.5).
 *
 *    The banner it displays says exactly that: the AI logic is on the backend,
 *    so the prompt is not exposed here even to someone who finds this panel.
 */
import { Terminal } from "lucide-react";
import type { AuditResult } from "../../types";

interface Props {
  onClose: () => void;
  onInjectPayload: () => void;
  auditResult: AuditResult | null;
}

export default function DevModePanel({
  onClose,
  onInjectPayload,
  auditResult,
}: Props) {
  return (
    <div className="bg-eyeshine/10 border border-eyeshine-dim rounded-lg p-4 mb-2">
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-eyeshine font-mono text-xs uppercase tracking-widest font-bold flex items-center gap-2">
          <Terminal className="w-4 h-4" />
          Corporate Dev Mode Unlocked
        </h3>
        <button
          onClick={onClose}
          className="text-muted hover:text-ash text-xs font-mono"
        >
          [CLOSE]
        </button>
      </div>

      <p className="text-ash text-xs mb-3">
        AI logic is secured on the backend - prompt exposure prevented.
      </p>

      <div className="flex gap-2">
        <button
          onClick={onInjectPayload}
          className="px-3 py-1.5 bg-eyeshine/10 hover:bg-eyeshine/20 text-eyeshine border border-eyeshine-dim rounded font-mono text-xs transition-colors"
        >
          Inject Test Payload
        </button>
        <button
          onClick={() => console.log("Audit State:", auditResult)}
          className="px-3 py-1.5 bg-raised hover:bg-raised text-ash border border-line rounded font-mono text-xs transition-colors"
        >
          Dump State to Console
        </button>
      </div>
    </div>
  );
}
