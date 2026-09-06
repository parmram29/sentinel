/**
 * ===========================================================================
 *  C8.8  PAYLOAD EDITOR - the textarea, and the character counter
 * ===========================================================================
 *
 *  WHY THE COUNTER CHANGES COLOUR
 *    Payload size is the one limit a user can hit by accident, and hitting it
 *    costs them a round trip and a 413. The counter goes amber at 50% and red
 *    at 80% of the cap, so the wall is visible before it is hit rather than
 *    after.
 *
 *    The cap comes from the SERVER (GET /api/runtime), not from a constant
 *    here - operators get 500,000 characters and demo visitors 50,000, and the
 *    UI must show whichever applies to this caller.
 */
import { FileText } from "lucide-react";

interface Props {
  inputCode: string;
  setInputCode: (v: string) => void;
  activePath: string | null;
  maxPayload: number;
}

export default function PayloadEditor({
  inputCode,
  setInputCode,
  activePath,
  maxPayload,
}: Props) {
  const ratio = inputCode.length / maxPayload;
  const counterColor =
    ratio > 0.8 ? "text-[var(--color-gravity-0)]" : ratio > 0.5 ? "text-[var(--color-gravity-2)]" : "text-muted";

  return (
    <div className="flex-1 relative rounded-lg border border-line bg-surface overflow-hidden focus-within:border-eyeshine-dim transition-colors min-h-0">
      {activePath && (
        <div className="px-3 py-1.5 border-b border-line bg-surface flex items-center gap-2">
          <FileText className="w-3 h-3 text-muted shrink-0" />
          <span className="font-mono text-[11px] text-ash truncate">{activePath}</span>
        </div>
      )}

      <div className="relative w-full h-full">
        <textarea
          value={inputCode}
          onChange={(e) => setInputCode(e.target.value)}
          placeholder="Paste source code, IaC (Terraform/Bicep), configuration files, or logs here..."
          className="w-full h-full p-4 bg-transparent text-ash font-mono text-sm resize-none focus:outline-none"
          spellCheck={false}
        />
        {inputCode && (
          <div
            className={`text-right font-mono text-[10px] absolute bottom-2 right-2 ${counterColor}`}
          >
            {inputCode.length.toLocaleString()} / {maxPayload.toLocaleString()} chars
            {ratio > 0.8 && (
              <span className="ml-2 text-[var(--color-gravity-0)]">
                ! Near limit - consider removing large files
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
