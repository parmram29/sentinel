
import { ArrowLeft } from "lucide-react";
import KanaimaMark from "../09-brand/KanaimaMark";

export default function NotFound({
  path,
  onBack,
}: {
  path: string;
  onBack: () => void;
}) {
  return (
    <div className="min-h-screen bg-ground text-ash font-sans flex items-center justify-center px-6">
      <div className="w-full max-w-md">
        <div className="flex flex-col items-center gap-3 mb-8">
          <KanaimaMark size={44} />
        </div>

        <div className="border border-line bg-surface rounded p-6">
          <div className="font-mono text-[10px] uppercase tracking-[0.28em] text-muted mb-3">
            404 &middot; not found
          </div>

          <h1 className="font-display text-xl text-bone leading-tight mb-3">
            There is nothing at this address
          </h1>

          <p className="text-[14px] leading-relaxed mb-4">
            Sentinel has no page here. The link may be out of date, or the
            address may have a typo in it.
          </p>

          {}
          <div className="font-mono text-[12px] text-muted bg-raised border border-line-soft rounded px-3 py-2 mb-5 break-all">
            {path}
          </div>

          <button
            onClick={onBack}
            className="flex items-center gap-2 px-4 py-2.5 bg-eyeshine hover:bg-eyeshine-dim text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Sentinel
          </button>
        </div>
      </div>
    </div>
  );
}
