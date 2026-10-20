
import { useEffect, useRef, useState } from "react";

interface Props {
  onDone: () => void;
}

// No logo/mark here for now - dropped after two illustration attempts
// (a hand-drawn silhouette, then one built on lucide-react's cat icon
// path) didn't land. Boot lines + info panel + swatches is a complete,
// working screen on its own; add a mark back deliberately, not as a
// placeholder gap-filler.
const INFO_LINES = [
  { k: "operator", v: "markramcharran2002@gmail.com" },
  { k: "session", v: "established" },
  { k: "detectors", v: "lm, secrets, deps, host" },
  { k: "ladder", v: "deepseek-v4-flash -> deepseek-v4-pro" },
  { k: "mode", v: "operator" },
];

const SWATCHES = ["#4A3F2A", "#6B5A35", "#E8A33D", "#FFC24D", "#B8863A", "#2A2A2A"];

const BOOT_LINES = [
  "> operator session established",
  "> compiling threat model",
  "> kanaima awakens",
];

const LINE_DELAY_MS = 300;
const INFO_START_MS = BOOT_LINES.length * LINE_DELAY_MS + 300;
const INFO_LINE_MS = 130;
const AUTO_DISMISS_MS = INFO_START_MS + INFO_LINES.length * INFO_LINE_MS + 2200;

export default function WelcomeReveal({ onDone }: Props) {
  const [visibleBoot, setVisibleBoot] = useState(0);
  const [infoLines, setInfoLines] = useState(0);
  const dismissed = useRef(false);

  const finish = () => {
    if (dismissed.current) return;
    dismissed.current = true;
    onDone();
  };

  useEffect(() => {
    const timers: ReturnType<typeof setTimeout>[] = [];
    BOOT_LINES.forEach((_, i) => {
      timers.push(setTimeout(() => setVisibleBoot(i + 1), i * LINE_DELAY_MS));
    });
    INFO_LINES.forEach((_, i) => {
      timers.push(
        setTimeout(() => setInfoLines(i + 1), INFO_START_MS + i * INFO_LINE_MS),
      );
    });
    timers.push(setTimeout(finish, AUTO_DISMISS_MS));
    return () => timers.forEach(clearTimeout);

  }, []);

  useEffect(() => {
    const onKey = () => finish();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);

  }, []);

  return (
    <div
      onClick={finish}
      className="fixed inset-0 z-50 flex cursor-pointer flex-col items-center justify-center gap-6 overflow-hidden bg-ground px-4"
    >
      <div className="font-mono text-[11px] uppercase tracking-[0.18em] text-eyeshine-dim h-14">
        {BOOT_LINES.slice(0, visibleBoot).map((line, i) => (
          <div key={i} className="leading-6">
            {line}
          </div>
        ))}
      </div>

      <div className="flex flex-col gap-1.5 font-mono text-[11px]">
        {INFO_LINES.slice(0, infoLines).map((line, i) => (
          <div key={i}>
            <span className="text-eyeshine">{line.k}</span>
            <span className="text-muted">: </span>
            <span className="text-ash">{line.v}</span>
          </div>
        ))}
        {infoLines >= INFO_LINES.length && (
          <div className="mt-1.5 flex gap-1">
            {SWATCHES.map((c, i) => (
              <span
                key={i}
                className="h-3 w-3"
                style={{ backgroundColor: c }}
              />
            ))}
          </div>
        )}
      </div>

      <p className="font-mono text-[9px] uppercase tracking-[0.3em] text-muted">
        click to continue
      </p>
    </div>
  );
}
