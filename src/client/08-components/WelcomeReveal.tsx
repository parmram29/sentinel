
import { useEffect, useRef, useState } from "react";
import jaguarSrc from "../09-brand/assets/jaguar-reveal.png";

interface Props {
  onDone: () => void;
}

const BOOT_LINES = [
  "> operator session established",
  "> decoding optical uplink",
  "> motion in the canopy - kanaima",
];

const LINE_DELAY_MS = 340;
const DECODE_START_MS = BOOT_LINES.length * LINE_DELAY_MS + 250;
const DECODE_MS = 1900;
const PAN_MS = 3200;
const AUTO_DISMISS_MS = DECODE_START_MS + DECODE_MS + PAN_MS + 900;

// The real reference photo, downsampled to 120px wide and rendered back out
// with image-rendering: pixelated - the same technique chafa/jp2a use in a
// real terminal (sample the photo down, then let nearest-neighbor upscaling
// produce the blocky mosaic), just as real pixels instead of monospace glyphs.
// See src/client/09-brand/assets/jaguar-reveal.png.
type Stage = "boot" | "decode" | "pan" | "done";

export default function WelcomeReveal({ onDone }: Props) {
  const [visibleLines, setVisibleLines] = useState(0);
  const [stage, setStage] = useState<Stage>("boot");
  const dismissed = useRef(false);

  const finish = () => {
    if (dismissed.current) return;
    dismissed.current = true;
    onDone();
  };

  useEffect(() => {
    const timers: ReturnType<typeof setTimeout>[] = [];
    BOOT_LINES.forEach((_, i) => {
      timers.push(setTimeout(() => setVisibleLines(i + 1), i * LINE_DELAY_MS));
    });
    timers.push(setTimeout(() => setStage("decode"), DECODE_START_MS));
    timers.push(setTimeout(() => setStage("pan"), DECODE_START_MS + DECODE_MS));
    timers.push(setTimeout(() => setStage("done"), DECODE_START_MS + DECODE_MS + PAN_MS));
    timers.push(setTimeout(finish, AUTO_DISMISS_MS));
    return () => timers.forEach(clearTimeout);

  }, []);

  useEffect(() => {
    const onKey = () => finish();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);

  }, []);

  const decoded = stage === "decode" || stage === "pan" || stage === "done";
  const panning = stage === "pan" || stage === "done";

  return (
    <div
      onClick={finish}
      className="fixed inset-0 z-50 flex cursor-pointer flex-col items-center justify-center gap-5 overflow-hidden bg-ground"
    >
      <div className="font-mono text-[11px] uppercase tracking-[0.18em] text-eyeshine-dim h-16">
        {BOOT_LINES.slice(0, visibleLines).map((line, i) => (
          <div key={i} className="leading-6">
            {line}
          </div>
        ))}
      </div>

      <div
        className="relative w-[min(90vw,520px)] overflow-hidden border border-line bg-black"
        style={{
          aspectRatio: "120 / 93",
          opacity: stage === "done" ? 0 : 1,
          transition: "opacity 600ms ease",
        }}
      >
        <img
          src={jaguarSrc}
          alt=""
          aria-hidden
          className="absolute inset-0 h-full w-full select-none"
          style={{
            imageRendering: "pixelated",
            clipPath: decoded ? "inset(0 0 0% 0)" : "inset(0 0 100% 0)",
            transition: `clip-path ${DECODE_MS}ms steps(24, end)`,
            transform: panning ? "scale(1.1) translate(-2%, -1%)" : "scale(1)",
            transitionProperty: "clip-path, transform",
            transitionDuration: `${DECODE_MS}ms, ${PAN_MS}ms`,
            transitionTimingFunction: `steps(24, end), ease-in-out`,
          }}
        />

        {}
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0"
          style={{
            backgroundImage:
              "repeating-linear-gradient(0deg, rgba(0,0,0,0.22) 0px, rgba(0,0,0,0.22) 1px, transparent 1px, transparent 3px)",
          }}
        />

        <div className="absolute bottom-1 right-1.5 font-mono text-[8px] uppercase tracking-[0.1em] text-eyeshine-dim/80">
          {decoded ? "uplink stable" : "decoding..."}
        </div>
      </div>

      <p className="font-mono text-[9px] uppercase tracking-[0.3em] text-muted">
        click to continue
      </p>
    </div>
  );
}
