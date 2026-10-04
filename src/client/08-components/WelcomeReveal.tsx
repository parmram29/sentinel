
import { useEffect, useRef, useState } from "react";

interface Props {
  onDone: () => void;
}

const BOOT_LINES = [
  "> operator session established",
  "> decoding optical uplink",
  "> motion in the canopy - kanaima",
];

const LINE_DELAY_MS = 340;
const ROW_DELAY_MS = 26;
const BUILD_START_MS = BOOT_LINES.length * LINE_DELAY_MS + 250;
const WALK_FRAME_MS = 220;

// Two walk-cycle frames of a jaguar silhouette, rasterised from a hand-drawn
// vector shape (not traced from a photo) down to block characters - the same
// "image decoding in a terminal" look as ASCII-art tools like jp2a or chafa,
// rather than smooth SVG line art. "E" marks the eye and is swapped for a
// glowing amber span at render time; every other character renders flat.
const FRAME_A = [
  "       ▒▒                                                                           ",
  "     ░▓▓░                                                                           ",
  "      ▓█░                                                        ▒░  ░▒             ",
  "      ▒█▓                                                       ░█▓░░▓█░            ",
  "       ▓█▓░                                                ░░░ ░▓██████▓▒           ",
  "        ░▓█▒                                            ▒▓███████████████▒          ",
  "          ▒▓▓▒░          ░░▒▒▒▓▓▓▓▓██████████▓▓▓▓▓▒▒▒░░▓███████████████E██▒         ",
  "            ▒▓▓█▓▒▒░░▒▓████████████████████████████████████████████▓▓▓▓▒▒▒          ",
  "                ░░▒███████████████████████████████████████████████▓                 ",
  "                   ░▓▓███████████████████████████████████████████▓                  ",
  "                       ▓▓▒▓▓▓███████████████████████▓▓▒▒░▒▓█▓▓▓▒░                   ",
  "                      ░█░     ░█▒░░░░░░░░░░░░░░░  ▒█░      ▓▒                       ",
  "                      ▓▓       ▓▓                 ▓▓       ▒▓                       ",
  "                      █▒       ░█░               ░█▒        ▓▒                      ",
  "                     ▒▓         ▓▓               ▒█         ▒▓                      ",
  "                     ░░         ░▒               ▒▒          ▒                      ",
];

const FRAME_B = [
  "       ▒▒                                                                           ",
  "     ░▓▓░                                                                           ",
  "      ▓█░                                                        ▒░  ░▒             ",
  "      ▒█▓                                                       ░█▓░░▓█░            ",
  "       ▓█▓░                                                ░░░ ░▓██████▓▒           ",
  "        ░▓█▒                                            ▒▓███████████████▒          ",
  "          ▒▓▓▒░          ░░▒▒▒▓▓▓▓▓██████████▓▓▓▓▓▒▒▒░░▓███████████████E██▒         ",
  "            ▒▓▓█▓▒▒░░▒▓████████████████████████████████████████████▓▓▓▓▒▒▒          ",
  "                ░░▒███████████████████████████████████████████████▓                 ",
  "                   ░▓▓███████████████████████████████████████████▓                  ",
  "                       ▒█▓▓▓▓████████████████████████▓▒▒░▒█▓▓▓▓▒░                   ",
  "                        ▓▓   ▓▓░░░░░░░░░░░░░░░░░    ▓▓   ▓▒                         ",
  "                        ░█░ ░█▒                     ░█▒ ▒▓                          ",
  "                         ▓▓ ▒▓                       ▓▓ ▓▒                          ",
  "                         ▒▓░▓▒                       ▒█▒█                           ",
  "                          ▒░▒░                        ▒▒░                           ",
];

const FOREST =
  "  /\\    /\\      /\\        /\\      /\\    /\\      /\\        /\\      /\\    /\\  ";

type Stage = "boot" | "build" | "walk" | "done";

function renderRow(row: string, key: number) {
  const parts = row.split("E");
  if (parts.length === 1) {
    return <div key={key}>{row}</div>;
  }
  return (
    <div key={key}>
      {parts.map((part, i) => (
        <span key={i}>
          {part}
          {i < parts.length - 1 && (
            <span
              className="text-eyeshine"
              style={{ textShadow: "0 0 6px #FFC24D, 0 0 12px #FFC24D" }}
            >
              @
            </span>
          )}
        </span>
      ))}
    </div>
  );
}

export default function WelcomeReveal({ onDone }: Props) {
  const [visibleLines, setVisibleLines] = useState(0);
  const [stage, setStage] = useState<Stage>("boot");
  const [visibleRows, setVisibleRows] = useState(0);
  const [frame, setFrame] = useState<typeof FRAME_A>(FRAME_A);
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
    timers.push(setTimeout(() => setStage("build"), BUILD_START_MS));
    return () => timers.forEach(clearTimeout);
  }, []);

  useEffect(() => {
    if (stage !== "build") return;
    const timers: ReturnType<typeof setTimeout>[] = [];
    FRAME_A.forEach((_, i) => {
      timers.push(setTimeout(() => setVisibleRows(i + 1), i * ROW_DELAY_MS));
    });
    timers.push(
      setTimeout(() => setStage("walk"), FRAME_A.length * ROW_DELAY_MS + 500),
    );
    return () => timers.forEach(clearTimeout);
  }, [stage]);

  useEffect(() => {
    if (stage !== "walk") return;
    const step = setInterval(() => {
      setFrame((f) => (f === FRAME_A ? FRAME_B : FRAME_A));
    }, WALK_FRAME_MS);
    const done = setTimeout(() => setStage("done"), 3400);
    const dismiss = setTimeout(finish, 4600);
    return () => {
      clearInterval(step);
      clearTimeout(done);
      clearTimeout(dismiss);
    };

  }, [stage]);

  useEffect(() => {
    const onKey = () => finish();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);

  }, []);

  const rows = stage === "build" ? FRAME_A.slice(0, visibleRows) : frame;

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

      <div className="relative w-full max-w-[90vw] overflow-hidden">
        <div
          aria-hidden
          className="select-none whitespace-pre font-mono text-[9px] leading-[9px] text-line-soft opacity-60"
          style={{
            opacity: stage === "boot" ? 0 : 0.5,
            transition: "opacity 600ms ease",
          }}
        >
          {FOREST}
          {FOREST}
        </div>

        <pre
          className="select-none whitespace-pre font-mono text-[7px] leading-[7px] text-eyeshine-dim sm:text-[9px] sm:leading-[9px]"
          style={{
            transform:
              stage === "walk" || stage === "done"
                ? "translateX(38vw)"
                : "translateX(0)",
            transition:
              stage === "walk"
                ? "transform 3400ms linear"
                : stage === "done"
                  ? "opacity 600ms ease"
                  : "none",
            opacity: stage === "done" ? 0 : 1,
            marginTop: "-9px",
          }}
        >
          {rows.map((row, i) => renderRow(row, i))}
        </pre>
      </div>

      <p className="font-mono text-[9px] uppercase tracking-[0.3em] text-muted">
        click to continue
      </p>
    </div>
  );
}
