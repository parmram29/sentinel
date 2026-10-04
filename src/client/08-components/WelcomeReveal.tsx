
import { useEffect, useRef, useState } from "react";

interface Props {
  onDone: () => void;
}

const BOOT_LINES = [
  "> operator session established",
  "> compiling threat model",
  "> kanaima awakens",
];

const LINE_DELAY_MS = 340;
const DRAW_START_DELAY_MS = BOOT_LINES.length * LINE_DELAY_MS + 200;
const AUTO_DISMISS_MS = DRAW_START_DELAY_MS + 2400;

// A running cheetah, drawn as line art rather than attempting photorealism -
// the same level of abstraction KanaimaMark already uses for its own mark.
// Coordinates are hand-placed, not traced from a reference image.
const BODY =
  "M18 64 C34 50 58 46 76 52 C92 57 100 56 110 48 " +
  "C104 58 94 64 84 66 C92 70 98 78 100 88 " +
  "C92 82 84 76 74 74 C64 80 52 82 42 80 " +
  "C48 74 52 68 50 62 C40 58 28 60 18 64 Z";
const TAIL =
  "M100 88 C112 92 122 86 128 74 C124 84 116 92 106 94";
const EAR_L = "M34 50 L30 38 L42 48 Z";
const EAR_R = "M50 46 L50 34 L58 44 Z";
const LEG_FRONT_1 = "M36 76 L30 96";
const LEG_FRONT_2 = "M48 80 L46 100";
const LEG_BACK_1 = "M80 68 L88 90";
const LEG_BACK_2 = "M92 70 L102 92";

const SPOTS = [
  [44, 58], [54, 56], [64, 58], [72, 62], [80, 60],
  [50, 68], [60, 70], [68, 70], [36, 68], [106, 80], [116, 82],
];

const TREES = [
  "M4 120 L14 120 L9 96 Z",
  "M26 120 L40 120 L33 86 Z",
  "M140 120 L152 120 L146 92 Z",
  "M160 120 L172 120 L166 84 Z",
  "M180 120 L188 120 L184 102 Z",
];

export default function WelcomeReveal({ onDone }: Props) {
  const [visibleLines, setVisibleLines] = useState(0);
  const [drawing, setDrawing] = useState(false);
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
    timers.push(setTimeout(() => setDrawing(true), DRAW_START_DELAY_MS));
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
      className="fixed inset-0 z-50 flex cursor-pointer flex-col items-center justify-center gap-6 bg-ground"
    >
      <div className="font-mono text-[11px] uppercase tracking-[0.18em] text-eyeshine-dim h-16">
        {BOOT_LINES.slice(0, visibleLines).map((line, i) => (
          <div key={i} className="leading-6">
            {line}
          </div>
        ))}
      </div>

      <svg
        width={280}
        height={168}
        viewBox="0 0 192 120"
        fill="none"
        className="max-w-[90vw]"
      >
        <defs>
          <filter id="welcome-bloom" x="-200%" y="-200%" width="500%" height="500%">
            <feGaussianBlur stdDeviation="1.6" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <linearGradient id="welcome-ground" x1="0" y1="100" x2="0" y2="120" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#E8A33D" stopOpacity="0" />
            <stop offset="1" stopColor="#E8A33D" stopOpacity="0.15" />
          </linearGradient>
        </defs>

        {}
        <rect x="0" y="100" width="192" height="20" fill="url(#welcome-ground)" />
        {TREES.map((d, i) => (
          <path
            key={i}
            d={d}
            fill="#161616"
            stroke="#2a2a2a"
            strokeWidth="1"
            style={{
              opacity: drawing ? 1 : 0,
              transition: `opacity 500ms ease ${i * 80}ms`,
            }}
          />
        ))}

        {}
        {[BODY, TAIL, EAR_L, EAR_R, LEG_FRONT_1, LEG_FRONT_2, LEG_BACK_1, LEG_BACK_2].map(
          (d, i) => (
            <path
              key={i}
              d={d}
              fill="none"
              stroke="#E8A33D"
              strokeWidth={i === 0 ? 2.4 : 1.6}
              strokeLinecap="round"
              strokeLinejoin="round"
              pathLength={1}
              style={{
                strokeDasharray: 1,
                strokeDashoffset: drawing ? 0 : 1,
                transition: `stroke-dashoffset 900ms ease ${i * 90}ms`,
              }}
            />
          ),
        )}

        {}
        {SPOTS.map(([cx, cy], i) => (
          <circle
            key={i}
            cx={cx}
            cy={cy}
            r="1.6"
            fill="#161616"
            style={{
              opacity: drawing ? 1 : 0,
              transition: `opacity 300ms ease ${900 + i * 40}ms`,
            }}
          />
        ))}

        {}
        <g filter="url(#welcome-bloom)">
          <circle
            cx="38"
            cy="52"
            r="1.4"
            fill="#FFC24D"
            style={{
              opacity: drawing ? 1 : 0,
              transition: `opacity 400ms ease 1500ms`,
            }}
          />
        </g>
      </svg>

      <p className="font-mono text-[9px] uppercase tracking-[0.3em] text-muted">
        click to continue
      </p>
    </div>
  );
}
