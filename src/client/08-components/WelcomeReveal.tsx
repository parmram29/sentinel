
import { useEffect, useRef, useState } from "react";

interface Props {
  onDone: () => void;
}

// A neofetch-style ASCII-art logo (single color, density-ramp characters,
// not a photo trace) paired with a system-info panel and a color swatch
// row - the actual format referenced, not smooth line art and not a full
// color photo mosaic. Rasterised from a simple vector face, the same way
// distro logos like Arch's "A" are built: a bold flat shape reduced to
// " .,:;+*oOX@#" density characters.
const LOGO = [
  "                                                          ",
  "                                                          ",
  "                 ,X;                  ;O,                 ",
  "                  o#X+              ;X#o                  ",
  "                  ,###@+.        .+@###,                  ",
  "                   o####@*.    .*@####O                   ",
  "                   ,######@XXXX@######,                   ",
  "                    X################X                    ",
  "                  .O##################O.                  ",
  "                 :@####################@:                 ",
  "                +@######################@+                ",
  "              .O##########################O.              ",
  "             ,X#@X*;:*@############@o+,;O##@,             ",
  "             O@:       ;@########o.      ,o#O             ",
  "             X@,      ;X#########X       ,+@X             ",
  "             @#@X++OOX############@XXOO++X##@             ",
  "            .#@############@@@@############@#.            ",
  "            .Xo***@########@;;@########@***oX.            ",
  "              o##@##########oo##########@##o              ",
  "               +@#####@OooooooooooO@#####@+               ",
  "                ,@####@@##########@@####@,                ",
  "                 .O####################O.                 ",
  "                   .;O@############@O;.                   ",
  "                       :o@######@o:                       ",
  "                          .:++:.                          ",
  "                                                          ",
  "                                                          ",
  "                                                          ",
];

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
const LOGO_START_MS = BOOT_LINES.length * LINE_DELAY_MS + 200;
const LOGO_ROW_MS = 22;
const INFO_LINE_MS = 130;
const AUTO_DISMISS_MS = LOGO_START_MS + LOGO.length * LOGO_ROW_MS + 2600;

export default function WelcomeReveal({ onDone }: Props) {
  const [visibleBoot, setVisibleBoot] = useState(0);
  const [logoRows, setLogoRows] = useState(0);
  const [infoLines, setInfoLines] = useState(0);
  const [alive, setAlive] = useState(false);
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
    LOGO.forEach((_, i) => {
      timers.push(
        setTimeout(() => setLogoRows(i + 1), LOGO_START_MS + i * LOGO_ROW_MS),
      );
    });
    INFO_LINES.forEach((_, i) => {
      timers.push(
        setTimeout(
          () => setInfoLines(i + 1),
          LOGO_START_MS + 300 + i * INFO_LINE_MS,
        ),
      );
    });
    timers.push(
      setTimeout(
        () => setAlive(true),
        LOGO_START_MS + LOGO.length * LOGO_ROW_MS + 200,
      ),
    );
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

      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:gap-8">
        <pre
          className="select-none whitespace-pre font-mono text-[7px] leading-[7px] text-eyeshine sm:text-[9px] sm:leading-[9px]"
          style={{
            textShadow: alive
              ? "0 0 4px rgba(232,163,61,0.55)"
              : "0 0 0 rgba(232,163,61,0)",
            transition: "text-shadow 1800ms ease-in-out",
            animation: alive ? "kanaima-breathe 2600ms ease-in-out infinite" : "none",
          }}
        >
          {LOGO.slice(0, logoRows).join("\n")}
        </pre>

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
      </div>

      <p className="font-mono text-[9px] uppercase tracking-[0.3em] text-muted">
        click to continue
      </p>

      <style>{`
        @keyframes kanaima-breathe {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.82; }
        }
      `}</style>
    </div>
  );
}
