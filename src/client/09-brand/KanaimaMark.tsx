/**
 * ===========================================================================
 *  C9.1  THE MARK - a black jaguar in a shield
 * ===========================================================================
 *
 *  WHAT IT IS
 *    Sentinel is the platform. Kanaima is the intelligence inside it - named
 *    for the shape-shifting hunter of Guyanese Amerindian tradition, which
 *    takes the form of a jaguar.
 *
 *  THE ONE IDEA IN THE DRAWING
 *    The head is not drawn. It EMERGES. Light falls from above, the brow
 *    catches it, the jaw falls away to pure black, and there is no outline
 *    anywhere. The eyes are the only real light source.
 *
 *    Three earlier versions got this wrong and each was rendered and looked
 *    at before being thrown away:
 *      1. A rim-lit outline read as a DRAWING of a cat, not a cat in a dark
 *         room - the edge was doing work the darkness should do.
 *      2. A broad radial glow read as fog: a soft blob with no form in it,
 *         because a radial glow has no direction and a head is only legible
 *         when light has one.
 *      3. A directional falloff over a tighter radial is what works.
 *
 *  WHY EVERY GRADIENT ID IS SUFFIXED
 *    SVG ids are GLOBAL to the document, not scoped to their svg element. Two
 *    marks on one page sharing an id means the second silently steals the
 *    first's gradient, and the bug looks like a rendering glitch rather than
 *    a naming collision. The size makes each instance's ids unique.
 *
 *  EDIT THIS FILE WHEN
 *    - the mark changes (it is drawn once, here, and used everywhere)
 */

interface Props {
  size?: number;
  /** Shield border weight. Thicker at small sizes or it vanishes. */
  ring?: number;
  className?: string;
}

export default function KanaimaMark({ size = 32, ring, className }: Props) {
  // Hairlines disappear as the mark shrinks, so the ring gets heavier.
  const stroke = ring ?? (size <= 20 ? 9 : size <= 36 ? 6 : size <= 80 ? 4 : 2.5);
  const blur = size <= 20 ? 2 : size <= 48 ? 2.2 : 2.7;
  const uid = `k${size}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 120 120"
      fill="none"
      className={className}
      role="img"
      aria-label="Kanaima"
    >
      <defs>
        <filter id={`bloom-${uid}`} x="-200%" y="-200%" width="500%" height="500%">
          <feGaussianBlur stdDeviation={blur} result="b" />
          <feMerge>
            <feMergeNode in="b" />
            <feMergeNode in="b" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <radialGradient id={`emerge-${uid}`} cx="0.5" cy="0.42" r="0.52">
          <stop offset="0" stopColor="#232323" />
          <stop offset="0.3" stopColor="#161616" />
          <stop offset="0.6" stopColor="#0A0A0A" />
          <stop offset="0.85" stopColor="#030303" />
          <stop offset="1" stopColor="#000000" />
        </radialGradient>
        <linearGradient
          id={`fall-${uid}`}
          x1="60" y1="34" x2="60" y2="111"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0" stopColor="#000000" stopOpacity="0" />
          <stop offset="0.55" stopColor="#000000" stopOpacity="0.35" />
          <stop offset="1" stopColor="#000000" stopOpacity="0.92" />
        </linearGradient>
        <radialGradient id={`spill-${uid}`} cx="0.5" cy="0.5" r="0.5">
          <stop offset="0" stopColor="#FFC24D" stopOpacity="0.09" />
          <stop offset="1" stopColor="#FFC24D" stopOpacity="0" />
        </radialGradient>
      </defs>

      <path
        d="M60 5 L107 19 V60 C107 87 87 106 60 115 C33 106 13 87 13 60 V19 Z"
        fill="#000000"
        stroke="#E8A33D"
        strokeWidth={stroke}
      />

      <path
        d={HEAD}
        fill={`url(#emerge-${uid})`}
      />
      <path d={HEAD} fill={`url(#fall-${uid})`} />
      <ellipse cx="60" cy="70" rx="24" ry="13" fill={`url(#spill-${uid})`} />

      <g filter={`url(#bloom-${uid})`}>
        <path d="M31 64 C37 57 47 57 53 64 C47 70 37 70 31 64 Z" fill="#FFC24D" />
        <path d="M67 64 C73 57 83 57 89 64 C83 70 73 70 67 64 Z" fill="#FFC24D" />
      </g>
      <ellipse cx="42" cy="64" rx="2" ry="4.4" fill="#000000" />
      <ellipse cx="78" cy="64" rx="2" ry="4.4" fill="#000000" />
    </svg>
  );
}

/**
 * The skull.
 *
 * Broader than it is tall, with small ROUNDED ears set wide and low. Two
 * earlier drafts had tall pointed ears and a narrow face, and both read as a
 * house cat - with no interior detail, the proportions ARE the species.
 */
const HEAD =
  "M60 38 C72 38 82 41 88 46 C90 40 94 35 99 36 C104 38 104 47 100 53 " +
  "C104 61 105 70 102 78 C98 90 89 100 78 105 C72 107 66 108 60 108 " +
  "C54 108 48 107 42 105 C31 100 22 90 18 78 C15 70 16 61 20 53 " +
  "C16 47 16 38 21 36 C26 35 30 40 32 46 C38 41 48 38 60 38 Z";

/** The mark plus the name, as used in the header and on the sign-in screen. */
export function KanaimaLockup({ size = 26 }: { size?: number }) {
  return (
    <div className="flex items-center gap-2.5">
      <KanaimaMark size={size} />
      <div className="flex items-baseline gap-2">
        <span className="font-display uppercase leading-none tracking-[-0.01em] text-[17px]">
          Kanaima
        </span>
        <span className="font-mono text-[8.5px] uppercase tracking-[0.28em] text-muted">
          Sentinel
        </span>
      </div>
    </div>
  );
}
