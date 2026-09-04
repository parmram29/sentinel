/**
 * ===========================================================================
 *  GRAVITY - severity, and the ordering a security tool cannot get wrong
 * ===========================================================================
 *
 *  THE BUG THIS FILE EXISTS TO PREVENT
 *    Sort findings by the severity WORD and the result is alphabetical:
 *
 *        CRITICAL, HIGH, INFO, LOW, MEDIUM
 *
 *    INFO above MEDIUM. LOW above MEDIUM. The most dangerous findings buried
 *    under harmless ones, silently, because the sort did not fail - it did
 *    exactly what it was asked, having been asked the wrong question.
 *
 *    The database already solved this: weakness.gravity_order stores 0 for
 *    CRITICAL through 4 for INFO, with a CHECK constraint keeping the number
 *    and the word from disagreeing. This is the same mapping on the client,
 *    so both halves of the system rank things identically.
 *
 *  WHY THE COLOURS LIVE HERE TOO
 *    A severity's colour is part of what a severity IS. Scattering the
 *    mapping across components is how CRITICAL ends up amber on one screen
 *    and red on another, and nobody notices until a demo.
 */

export const GRAVITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export type Gravity = (typeof GRAVITIES)[number];

/** 0 is worst. Matches weakness.gravity_order exactly. */
export function gravityOrder(severity: string): number {
  const i = GRAVITIES.indexOf(severity?.toUpperCase() as Gravity);
  // Unknown maps to INFO, never to 0. Guessing high would let a malformed
  // model response push itself to the top of every report.
  return i === -1 ? 4 : i;
}

export function normaliseGravity(severity: string): Gravity {
  const upper = severity?.toUpperCase();
  return (GRAVITIES as readonly string[]).includes(upper)
    ? (upper as Gravity)
    : "INFO";
}

/** Tailwind classes per severity, defined once. */
export const GRAVITY_STYLE: Record<
  Gravity,
  { text: string; border: string; bg: string; dot: string }
> = {
  CRITICAL: {
    text: "text-[var(--color-gravity-0)]",
    border: "border-[var(--color-gravity-0)]",
    bg: "bg-[var(--color-gravity-0-bg)]",
    dot: "bg-[var(--color-gravity-0)]",
  },
  HIGH: {
    text: "text-[var(--color-gravity-1)]",
    border: "border-[var(--color-gravity-1)]",
    bg: "bg-[var(--color-gravity-1-bg)]",
    dot: "bg-[var(--color-gravity-1)]",
  },
  MEDIUM: {
    text: "text-[var(--color-gravity-2)]",
    border: "border-[var(--color-gravity-2)]",
    bg: "bg-transparent",
    dot: "bg-[var(--color-gravity-2)]",
  },
  LOW: {
    text: "text-[var(--color-gravity-3)]",
    border: "border-[var(--color-gravity-3)]",
    bg: "bg-transparent",
    dot: "bg-[var(--color-gravity-3)]",
  },
  INFO: {
    text: "text-[var(--color-gravity-4)]",
    border: "border-[var(--color-gravity-4)]",
    bg: "bg-transparent",
    dot: "bg-[var(--color-gravity-4)]",
  },
};

/**
 * Findings, worst first by the severity WORD.
 *
 * SUPERSEDED BY byRisk() IN src/lib/risk.ts, AND KEPT DELIBERATELY.
 *   The report panel ranked this way until phase 10. It cannot answer "which
 *   of these four CRITICALs first", and it treats a mechanically verified
 *   credential and a language model's opinion as equal when both carry the
 *   same label.
 *
 *   It stays exported so a test can rank the same findings both ways and show
 *   the orders differ. A claim that one ranking beats another is worth more
 *   when the loser is present and losing - the same reason allocateGreedy()
 *   is still in the codebase.
 *
 * Stable: equal severities keep their given order.
 */
export function byGravity<T extends { severity: string }>(items: T[]): T[] {
  return [...items].sort(
    (a, b) => gravityOrder(a.severity) - gravityOrder(b.severity),
  );
}

/** How many of each, for a proportional bar. */
export function gravityCounts(items: Array<{ severity: string }>) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const i of items) counts[normaliseGravity(i.severity)]++;
  return counts;
}
