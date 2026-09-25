

export const GRAVITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export type Gravity = (typeof GRAVITIES)[number];


export function gravityOrder(severity: string): number {
  const i = GRAVITIES.indexOf(severity?.toUpperCase() as Gravity);
  
  
  return i === -1 ? 4 : i;
}

export function normaliseGravity(severity: string): Gravity {
  const upper = severity?.toUpperCase();
  return (GRAVITIES as readonly string[]).includes(upper)
    ? (upper as Gravity)
    : "INFO";
}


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


export function byGravity<T extends { severity: string }>(items: T[]): T[] {
  return [...items].sort(
    (a, b) => gravityOrder(a.severity) - gravityOrder(b.severity),
  );
}


export function gravityCounts(items: Array<{ severity: string }>) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const i of items) counts[normaliseGravity(i.severity)]++;
  return counts;
}
