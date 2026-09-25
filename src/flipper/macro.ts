import type { InputKeyName } from "./rpc";

export interface Macro {
  name: string;
  steps: InputKeyName[];
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Replays a recorded button sequence with a real delay between presses - the
// device needs time to render each menu transition before the next press
// means what the operator saw when they recorded it.
export async function runMacro(
  steps: InputKeyName[],
  tap: (key: InputKeyName) => Promise<void>,
  delayMs = 150,
): Promise<void> {
  for (let i = 0; i < steps.length; i++) {
    await tap(steps[i]);
    // No delay after the last press - nothing follows it to wait for.
    if (delayMs > 0 && i < steps.length - 1) await sleep(delayMs);
  }
}

const STORAGE_KEY = "sentinel.flipper.macros";

// Recorded macros are device-menu navigation only (which button, in what
// order) - never a secret, never sensitive, so localStorage is a reasonable
// place for them: per-browser convenience, not state Sentinel needs to read
// back or share between operators.
export function loadMacros(): Macro[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (m): m is Macro =>
        typeof m === "object" &&
        m !== null &&
        typeof (m as Macro).name === "string" &&
        Array.isArray((m as Macro).steps),
    );
  } catch {
    return [];
  }
}

export function saveMacros(macros: Macro[]): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(macros));
  } catch {

  }
}
