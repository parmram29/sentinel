/**
 * ===========================================================================
 *  3.7  CIRCUIT BREAKER - stop hammering something that is already down
 * ===========================================================================
 *
 *  THE PROBLEM IT SOLVES
 *    When the AI provider goes down, every audit request waits for a 30-second
 *    timeout before failing. A hundred users retrying produces a hundred
 *    connections all sitting there, and the server falls over from the
 *    load of failing.
 *
 *  HOW IT WORKS - three states, like an electrical breaker
 *    CLOSED     Normal. Requests flow through.
 *    OPEN       Three failures in a row. Refuse INSTANTLY for 30 seconds -
 *               no waiting, no connections held.
 *    HALF_OPEN  30 seconds later, let ONE request through as a test. If it
 *               succeeds, close the breaker. If not, open it again.
 *
 *    The half-open state is what makes it self-healing: recovery needs no
 *    human and costs exactly one request to detect.
 *
 *  EDIT THIS FILE WHEN
 *    - CB_THRESHOLD or CB_RESET_MS need tuning
 */

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

const circuit = {
  failures: 0,
  lastFailure: 0,
  state: "CLOSED" as CircuitState,
};

export const CB_THRESHOLD = 3;
export const CB_RESET_MS = 30_000;

/** May this request proceed? */
export function circuitAllow(): boolean {
  if (circuit.state === "CLOSED" || circuit.state === "HALF_OPEN") return true;
  if (Date.now() - circuit.lastFailure > CB_RESET_MS) {
    circuit.state = "HALF_OPEN";
    return true;
  }
  return false;
}

export function circuitSuccess() {
  circuit.failures = 0;
  circuit.state = "CLOSED";
}

export function circuitFailure() {
  circuit.failures++;
  circuit.lastFailure = Date.now();
  if (circuit.failures >= CB_THRESHOLD) {
    circuit.state = "OPEN";
    console.error(
      "[Sentinel] Circuit OPEN - AI provider degraded. Auto-recovery in 30s.",
    );
  }
}

export const circuitState = () => circuit.state;
