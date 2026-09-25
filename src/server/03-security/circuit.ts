

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

const circuit = {
  failures: 0,
  lastFailure: 0,
  state: "CLOSED" as CircuitState,
};

export const CB_THRESHOLD = 3;
export const CB_RESET_MS = 30_000;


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
