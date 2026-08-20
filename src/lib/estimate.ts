/**
 * Token and cost estimation, shared by the server (which prices real usage and
 * enforces budgets) and the UI (which previews cost before spending anything).
 *
 * Both sides importing the same module is the point: an estimate the user acts
 * on and a limit the server enforces must not drift apart. The server still
 * charges budgets from the token counts the provider reports — these functions
 * are for deciding *before* a call, never for accounting after one.
 */

/**
 * Rough characters-per-token ratio. Real tokenizers vary by model and content
 * (code tokenizes denser than prose), so this is deliberately conservative —
 * an estimate that runs slightly high protects the budget, one that runs low
 * would let a batch overshoot.
 */
export const CHARS_PER_TOKEN = 3.5;

export interface ModelRate {
  /** USD per million input tokens. */
  input: number;
  /** USD per million output tokens. */
  output: number;
}

export function estimateInputTokens(chars: number): number {
  return Math.ceil(chars / CHARS_PER_TOKEN);
}

/**
 * Worst-case cost of auditing `chars` of input: the whole payload in, plus a
 * full-length report out. Worst case rather than typical, because it decides
 * whether a request is affordable — being wrong low means blowing the cap.
 */
export function estimateCost(
  chars: number,
  maxOutputTokens: number,
  rate: ModelRate,
): number {
  return (
    (estimateInputTokens(chars) / 1_000_000) * rate.input +
    (maxOutputTokens / 1_000_000) * rate.output
  );
}

/** Cost of usage that already happened, from provider-reported token counts. */
export function actualCost(
  inputTokens: number,
  outputTokens: number,
  rate: ModelRate,
): number {
  return (
    (inputTokens / 1_000_000) * rate.input +
    (outputTokens / 1_000_000) * rate.output
  );
}

export function formatTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

/**
 * Costs here are frequently below a cent, where "$0.00" reads as free and
 * invites running a batch that is not. Small amounts keep enough precision to
 * stay honest.
 */
export function formatUsd(n: number): string {
  if (n === 0) return "$0.00";
  if (n < 0.01) return `$${n.toFixed(4)}`;
  if (n < 1) return `$${n.toFixed(3)}`;
  return `$${n.toFixed(2)}`;
}
