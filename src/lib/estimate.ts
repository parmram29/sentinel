


export const CHARS_PER_TOKEN = 3.5;

export interface ModelRate {
  
  input: number;
  
  output: number;
}

export function estimateInputTokens(chars: number): number {
  return Math.ceil(chars / CHARS_PER_TOKEN);
}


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


export function formatUsd(n: number): string {
  if (n === 0) return "$0.00";
  if (n < 0.01) return `$${n.toFixed(4)}`;
  if (n < 1) return `$${n.toFixed(3)}`;
  return `$${n.toFixed(2)}`;
}
