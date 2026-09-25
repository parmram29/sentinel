
import { envList, envNum, hasAnthropicKey, hasQwenKey, providerFor } from "../01-config/env.js";
import { OPERATOR_MODEL, withRegion } from "../01-config/models.js";













export const MODEL_LADDER = envList("MODEL_LADDER", "qwen-plus")
  
  .map(withRegion)
  
  .filter((m) => (providerFor(m) === "qwen" ? hasQwenKey() : hasAnthropicKey()));

export const LADDER_BASE_CHARS = envNum("LADDER_BASE_CHARS", 2000);





export function selectModel(chars: number): string {
  if (MODEL_LADDER.length === 0) return OPERATOR_MODEL;

  const step = Math.floor(
    Math.log10(Math.max(chars, 1) / Math.max(LADDER_BASE_CHARS, 1)),
  );
  const index = Math.min(Math.max(step, 0), MODEL_LADDER.length - 1);
  return MODEL_LADDER[index];
}


export function ladderTiers(): { model: string; fromChars: number }[] {
  return MODEL_LADDER.map((model, i) => ({
    model,
    fromChars: i === 0 ? 0 : LADDER_BASE_CHARS * Math.pow(10, i),
  }));
}
