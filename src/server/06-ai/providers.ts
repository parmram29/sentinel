
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { hasAnthropicKey, hasQwenKey } from "../01-config/env.js";
import { qwenBaseUrl } from "../01-config/models.js";


let anthropic: Anthropic | null = null;
let qwen: OpenAI | null = null;

export function anthropicClient(): Anthropic | null {
  if (!hasAnthropicKey()) return null;
  anthropic ??= new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY! });
  return anthropic;
}

export function qwenClient(): OpenAI | null {
  if (!hasQwenKey()) return null;
  qwen ??= new OpenAI({
    apiKey: process.env.QWEN_API_KEY!,
    baseURL: qwenBaseUrl(),
  });
  return qwen;
}


export function resetProviders(): void {
  anthropic = null;
  qwen = null;
}
