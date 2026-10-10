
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


// A BRING-YOUR-OWN-KEY TENANT NEEDS ITS OWN CLIENT, NEVER THE SHARED ONE
//   anthropicClient()/qwenClient() memoize into the two module-level
//   variables above, keyed on the OPERATOR's own env var - there is
//   exactly one of each for the life of the process. A tenant's key must
//   never be cached there: the next call with no tenant would get a
//   client still authenticated as that tenant, and two tenants' audits
//   running concurrently would race over which one's key wins the
//   memoization. These construct a fresh client every call instead -
//   cheap (no connection pooling to warm up) and the only correct choice
//   under concurrent requests from different tenants.
export function anthropicClientWith(apiKey: string): Anthropic {
  return new Anthropic({ apiKey });
}

export function qwenClientWith(apiKey: string): OpenAI {
  return new OpenAI({ apiKey, baseURL: qwenBaseUrl() });
}


export function resetProviders(): void {
  anthropic = null;
  qwen = null;
}
