/**
 * ===========================================================================
 *  6.4  PROVIDER CLIENTS - one connection per provider, built once
 * ===========================================================================
 *
 *  WHY BOTH CLIENTS EXIST WHENEVER THEIR KEY DOES
 *    Not just the one named by AI_PROVIDER. The model ladder (6.1) can span
 *    both providers within a single session, so the provider that is not
 *    primary still has to be reachable. Dispatch follows the MODEL, not a
 *    global setting.
 *
 *  QWEN SPEAKS THE OPENAI WIRE FORMAT
 *    The base URL is the only Alibaba-specific piece, which is why the OpenAI
 *    SDK can talk to it unchanged.
 */
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { hasAnthropicKey, hasQwenKey } from "../01-config/env.js";
import { qwenBaseUrl } from "../01-config/models.js";

/**
 * Clients are built ON FIRST USE, not at import time.
 *
 * The old version built them while this module was being imported, which
 * froze both the key and the base URL at whatever they were the moment the
 * import graph was first walked. Two consequences:
 *
 *   - importing this module did work, breaking the rule the rest of this
 *     codebase follows and that startup.test.ts pins down
 *   - a test that sets QWEN_BASE_URL in its setup got a client pointed at the
 *     old value, and failed with a message naming a variable that was in fact
 *     correctly set
 *
 * Building lazily costs one null check and makes the module honest.
 */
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

/** Drop the cached clients. For tests that change provider configuration. */
export function resetProviders(): void {
  anthropic = null;
  qwen = null;
}
