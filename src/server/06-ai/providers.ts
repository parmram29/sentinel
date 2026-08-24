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
import { QWEN_BASE_URL } from "../01-config/models.js";

export const anthropicClient = hasAnthropicKey
  ? new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY! })
  : null;

export const qwenClient = hasQwenKey
  ? new OpenAI({ apiKey: process.env.QWEN_API_KEY!, baseURL: QWEN_BASE_URL })
  : null;
