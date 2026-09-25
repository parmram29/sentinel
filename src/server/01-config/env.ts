
import "dotenv/config";


const AI_PROVIDERS = ["anthropic", "qwen"] as const;
export type AiProvider = (typeof AI_PROVIDERS)[number];

function fatal(...lines: string[]): never {
  for (const line of lines) console.error(`[Sentinel] ${line}`);
  process.exit(1);
}






export function envStr(name: string, fallback: string): string {
  const raw = process.env[name]?.trim();
  return raw ? raw : fallback;
}

export function envNum(name: string, fallback: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) return fallback;
  const n = Number(raw);
  return Number.isFinite(n) ? n : fallback;
}


export function envList(name: string, fallback: string): string[] {
  return envStr(name, fallback)
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}







export const AI_PROVIDER = envStr("AI_PROVIDER", "qwen").toLowerCase() as AiProvider;









const OPENAI_COMPATIBLE_PREFIXES = ["qwen", "deepseek", "kimi", "moonshot"];

export function providerFor(model: string): AiProvider {
  const lower = model.toLowerCase();
  return OPENAI_COMPATIBLE_PREFIXES.some((p) => lower.startsWith(p))
    ? "qwen"
    : "anthropic";
}





export const hasQwenKey = () => Boolean(process.env.QWEN_API_KEY?.trim());
export const hasAnthropicKey = () => Boolean(process.env.ANTHROPIC_API_KEY?.trim());


export const hasAnyProviderKey = () => hasQwenKey() || hasAnthropicKey();





const REQUIRED_VARS: readonly string[] = [];


export function environmentProblems(): string[] {
  const problems: string[] = [];

  
  
  
  
  
  const provider = envStr("AI_PROVIDER", "qwen").toLowerCase();

  if (!AI_PROVIDERS.includes(provider as AiProvider))
    problems.push(
      `AI_PROVIDER must be one of ${AI_PROVIDERS.join(" | ")}, got "${provider}".`,
    );

  const missing = REQUIRED_VARS.filter((k) => !process.env[k]);
  if (missing.length > 0)
    problems.push(
      `Missing required environment variable(s): ${missing.join(", ")}. ` +
        `Copy .env.example to .env and fill these in before starting.`,
    );

  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  

  
  
  
  
  
  
  
  
  
  
  
  
  
  for (const name of ["PUBLIC_MODEL", "AUDIT_MODEL"] as const) {
    const model = process.env[name]?.trim();
    if (!model) continue; 
    const served = providerFor(model);
    const keyVar = served === "qwen" ? "QWEN_API_KEY" : "ANTHROPIC_API_KEY";
    if (!process.env[keyVar])
      problems.push(
        `${name} is "${model}", which is served by ${served}, but ${keyVar} is not set. ` +
          `Leave ${name} blank to use the default for AI_PROVIDER=${provider}, or set ${keyVar}.`,
      );
  }

  
  
  
  const ladder = envList("MODEL_LADDER", "");
  if (ladder.length > 0) {
    const usable = ladder.filter((m) =>
      providerFor(m) === "qwen"
        ? Boolean(process.env.QWEN_API_KEY)
        : Boolean(process.env.ANTHROPIC_API_KEY),
    );
    if (usable.length === 0)
      problems.push(
        `MODEL_LADDER lists only models whose provider has no key (${ladder.join(", ")}). ` +
          `Every tier would be dropped, leaving no ladder at all.`,
      );
  }

  return problems;
}


export function validateEnvironment(): void {
  const problems = environmentProblems();
  if (problems.length === 0) return;
  fatal("FATAL: cannot start.", ...problems);
}




export const IS_PRODUCTION = process.env.NODE_ENV === "production";

export const IS_DEVELOPMENT = process.env.NODE_ENV === "development";
export const PORT = process.env.PORT ? parseInt(process.env.PORT) : 3000;


export const HOST = envStr("HOST", "0.0.0.0");
export const TRUST_PROXY_HOPS = envNum("TRUST_PROXY_HOPS", 0);
export const CLI_EXECUTION_ENABLED =
  process.env.ENABLE_CLI_EXECUTION === "true";


export const OPERATOR_SHELL_ENABLED =
  process.env.ENABLE_OPERATOR_SHELL === "true";


export const TERMINAL_PASSPHRASE = envStr(
  "TERMINAL_PASSPHRASE",
  "hunt-the-weakness",
);


export const SCANNING_ENABLED = process.env.SCANNING_ENABLED === "true";


export const HOST_AUDIT_ENABLED = process.env.HOST_AUDIT_ENABLED === "true";
