
import { useEffect, useState } from "react";
import type { ModelRate } from "../../lib/estimate";

export interface RuntimeConfig {
  publicDemo: boolean;
  cliEnabled: boolean;
  maxPayload: number;
  demoAvailable: boolean | null;
  isOperator: boolean;
  tenantAuthEnabled: boolean;

  captcha: { provider: "turnstile"; siteKey: string } | null;
  
  
  terminalPassphrase?: string;
  
  operatorShell?: boolean;
  githubAppSlug?: string | null;
  model?: string;
  rate?: ModelRate;
  maxOutputTokens?: number;
  runBudgetUsd?: number;
  ladder?: { model: string; fromChars: number; rate: ModelRate }[];
}

export function useRuntimeConfig(session: unknown): RuntimeConfig | null {
  const [config, setConfig] = useState<RuntimeConfig | null>(null);

  useEffect(() => {
    
    
    let cancelled = false;

    (async () => {
      
      
      const headers: Record<string, string> = {};
      try {
        const r = await fetch("/api/runtime", { headers, credentials: "same-origin" });
        if (!cancelled) setConfig(r.ok ? await r.json() : null);
      } catch {
        if (!cancelled) setConfig(null);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [session]);

  return config;
}
