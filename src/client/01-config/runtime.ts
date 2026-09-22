/**
 * ===========================================================================
 *  C1.1  RUNTIME CONFIG - let the server tell the UI how to behave
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Fetches GET /api/runtime and hands the answer to the whole app.
 *
 *  WHY THE UI ASKS INSTEAD OF ASSUMING
 *    Whether login is required, whether the CLI tab should exist, and how big
 *    a payload is allowed are all SERVER decisions. If the UI hardcoded them
 *    it would show buttons the server refuses, and a user would hit an error
 *    where they should have seen nothing at all.
 *
 *  WHY IT REFETCHES ON SESSION CHANGE
 *    Operator status is derived from the token. Log in, and the cost fields
 *    appear; log out, and they must vanish.
 *
 *  THE COST FIELDS ARE OPTIONAL FOR A REASON
 *    Everything below isOperator is served ONLY to allowlisted operators. For
 *    everyone else these are undefined, and the UI must render without them -
 *    a public demo should not publish what it costs its owner to run.
 */
import { useEffect, useState } from "react";
import type { ModelRate } from "../../lib/estimate";

export interface RuntimeConfig {
  publicDemo: boolean;
  cliEnabled: boolean;
  maxPayload: number;
  demoAvailable: boolean | null;
  isOperator: boolean;
  /**
   * Null when no challenge is configured, which is the default and the state
   * of every offline install. The site key is public by design; it is served
   * here rather than built into the bundle so one build runs anywhere (7.5).
   */
  captcha: { provider: "turnstile"; siteKey: string } | null;
  /** Fields below are served only to operators. */
  /** The terminal's UX passphrase (C8.11), set in .env; undefined pre-login. */
  terminalPassphrase?: string;
  /** True when the interactive operator shell (8.5) is enabled server-side. */
  operatorShell?: boolean;
  model?: string;
  rate?: ModelRate;
  maxOutputTokens?: number;
  runBudgetUsd?: number;
  ladder?: { model: string; fromChars: number; rate: ModelRate }[];
}

export function useRuntimeConfig(session: unknown): RuntimeConfig | null {
  const [config, setConfig] = useState<RuntimeConfig | null>(null);

  useEffect(() => {
    // A response that arrives after the effect is torn down must not be
    // written into state - React warns, and the value would be stale anyway.
    let cancelled = false;

    (async () => {
      // No Authorization header. The session is an HttpOnly cookie the
      // browser attaches on its own, once credentials are asked for.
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
