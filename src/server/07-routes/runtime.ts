
import type { Request, Response } from "express";
import {
  CLI_EXECUTION_ENABLED,
  OPERATOR_SHELL_ENABLED,
  TERMINAL_PASSPHRASE,
} from "../01-config/env.js";
import {
  MAX_PAYLOAD,
  MAX_TOKENS,
  PUBLIC_DEMO,
  PUBLIC_MAX_PAYLOAD,
  AUDIT_RUN_BUDGET_USD,
} from "../01-config/limits.js";
import { rateFor } from "../01-config/models.js";
import { ladderTiers, selectModel } from "../06-ai/ladder.js";
import { budgetRemaining } from "../06-ai/budget.js";
import { operatorStatus } from "../05-auth/access.js";
import { captchaEnabled, captchaSiteKey } from "../03-security/captcha.js";
import { hasGithubApp } from "../06-github/app-auth.js";
import { hasGithubOAuth } from "./tenant-auth.js";

export async function runtimeRoute(req: Request, res: Response) {
  const isOperator = await operatorStatus(req);

  
  
  
  
  
  
  
  
  const generic = {
    publicDemo: PUBLIC_DEMO,
    cliEnabled: CLI_EXECUTION_ENABLED,
    maxPayload: isOperator || !PUBLIC_DEMO ? MAX_PAYLOAD : PUBLIC_MAX_PAYLOAD,
    demoAvailable: PUBLIC_DEMO ? budgetRemaining() > 0 : null,
    isOperator,
    captcha: captchaEnabled()
      ? { provider: "turnstile" as const, siteKey: captchaSiteKey() }
      : null,

    // Generic, not operator-gated like githubAppSlug below - a tenant
    // signs in before Sentinel knows who they are, so the one visitor who
    // most needs this flag is exactly the one the operator-only branch
    // never reaches.
    tenantAuthEnabled: hasGithubOAuth(),
  };

  if (!isOperator) return res.json(generic);

  
  
  
  res.json({
    ...generic,
    
    
    terminalPassphrase: TERMINAL_PASSPHRASE,
    
    
    operatorShell: OPERATOR_SHELL_ENABLED,


    githubAppSlug: hasGithubApp() ? process.env.GITHUB_APP_SLUG ?? null : null,
    model: selectModel(0),
    ladder: ladderTiers().map((t) => ({ ...t, rate: rateFor(t.model) })),
    rate: rateFor(selectModel(0)),
    maxOutputTokens: MAX_TOKENS,
    runBudgetUsd: AUDIT_RUN_BUDGET_USD,
  });
}
