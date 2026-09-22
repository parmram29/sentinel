/**
 * ===========================================================================
 *  7.5  GET /api/runtime - tell the UI how this server is configured
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Lets the front end match the server instead of guessing: whether login is
 *    required, whether the CLI tab should exist, what the payload cap is.
 *
 *  WHY IT IS NOT /api/config  (a real bug)
 *    /api/config is a HONEYPOT path (3.8). Serving a real endpoint there did
 *    two bad things at once: it disarmed the trap, and it auto-blocked every
 *    legitimate visitor the moment the page loaded.
 *
 *    Whenever you add a defensive list, check your own routes are not on it.
 *
 *  THE TWO RESPONSES
 *    Everyone needs to know how the app BEHAVES.
 *    Nobody but an operator needs to know what it COSTS to run.
 *
 *    Model names, token rates, budgets and ladder tiers are operating detail.
 *    A public demo publishing them would show every visitor the owner's
 *    margins, so they are gated on operator status.
 */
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

export async function runtimeRoute(req: Request, res: Response) {
  const isOperator = await operatorStatus(req);

  // Safe for anyone: behaviour, not economics.
  //
  // THE CAPTCHA SITE KEY BELONGS HERE AND NOT IN THE BUNDLE.
  //   It is public by design - every site using a widget shows it in the page
  //   source - so serving it to anonymous callers gives nothing away. What it
  //   buys is that the same built bundle runs on any deployment: a VITE_
  //   variable is frozen in at build time, so changing the key would mean
  //   rebuilding rather than editing .env and restarting.
  const generic = {
    publicDemo: PUBLIC_DEMO,
    cliEnabled: CLI_EXECUTION_ENABLED,
    maxPayload: isOperator || !PUBLIC_DEMO ? MAX_PAYLOAD : PUBLIC_MAX_PAYLOAD,
    demoAvailable: PUBLIC_DEMO ? budgetRemaining() > 0 : null,
    isOperator,
    captcha: captchaEnabled()
      ? { provider: "turnstile" as const, siteKey: captchaSiteKey() }
      : null,
  };

  if (!isOperator) return res.json(generic);

  // The operator's UI previews cost before spending, so it needs the same
  // rates and ceilings this server enforces - otherwise the estimate shown and
  // the limit applied disagree.
  res.json({
    ...generic,
    // The terminal's UX passphrase (C8.11). Operator-only, like the cost
    // fields: a shoulder-surfer reading the public config learns nothing.
    terminalPassphrase: TERMINAL_PASSPHRASE,
    // Whether the interactive shell (8.5) is available, so the terminal knows
    // to offer a real PTY rather than the allowlisted scanner runner.
    operatorShell: OPERATOR_SHELL_ENABLED,
    model: selectModel(0),
    ladder: ladderTiers().map((t) => ({ ...t, rate: rateFor(t.model) })),
    rate: rateFor(selectModel(0)),
    maxOutputTokens: MAX_TOKENS,
    runBudgetUsd: AUDIT_RUN_BUDGET_USD,
  });
}
