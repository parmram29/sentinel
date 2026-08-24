/**
 * ===========================================================================
 *  7.1  POST /api/audit - the main event
 * ===========================================================================
 *
 *  THE SHAPE OF THIS ROUTE - eight refusals, then one expensive call
 *    Every check below can say no, and each is far cheaper than the AI call it
 *    protects. Read them in order; that order is the design.
 *
 *      1. Is there a payload at all?              400
 *      2. Is it within this caller's size limit?  413
 *      3. Does it look like an attack?            logged, NEVER blocked
 *      4. Is the provider healthy?                503  (circuit breaker)
 *      5. Which model, and can we afford it?      429  (governor)
 *      6. -------- the AI call --------
 *      7. Charge the budgets from real usage
 *      8. Return cost headers - operators only
 *
 *  WHY STEP 3 DOES NOT BLOCK
 *    Users are SUPPOSED to paste code containing SQL injection and XSS - that
 *    is the product. Blocking on those patterns would break the core use case.
 *
 *  EDIT THIS ROUTE WHEN
 *    - you add another admission check (put it before step 6, always)
 *    - the response needs another header (also list it in 4.5 or the browser
 *      will hide it from JavaScript)
 */
import type { Request, Response } from "express";
import { actualCost } from "../../lib/estimate.js";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid, isPublicRequest, getUser } from "../04-http/request.js";
import { scanForThreats } from "../03-security/threats.js";
import {
  circuitAllow,
  circuitFailure,
  circuitSuccess,
} from "../03-security/circuit.js";
import { providerFor } from "../01-config/env.js";
import { PUBLIC_MODEL, rateFor } from "../01-config/models.js";
import {
  MAX_PAYLOAD,
  MAX_TOKENS,
  MONTHLY_BUDGET_USD,
  PUBLIC_MAX_PAYLOAD,
  PUBLIC_MAX_TOKENS,
} from "../01-config/limits.js";
import {
  budgetRemaining,
  governBudget,
  monthlySpentUsd,
  recordMonthlySpend,
  recordSpend,
} from "../06-ai/budget.js";
import { runAudit } from "../06-ai/audit.js";
import {
  classifyAuditError,
  statusOf,
  type AuditErrorKind,
} from "../06-ai/errors.js";

export async function auditRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);
  const isPublic = isPublicRequest(req);

  try {
    // --- 1. Is there a payload? ------------------------------------------
    const { inputCode } = req.body;
    if (!inputCode || typeof inputCode !== "string")
      return res.status(400).json({ error: "Input code is required." });

    // --- 2. Size ---------------------------------------------------------
    // Input size drives token cost directly, so anonymous callers get a much
    // lower ceiling than the operator running their own key.
    const limit = isPublic ? PUBLIC_MAX_PAYLOAD : MAX_PAYLOAD;
    if (inputCode.length > limit)
      return res.status(413).json({
        error: `Payload exceeds the ${limit.toLocaleString()} character limit${
          isPublic ? " for the public demo" : ""
        }.`,
      });

    // --- 3. Threat scan: observe, do not block ---------------------------
    const threats = scanForThreats(inputCode);
    if (threats.length > 0)
      siem("WARN", "SUSPICIOUS_PAYLOAD", ip, rid, {
        threats,
        payloadLength: inputCode.length,
      });

    // --- 4. Is the provider healthy? -------------------------------------
    if (!circuitAllow()) {
      siem("HIGH", "CIRCUIT_OPEN_REJECT", ip, rid, {});
      return res.status(503).json({
        error:
          "Audit service temporarily unavailable. Please retry in 30 seconds.",
      });
    }

    // --- 5. Which model, and can we afford it? ---------------------------
    const maxTokens = isPublic ? PUBLIC_MAX_TOKENS : MAX_TOKENS;
    let model: string;

    if (isPublic) {
      // Demo traffic is pinned to the cheapest model: its budget is shared and
      // a visitor must never be able to escalate onto a costlier one.
      model = PUBLIC_MODEL;
    } else {
      const decision = governBudget(inputCode.length, maxTokens);
      if (!decision.model) {
        siem("WARN", "MONTHLY_BUDGET_EXHAUSTED", ip, rid, {
          budget: MONTHLY_BUDGET_USD,
          spent: Number(monthlySpentUsd().toFixed(4)),
          needed: Number(decision.worstCase.toFixed(4)),
        });
        return res.status(429).json({
          error:
            `Monthly budget of $${MONTHLY_BUDGET_USD.toFixed(2)} is exhausted ` +
            `($${monthlySpentUsd().toFixed(2)} spent). Raise MONTHLY_BUDGET_USD or wait for the next month.`,
        });
      }
      model = decision.model;
      if (decision.downgradedFrom)
        siem("INFO", "BUDGET_DOWNGRADE", ip, rid, {
          from: decision.downgradedFrom,
          to: model,
          remaining: Number(decision.remaining.toFixed(4)),
        });
    }

    // --- 6. The AI call --------------------------------------------------
    let outcome;
    try {
      outcome = await runAudit(inputCode, model, maxTokens);
      circuitSuccess();
    } catch (apiErr: any) {
      circuitFailure();
      const { kind, message } = classifyAuditError(apiErr, model);
      siem("HIGH", "AI_PROVIDER_ERROR", ip, rid, {
        provider: providerFor(model),
        model,
        kind,
        status: statusOf(apiErr),
        error: message,
      });
      // Carry the classification onto the error so the handler below does not
      // have to classify it a second time.
      apiErr.auditKind = kind;
      apiErr.auditMessage = message;
      throw apiErr;
    }

    // --- 7. Charge the budgets from REAL usage ---------------------------
    if (isPublic) recordSpend(model, outcome.usage);
    recordMonthlySpend(model, outcome.usage);

    // --- 8. Cost headers - operators only --------------------------------
    // Cost and model choice are operating detail. A public demo should not
    // publish what it costs the owner to run.
    if (!isPublic) {
      const spent = actualCost(
        outcome.usage?.input_tokens ?? 0,
        outcome.usage?.output_tokens ?? 0,
        rateFor(model),
      );
      res.setHeader("X-Audit-Cost-Usd", spent.toFixed(6));
      res.setHeader(
        "X-Audit-Input-Tokens",
        String(outcome.usage?.input_tokens ?? 0),
      );
      res.setHeader(
        "X-Audit-Output-Tokens",
        String(outcome.usage?.output_tokens ?? 0),
      );
      res.setHeader("X-Audit-Model", model);
      res.setHeader("X-Audit-Path", outcome.path);
    }

    siem("INFO", "AUDIT_COMPLETE", ip, rid, {
      payloadLength: inputCode.length,
      threats,
      provider: providerFor(model),
      model,
      path: outcome.path,
      user: getUser(req)?.email ?? "anonymous",
      ...(isPublic
        ? { budgetRemainingUsd: Number(budgetRemaining().toFixed(4)) }
        : {}),
    });

    res.json(outcome.report);
  } catch (error: any) {
    const kind: AuditErrorKind =
      error?.auditKind ?? classifyAuditError(error, "unknown").kind;
    const message: string =
      error?.auditMessage ?? classifyAuditError(error, "unknown").message;
    console.error(`[Sentinel] Audit Error [${kind}] ${rid}:`, message);

    // Every one of these is a configuration or account problem the operator
    // can act on, and none is diagnosable from "An internal error occurred" -
    // that message is why this class of failure used to be so hard to fix.
    // Anonymous callers still get the generic string: they can change none of
    // these settings, and the provider's wording is operating detail.
    res.status(500).json({
      error: isPublic
        ? "An internal error occurred during the audit."
        : `${message} [${rid}]`,
      kind: isPublic ? undefined : kind,
    });
  }
}
