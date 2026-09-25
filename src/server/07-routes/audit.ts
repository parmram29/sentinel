
import type { Request, Response } from "express";
import { actualCost } from "../../lib/estimate.js";
import { siem } from "../02-observability/siem.js";
import { hasDatabase } from "../02-data/pool.js";
import {
  cachedInspection,
  recordInspection,
} from "../02-data/inspection.js";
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
  acquireBudget,
  settleBudget,
  abandonBudget,
  type AcquiredBudget,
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
    
    const { inputCode } = req.body;
    if (!inputCode || typeof inputCode !== "string")
      return res.status(400).json({ error: "Input code is required." });

    
    
    
    const limit = isPublic ? PUBLIC_MAX_PAYLOAD : MAX_PAYLOAD;
    if (inputCode.length > limit)
      return res.status(413).json({
        error: `Payload exceeds the ${limit.toLocaleString()} character limit${
          isPublic ? " for the public demo" : ""
        }.`,
      });

    
    const threats = scanForThreats(inputCode);
    if (threats.length > 0)
      siem("WARN", "SUSPICIOUS_PAYLOAD", ip, rid, {
        threats,
        payloadLength: inputCode.length,
      });

    
    if (!circuitAllow()) {
      siem("HIGH", "CIRCUIT_OPEN_REJECT", ip, rid, {});
      return res.status(503).json({
        error:
          "Audit service temporarily unavailable. Please retry in 30 seconds.",
      });
    }

    
    const maxTokens = isPublic ? PUBLIC_MAX_TOKENS : MAX_TOKENS;
    let model: string;

    
    let acquired: AcquiredBudget | null = null;

    if (isPublic) {
      
      
      model = PUBLIC_MODEL;
    } else if (hasDatabase()) {
      
      
      acquired = await acquireBudget(inputCode.length, maxTokens, false);
      if (!acquired) {
        siem("WARN", "MONTHLY_BUDGET_EXHAUSTED", ip, rid, {
          budget: MONTHLY_BUDGET_USD,
        });
        return res.status(429).json({
          error:
            `Monthly budget of $${MONTHLY_BUDGET_USD.toFixed(2)} is exhausted. ` +
            `Raise MONTHLY_BUDGET_USD or wait for the next month.`,
        });
      }
      model = acquired.model;
      if (acquired.downgradedFrom)
        siem("INFO", "BUDGET_DOWNGRADE", ip, rid, {
          from: acquired.downgradedFrom,
          to: model,
        });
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

    
    
    
    
    
    
    
    const cached = await cachedInspection(inputCode, model).catch(() => null);
    if (cached) {
      if (acquired) await abandonBudget(acquired);
      siem("INFO", "AUDIT_CACHE_HIT", ip, rid, {
        model,
        ref: cached.publicRef,
        payloadLength: inputCode.length,
      });
      res.setHeader("X-Audit-Cache", "hit");
      return res.json({ ...cached.report, inspectionRef: cached.publicRef });
    }

    
    let outcome;
    try {
      outcome = await runAudit(
        inputCode,
        model,
        maxTokens,
        typeof req.body?.filePath === "string" ? req.body.filePath : null,
      );
      circuitSuccess();
    } catch (apiErr: any) {
      circuitFailure();
      
      
      
      if (acquired) await abandonBudget(acquired).catch(() => {});
      const { kind, message } = classifyAuditError(apiErr, model);
      siem("HIGH", "AI_PROVIDER_ERROR", ip, rid, {
        provider: providerFor(model),
        model,
        kind,
        status: statusOf(apiErr),
        error: message,
      });
      
      
      apiErr.auditKind = kind;
      apiErr.auditMessage = message;
      throw apiErr;
    }

    
    
    
    if (isPublic) recordSpend(model, outcome.usage);
    recordMonthlySpend(model, outcome.usage);

    
    
    
    
    let inspectionRef: string | undefined;
    if (hasDatabase()) {
      try {
        const stored = await recordInspection({
          engagementRef: typeof req.body?.engagementRef === "string"
            ? req.body.engagementRef
            : null,
          analystId: null, 
          payload: inputCode,
          sourceLabel:
            typeof req.body?.filePath === "string" ? req.body.filePath : null,
          provider: providerFor(model),
          model,
          replyRoute: outcome.path as "tool" | "json",
          report: outcome.report,
          tokensSent: outcome.usage?.input_tokens ?? 0,
          tokensReturned: outcome.usage?.output_tokens ?? 0,
          costUsd: actualCost(
            outcome.usage?.input_tokens ?? 0,
            outcome.usage?.output_tokens ?? 0,
            rateFor(model),
          ),
          
          ledger: outcome.ledger,
        });
        inspectionRef = stored?.publicRef;

        if (acquired) {
          await settleBudget(acquired, model, outcome.usage, stored?.inspectionId);
          acquired = null;
        }
      } catch (storeErr) {
        
        
        
        console.error(
          "[audit] could not record inspection:",
          storeErr instanceof Error ? storeErr.message : storeErr,
        );
        siem("WARN", "INSPECTION_NOT_RECORDED", ip, rid, { model });
      } finally {
        
        if (acquired) {
          await settleBudget(acquired, model, outcome.usage).catch(() => {});
        }
      }
    }

    
    
    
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

    res.json({ ...outcome.report, inspectionRef });
  } catch (error: any) {
    const kind: AuditErrorKind =
      error?.auditKind ?? classifyAuditError(error, "unknown").kind;
    const message: string =
      error?.auditMessage ?? classifyAuditError(error, "unknown").message;
    console.error(`[Sentinel] Audit Error [${kind}] ${rid}:`, message);

    
    
    
    
    
    res.status(500).json({
      error: isPublic
        ? "An internal error occurred during the audit."
        : `${message} [${rid}]`,
      kind: isPublic ? undefined : kind,
    });
  }
}
