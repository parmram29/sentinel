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

    // A durable claim on the budget, released or charged on every exit below.
    let acquired: AcquiredBudget | null = null;

    if (isPublic) {
      // Demo traffic is pinned to the cheapest model: its budget is shared and
      // a visitor must never be able to escalate onto a costlier one.
      model = PUBLIC_MODEL;
    } else if (hasDatabase()) {
      // The atomic path (6.2.4). The ladder walk and the claim happen
      // together, so two simultaneous requests cannot both be told yes.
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

    // --- 5b. Already answered? -------------------------------------------
    // Content-addressed: same bytes, same model, same answer. Cost stops
    // scaling with the number of audits and starts scaling with the number of
    // DISTINCT payloads - during development, a far smaller number.
    //
    // The held budget is released first: a cache hit spends nothing, and a
    // hold that is never returned is money the ceiling loses for ever.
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

    // --- 6. The AI call --------------------------------------------------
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
      // The call cost nothing, so the hold must go back. Skipping this on an
      // error path is how a ceiling quietly falls every time a provider times
      // out - the money is never spent and never returned.
      if (acquired) await abandonBudget(acquired).catch(() => {});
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
    // In-memory counters stay updated either way: they are what the
    // no-database path reports, and they cost nothing to maintain.
    if (isPublic) recordSpend(model, outcome.usage);
    recordMonthlySpend(model, outcome.usage);

    // --- 7b. Record the inspection ---------------------------------------
    // Findings become ROWS here. That is what makes history durable, the
    // cache possible, and severity-first triage a query rather than a sort in
    // the browser.
    let inspectionRef: string | undefined;
    if (hasDatabase()) {
      try {
        const stored = await recordInspection({
          engagementRef: typeof req.body?.engagementRef === "string"
            ? req.body.engagementRef
            : null,
          analystId: null, // set once Phase 2 owns the analyst identity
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
          // What the pipeline did, recorded in the same transaction (6.10).
          ledger: outcome.ledger,
        });
        inspectionRef = stored?.publicRef;

        if (acquired) {
          await settleBudget(acquired, model, outcome.usage, stored?.inspectionId);
          acquired = null;
        }
      } catch (storeErr) {
        // The audit SUCCEEDED. The user gets their report regardless - failing
        // the request because bookkeeping failed would throw away work that
        // has already been paid for.
        console.error(
          "[audit] could not record inspection:",
          storeErr instanceof Error ? storeErr.message : storeErr,
        );
        siem("WARN", "INSPECTION_NOT_RECORDED", ip, rid, { model });
      } finally {
        // Whatever happened above, the hold must not survive this request.
        if (acquired) {
          await settleBudget(acquired, model, outcome.usage).catch(() => {});
        }
      }
    }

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

    res.json({ ...outcome.report, inspectionRef });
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
