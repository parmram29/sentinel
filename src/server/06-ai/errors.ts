/**
 * ===========================================================================
 *  6.3  ERROR CLASSIFICATION - turn a shrug into an instruction
 * ===========================================================================
 *
 *  THE DEFECT THIS FIXES
 *    Every provider failure used to reach the user as:
 *
 *        "An internal error occurred during the audit."
 *
 *    A rejected key, a wrong region, an unknown model, a content-filter
 *    refusal, exhausted quota and a truncated report all looked identical.
 *    The only way to tell them apart was to read server logs.
 *
 *    That is not a small annoyance - it IS the bug. A failure you cannot see
 *    is unfixable no matter how simple its cause.
 *
 *  THE OTHER JOB THIS DOES
 *    It decides what may be RETRIED. Only "request" is recoverable, because
 *    only a rejected request SHAPE can be fixed by asking differently. A wrong
 *    API key will be just as wrong on the second attempt.
 *
 *  WHO SEES THE DETAIL
 *    Signed-in operators only. Anonymous demo visitors still get the generic
 *    message: they can change none of these settings, and the provider's
 *    wording is operating detail a public demo should not publish.
 *
 *  EDIT THIS FILE WHEN
 *    - a provider starts returning an error shape that lands in "unknown"
 */
import { providerFor } from "../01-config/env.js";

export type AuditErrorKind =
  | "auth"
  | "model"
  | "quota"
  | "network"
  | "moderation"
  | "request"
  | "truncated"
  | "unknown";

/**
 * Kinds worth retrying on a different request shape.
 * Everything else is a fact about the account, the model, or the network.
 */
export const RECOVERABLE: AuditErrorKind[] = ["request"];

export function statusOf(err: any): number | undefined {
  return err?.status ?? err?.statusCode ?? err?.response?.status;
}

/**
 * The provider's own wording.
 * The OpenAI SDK keeps it on err.error.message and puts a generic string on
 * err.message, so prefer the former.
 */
export function providerDetail(err: any): string {
  const raw = err?.error?.message ?? err?.message ?? String(err);
  return String(raw).replace(/\s+/g, " ").trim().slice(0, 300);
}

export function classifyAuditError(
  err: any,
  model: string,
): { kind: AuditErrorKind; message: string } {
  const status = statusOf(err);
  const detail = providerDetail(err);
  const say = (kind: AuditErrorKind, ...lines: string[]) => ({
    kind,
    message: lines.join(" ") + ` (provider said: "${detail}")`,
  });

  // Truncation already carries its own actionable message.
  if (/output token limit/i.test(detail))
    return { kind: "truncated", message: detail };

  if (
    status === 401 ||
    status === 403 ||
    /invalid.?api.?key|InvalidApiKey|authentication|Unauthorized/i.test(detail)
  )
    return say(
      "auth",
      "The provider rejected the API key.",
      providerFor(model) === "qwen"
        ? "For Qwen this most often means the key's region and QWEN_BASE_URL disagree - a Singapore key only works against the Singapore endpoint."
        : "Check ANTHROPIC_API_KEY.",
    );

  if (
    status === 404 ||
    /model.*not.*(found|exist)|InvalidParameter.*model|does not exist/i.test(
      detail,
    )
  )
    return say(
      "model",
      `The provider does not recognise the model "${model}".`,
      'The Model Studio US region requires "-us" suffixed names. Check MODEL_LADDER, AUDIT_MODEL and PUBLIC_MODEL against QWEN_BASE_URL.',
    );

  if (status === 429 || /rate.?limit|quota|Throttling|insufficient/i.test(detail))
    return say(
      "quota",
      "The provider rate-limited or refused the request for quota reasons.",
      "Check the usage and balance on the provider account.",
    );

  if (
    /data_inspection|inappropriate|content.?(filter|policy|moderation)|risk control|sensitive/i.test(
      detail,
    )
  )
    return say(
      "moderation",
      "The provider's content filter rejected this request.",
      "Security-audit prompts and exploit-shaped payloads can trip it. Try a smaller or less sensitive payload, or switch provider with AI_PROVIDER.",
    );

  if (
    /ENOTFOUND|ECONNREFUSED|ETIMEDOUT|Connection error|fetch failed|socket hang up|ECONNRESET/i.test(
      detail,
    )
  )
    return say(
      "network",
      "The provider could not be reached at all - a network, DNS, or proxy problem rather than a configuration one.",
    );

  // A 4xx that is none of the above is a complaint about this request's SHAPE:
  // the schema, the parameters, or the message layout. That is recoverable.
  if (
    (status && status >= 400 && status < 500) ||
    /schema|tool|function|parameter/i.test(detail)
  )
    return say("request", "The provider rejected the shape of the audit request.");

  return say("unknown", "The audit call failed.");
}
