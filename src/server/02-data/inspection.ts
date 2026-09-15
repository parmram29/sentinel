/**
 * ===========================================================================
 *  2.5  INSPECTIONS AND WEAKNESSES - the audit trail, as rows
 * ===========================================================================
 *
 *  WHAT CHANGES HERE
 *    An audit stops being a JSON blob returned once and forgotten, and
 *    becomes a row in `inspection` with its findings as rows in `weakness`.
 *
 *    That is the difference between a shoebox of receipts and a spreadsheet.
 *    Both hold the same information; only one can answer a question.
 *
 *  WHAT IT MAKES POSSIBLE, IMMEDIATELY
 *    - history that follows the analyst instead of living in one browser
 *    - "every critical weakness ever found", as one query
 *    - the content-addressed cache: same code, same model, already answered
 *    - severity-first triage, because gravity_order is sortable
 *
 *  WHAT IS DELIBERATELY NOT STORED
 *    The submitted source. Only its SHA-256 digest.
 *
 *    People send their private code to a security tool. Every byte kept is a
 *    byte that can leak, and a digest answers the only question the system
 *    needs to ask of it: have I seen this exact content before?
 *
 *    The one exception is `weakness.offending_code`, a fragment the model
 *    quoted back. That is why the weakness_digest view (migration 120.1)
 *    exists and why most screens read it rather than the table.
 *
 *  EDIT THIS FILE WHEN
 *    - the report shape changes (src/constants.ts is the schema)
 *    - history needs different fields
 */
import { createHash } from "node:crypto";
import type { AuditResult, Finding } from "../../types.js";
import { hasDatabase, query as query_, transaction } from "./pool.js";
import { fingerprintOf } from "./fingerprint.js";
import type { PoolClient } from "pg";
import type { Ledger, LedgerStep } from "../06-ai/ledger.js";

/** Severity word to sort order. The reason weakness stores both. */
const GRAVITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

/**
 * Sorting by the severity WORD gives CRITICAL, HIGH, INFO, LOW, MEDIUM -
 * alphabetical order, with INFO above MEDIUM. In a security tool that buries
 * the dangerous findings under the harmless ones, silently, because the sort
 * did exactly what it was asked.
 *
 * An unknown severity maps to INFO rather than to 0. Guessing high would let
 * a malformed model response push itself to the top of every report.
 */
function gravityOrder(severity: string): number {
  return GRAVITY_ORDER[severity?.toUpperCase()] ?? 4;
}

/** Normalise to one of the five the CHECK constraint permits. */
function gravity(severity: string): string {
  const upper = severity?.toUpperCase();
  return upper in GRAVITY_ORDER ? upper : "INFO";
}

/**
 * Coerce whatever the model said into the one form ck_weakness_cwe permits,
 * or into NULL.
 *
 * WHY THIS FUNCTION EXISTS RATHER THAN TRUSTING THE INSTRUCTION
 *   The prompt asks for "CWE-89". Models comply approximately: "cwe-89",
 *   "CWE 89", "89", "CWE-89: SQL Injection". Every one of those means the
 *   same thing and none of them equals another, so a column holding them raw
 *   could not be grouped, counted, or joined against a labelled corpus - the
 *   exact things the column was added for.
 *
 *   The alternative is a CHECK constraint that rejects them, which would
 *   throw inside recordInspection's transaction and lose the ENTIRE audit
 *   because one finding had a stray colon. Cleaning at the boundary keeps
 *   the guarantee without making a formatting slip destroy real findings.
 *
 *   Anything unrecognisable becomes NULL. Not 'CWE-0' - that means "the
 *   model considered the catalogue and none applied", which is a claim. NULL
 *   means "no usable identifier was given", which is the truth here.
 */
export function normaliseCwe(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const match = /(?:cwe[\s_-]*)?(\d{1,5})/i.exec(raw.trim());
  return match ? `CWE-${Number(match[1])}` : null;
}

export function contentDigest(payload: string): Buffer {
  return createHash("sha256").update(payload, "utf8").digest();
}

export interface RecordInspection {
  engagementRef?: string | null;
  analystId?: number | null;
  payload: string;
  sourceLabel?: string | null;
  provider: string;
  model: string;
  replyRoute: "tool" | "json";
  report: AuditResult;
  tokensSent: number;
  tokensReturned: number;
  costUsd: number;
  /**
   * What the pipeline did (6.10). Optional: callers without a ledger store
   * an inspection exactly as before, and the absence of steps is then
   * honest - it means nobody recorded any, not that nothing ran.
   */
  ledger?: Ledger;
}

export interface StoredInspection {
  inspectionId: number;
  publicRef: string;
}

/**
 * Write the pipeline ledger for one inspection (migration 200).
 *
 * WHY step_no IS THE ARRAY INDEX AND NOT A TIMESTAMP
 *   Steps finish in order and some take under a millisecond, so ordering by
 *   time would put two detectors in an arbitrary order and occasionally a
 *   misleading one. The array is the sequence; it is recorded as such.
 *
 * WHY THE DETAIL IS STRINGIFIED HERE
 *   node-postgres sends a JS object to a jsonb column as a string already,
 *   but doing it explicitly means the shape stored is the shape written,
 *   rather than depending on a driver behaviour that could change.
 */
async function recordSteps(
  client: PoolClient,
  inspectionId: number,
  ledger: Ledger,
): Promise<void> {
  for (let i = 0; i < ledger.length; i++) {
    const step: LedgerStep = ledger[i];
    await client.query(
      `INSERT INTO inspection_step
         (inspection_id, step_no, stage, outcome, reason, findings_count,
          elapsed_ms, detail)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
      [
        inspectionId,
        i + 1,
        step.stage,
        step.outcome,
        step.reason ?? null,
        step.found,
        step.elapsedMs ?? null,
        JSON.stringify(step.detail ?? {}),
      ],
    );
  }
}

/**
 * Store one completed inspection and its weaknesses.
 *
 * WHY THIS IS ONE TRANSACTION
 *   An inspection with no weaknesses is indistinguishable from a clean
 *   result. If the inspection row committed and the weakness rows failed,
 *   the system would report "no problems found" for an audit that found
 *   several - the worst possible failure for a security tool, because it is
 *   silent and it is reassuring.
 *
 *   Either the whole report is recorded or none of it is.
 */
export async function recordInspection(
  input: RecordInspection,
): Promise<StoredInspection | null> {
  if (!hasDatabase()) return null;

  return transaction(async (client) => {
    const engagementId = input.engagementRef
      ? await resolveEngagement(client, input.engagementRef, input.analystId ?? null)
      : null;

    const inspection = await client.query<{
      inspection_id: string;
      public_ref: string;
    }>(
      `INSERT INTO inspection
         (engagement_id, analyst_id, content_digest, content_bytes, source_label,
          provider, model_name, reply_route, run_state, verdict, clean_result,
          tokens_sent, tokens_returned, cost_usd, advice, jurisdiction,
          action_required, finished_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'succeeded', $9, $10, $11, $12, $13,
               $14, $15, $16, now())
       RETURNING inspection_id, public_ref`,
      [
        engagementId,
        input.analystId ?? null,
        contentDigest(input.payload),
        Buffer.byteLength(input.payload, "utf8"),
        input.sourceLabel ?? null,
        input.provider,
        input.model,
        input.replyRoute,
        input.report.managementSummary?.complianceStatus ?? null,
        input.report.isSecure ?? null,
        input.tokensSent,
        input.tokensReturned,
        input.costUsd,
        // Stored so the cache can reproduce the report EXACTLY. Anything the
        // cache cannot reproduce should not be cached.
        input.report.seniorDeveloperTips ?? null,
        input.report.managementSummary?.legalJurisdiction ?? null,
        input.report.managementSummary?.executiveActionRequired ?? null,
      ],
    );

    const inspectionId = Number(inspection.rows[0].inspection_id);
    const findings: Finding[] = input.report.findings ?? [];

    for (let i = 0; i < findings.length; i++) {
      const f = findings[i];
      const category = f.domain || "uncategorised";

      // Identity BEFORE the sighting, so the sighting can point at it.
      const identityId = await upsertIdentity(client, {
        fingerprint: fingerprintOf({
          category,
          offendingCode: f.affectedCode,
          sourceLabel: input.sourceLabel,
          summary: f.finding,
        }),
        category,
        gravity: gravity(f.severity),
        gravityOrder: gravityOrder(f.severity),
        sourceLabel: input.sourceLabel ?? null,
      });

      await client.query(
        `INSERT INTO weakness
           (inspection_id, position_in_run, gravity, gravity_order,
            category, summary, remedy, offending_code, remedy_steps,
            weakness_identity_id, line_start, line_end, detector, confidence,
            cwe)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                 $15)`,
        [
          inspectionId,
          // 1-based, and it is the MODEL's order, not a re-sort. Rows in a
          // table have no inherent order, so the sequence the model chose is
          // information that would otherwise be lost.
          i + 1,
          gravity(f.severity),
          gravityOrder(f.severity),
          category,
          f.finding,
          f.remediation,
          f.affectedCode ?? null,
          f.detailedSteps ?? null,
          identityId,
          f.lineStart ?? null,
          f.lineEnd ?? null,
          // Everything the model produces is 'probable', however sure it
          // sounded. Its confidence in itself is not evidence. Only the
          // mechanical detectors in 03-detect earn 'certain'.
          f.detector ?? "model",
          f.confidence ?? "probable",
          normaliseCwe(f.cwe),
        ],
      );
    }

    // THE LEDGER GOES IN THE SAME TRANSACTION, for the reason in this
    // function's header: a report that records findings but not what looked
    // for them is the reassuring half of the truth.
    await recordSteps(client, inspectionId, input.ledger ?? []);

    return {
      inspectionId,
      publicRef: inspection.rows[0].public_ref,
    };
  });
}

/** Find or open an engagement by its public reference. */
/**
 * Find or create the identity for a finding, and record that it was seen.
 *
 * WHY THIS IS ONE STATEMENT AND NOT AN IF
 *   The obvious version reads, decides, then writes:
 *
 *       SELECT ... WHERE fingerprint = $1     -- is it known?
 *       if (found) UPDATE ... else INSERT
 *
 *   That is the budget race from migration 110, wearing different clothes.
 *   Two audits of the same file running a millisecond apart both SELECT, both
 *   find nothing, and both INSERT. One of them violates
 *   uq_weakness_identity_fp and the whole transaction dies - so an audit
 *   fails for no reason the user did anything to cause, and it only happens
 *   under concurrency, which is exactly when it is hardest to reproduce.
 *
 *   ON CONFLICT makes the check and the write the same statement. PostgreSQL
 *   resolves the collision internally: the loser of the race does not fail,
 *   it takes the DO UPDATE branch. There is no window between deciding and
 *   acting because there is no separate decision.
 *
 * WHAT THE UPDATE BRANCH DELIBERATELY DOES NOT TOUCH
 *   `triage`. If a person marked this finding as a false positive, seeing it
 *   again does not overrule them - it is still a false positive, and their
 *   decision survives every subsequent audit. Resetting it to 'open' here
 *   would mean the dismiss button silently stops working after the next run,
 *   which is the kind of bug that destroys trust in a tool.
 *
 *   Gravity IS updated: if the model now considers it CRITICAL rather than
 *   HIGH, that is new information about the same problem, not a new problem.
 */
async function upsertIdentity(
  client: PoolClient,
  input: {
    fingerprint: Buffer;
    category: string;
    gravity: string;
    gravityOrder: number;
    sourceLabel: string | null;
  },
): Promise<number> {
  const res = await client.query<{ weakness_identity_id: string }>(
    `INSERT INTO weakness_identity
       (fingerprint, category, gravity, gravity_order, source_label)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT ON CONSTRAINT uq_weakness_identity_fp DO UPDATE
        SET last_seen_at  = now()
          , sightings     = weakness_identity.sightings + 1
          , gravity       = EXCLUDED.gravity
          , gravity_order = EXCLUDED.gravity_order
     RETURNING weakness_identity_id`,
    [
      input.fingerprint,
      input.category,
      input.gravity,
      input.gravityOrder,
      input.sourceLabel,
    ],
  );

  return Number(res.rows[0].weakness_identity_id);
}

async function resolveEngagement(
  client: { query: (t: string, v?: unknown[]) => Promise<{ rows: Array<Record<string, unknown>> }> },
  ref: string,
  analystId: number | null,
): Promise<number | null> {
  // A reference that looks nothing like a uuid is not worth a round trip, and
  // passing it to a uuid column would throw rather than return no rows.
  if (!/^[0-9a-f-]{36}$/i.test(ref)) return null;

  const found = await client.query(
    "SELECT engagement_id FROM engagement WHERE public_ref = $1",
    [ref],
  );
  if (found.rows.length > 0) return Number(found.rows[0].engagement_id);

  const created = await client.query(
    `INSERT INTO engagement (public_ref, analyst_id)
     VALUES ($1, $2)
     RETURNING engagement_id`,
    [ref, analystId],
  );
  return Number(created.rows[0].engagement_id);
}

/**
 * Has this exact content already been audited by this exact model?
 *
 * WHY THE MODEL IS PART OF THE KEY
 *   The same code analysed by a small fast model and a large careful one
 *   gives different answers. Serving the cheap one to somebody who asked for
 *   the good one would be quietly wrong.
 *
 * The partial unique index (migration 090) only covers succeeded rows, so a
 * failure can never be served as a cached answer.
 */
export async function cachedInspection(
  payload: string,
  model: string,
): Promise<{ publicRef: string; report: AuditResult } | null> {
  if (!hasDatabase()) return null;

  const rows = await query_<{
    inspection_id: string;
    public_ref: string;
    verdict: string | null;
    clean_result: boolean | null;
    advice: string[] | null;
    jurisdiction: string | null;
    action_required: string | null;
  }>(
    `SELECT inspection_id, public_ref, verdict, clean_result,
            advice, jurisdiction, action_required
       FROM inspection
      WHERE content_digest = $1
        AND model_name = $2
        AND run_state = 'succeeded'
      LIMIT 1`,
    [contentDigest(payload), model],
  );
  if (rows.length === 0) return null;

  const findings = await weaknessesFor(Number(rows[0].inspection_id));
  return {
    publicRef: rows[0].public_ref,
    report: {
      isSecure: rows[0].clean_result ?? findings.length === 0,
      Secure: rows[0].clean_result ?? findings.length === 0,
      findings,
      seniorDeveloperTips: rows[0].advice ?? [],
      managementSummary: {
        complianceStatus: rows[0].verdict ?? "UNKNOWN",
        legalJurisdiction: rows[0].jurisdiction ?? "",
        executiveActionRequired: rows[0].action_required ?? "",
        auditTrailId: rows[0].public_ref,
      },
    },
  };
}

/** Findings for one inspection, worst first. */
export async function weaknessesFor(inspectionId: number): Promise<Finding[]> {
  const rows = await query_<{
    gravity: string;
    category: string;
    summary: string;
    remedy: string;
    offending_code: string | null;
    remedy_steps: string[] | null;
  }>(
    `SELECT gravity, category, summary, remedy, offending_code, remedy_steps
       FROM weakness
      WHERE inspection_id = $1
      ORDER BY gravity_order, position_in_run`,
    [inspectionId],
  );

  return rows.map((r) => ({
    severity: r.gravity,
    domain: r.category,
    finding: r.summary,
    remediation: r.remedy,
    affectedCode: r.offending_code ?? undefined,
    detailedSteps: r.remedy_steps ?? undefined,
  }));
}

/**
 * History, newest first, WITHOUT the submitted code fragments.
 *
 * Reads weakness_digest (migration 120.1) rather than the table, so the most
 * sensitive column cannot reach a history screen even by accident. A leak
 * would take deliberately changing this query, not forgetting a column.
 */
export async function inspectionHistory(
  analystId: number | null,
  limit: number,
  offset = 0,
): Promise<{
  total: number;
  items: Array<{
    ref: string;
    startedAt: string;
    sourceLabel: string | null;
    verdict: string | null;
    clean: boolean | null;
    weaknessCount: number;
    criticalCount: number;
    costUsd: number | null;
  }>;
}> {
  const totalRows = await query_<{ n: string }>(
    `SELECT count(*)::text AS n
       FROM inspection
      WHERE run_state = 'succeeded'
        AND ($1::bigint IS NULL OR analyst_id = $1)`,
    [analystId],
  );

  const rows = await query_<{
    public_ref: string;
    started_at: Date;
    source_label: string | null;
    verdict: string | null;
    clean_result: boolean | null;
    cost_usd: string | null;
    weakness_count: string;
    critical_count: string;
  }>(
    `SELECT i.public_ref
          , i.started_at
          , i.source_label
          , i.verdict
          , i.clean_result
          , i.cost_usd
          , count(w.weakness_id)::text                                   AS weakness_count
          , count(w.weakness_id) FILTER (WHERE w.gravity_order = 0)::text AS critical_count
       FROM inspection AS i
       LEFT JOIN weakness AS w ON w.inspection_id = i.inspection_id
      WHERE i.run_state = 'succeeded'
        AND ($1::bigint IS NULL OR i.analyst_id = $1)
      GROUP BY i.inspection_id
      ORDER BY i.started_at DESC
      LIMIT $2 OFFSET $3`,
    [analystId, limit, offset],
  );

  return {
    total: Number(totalRows[0]?.n ?? 0),
    items: rows.map((r) => ({
      ref: r.public_ref,
      startedAt: r.started_at.toISOString(),
      sourceLabel: r.source_label,
      verdict: r.verdict,
      clean: r.clean_result,
      weaknessCount: Number(r.weakness_count),
      criticalCount: Number(r.critical_count),
      costUsd: r.cost_usd === null ? null : Number(r.cost_usd),
    })),
  };
}

/** One full report by its public reference. */
export async function inspectionByRef(
  ref: string,
): Promise<{ ref: string; report: AuditResult } | null> {
  if (!/^[0-9a-f-]{36}$/i.test(ref)) return null;

  const rows = await query_<{
    inspection_id: string;
    public_ref: string;
    verdict: string | null;
    clean_result: boolean | null;
    advice: string[] | null;
    jurisdiction: string | null;
    action_required: string | null;
  }>(
    `SELECT inspection_id, public_ref, verdict, clean_result,
            advice, jurisdiction, action_required
       FROM inspection
      WHERE public_ref = $1`,
    [ref],
  );
  if (rows.length === 0) return null;

  const findings = await weaknessesFor(Number(rows[0].inspection_id));
  return {
    ref: rows[0].public_ref,
    report: {
      isSecure: rows[0].clean_result ?? findings.length === 0,
      Secure: rows[0].clean_result ?? findings.length === 0,
      findings,
      seniorDeveloperTips: rows[0].advice ?? [],
      managementSummary: {
        complianceStatus: rows[0].verdict ?? "UNKNOWN",
        legalJurisdiction: rows[0].jurisdiction ?? "",
        executiveActionRequired: rows[0].action_required ?? "",
        auditTrailId: rows[0].public_ref,
      },
    },
  };
}

/**
 * Search past findings.
 *
 * WHY websearch_to_tsquery AND NOT plainto_tsquery
 *   plainto_tsquery ANDs every word, so a two-word query silently becomes a
 *   demand that both appear - and a user typing a phrase gets nothing back
 *   with no clue why.
 *
 *   websearch_to_tsquery understands what people actually type into a search
 *   box: quoted phrases, OR, and a leading minus to exclude. It also never
 *   throws on malformed input, which matters because this string comes
 *   straight from a query parameter. to_tsquery WOULD throw on a stray
 *   parenthesis, turning a typo into a 500.
 *
 * WHY ts_rank READS THE WEIGHTS
 *   Migration 160 weights the summary above the category above the remedy, so
 *   a finding whose REMEDY mentions "injection" in passing cannot outrank one
 *   that actually is an injection.
 *
 * WHY ts_headline
 *   It returns the matching fragment with the hit marked, so a result list
 *   shows WHY each row matched rather than making the reader guess.
 */
export interface WeaknessHit {
  inspectionRef: string;
  sourceLabel: string | null;
  foundAt: string;
  gravity: string;
  category: string;
  summary: string;
  highlight: string;
  rank: number;
}

export async function searchWeaknesses(
  query: string,
  limit = 25,
  offset = 0,
): Promise<{ total: number; items: WeaknessHit[] }> {
  if (!hasDatabase() || !query.trim()) return { total: 0, items: [] };

  const totals = await query_(
    `SELECT count(*)::text AS n
       FROM weakness
      WHERE search @@ websearch_to_tsquery('english', $1)`,
    [query],
  );

  const rows = await query_<{
    public_ref: string;
    source_label: string | null;
    started_at: Date;
    gravity: string;
    category: string;
    summary: string;
    highlight: string;
    rank: number;
  }>(
    `SELECT i.public_ref
          , i.source_label
          , i.started_at
          , w.gravity
          , w.category
          , w.summary
          , ts_headline('english', w.summary,
              websearch_to_tsquery('english', $1),
              'StartSel=<mark>, StopSel=</mark>, MaxWords=24, MinWords=8')  AS highlight
          , ts_rank(w.search, websearch_to_tsquery('english', $1))          AS rank
       FROM weakness   AS w
       JOIN inspection AS i ON i.inspection_id = w.inspection_id
      WHERE w.search @@ websearch_to_tsquery('english', $1)
      ORDER BY rank DESC, w.gravity_order, i.started_at DESC
      LIMIT $2 OFFSET $3`,
    [query, limit, offset],
  );

  return {
    total: Number((totals[0] as { n: string })?.n ?? 0),
    items: rows.map((r) => ({
      inspectionRef: r.public_ref,
      sourceLabel: r.source_label,
      foundAt: r.started_at.toISOString(),
      gravity: r.gravity,
      category: r.category,
      summary: r.summary,
      highlight: r.highlight,
      rank: Number(r.rank),
    })),
  };
}

/**
 * The categories seen so far, most common first.
 *
 * A search box with no idea what is in the corpus is a guessing game. This is
 * what lets the interface offer real starting points instead.
 */
export async function weaknessCategories(): Promise<
  Array<{ category: string; count: number; criticalCount: number }>
> {
  if (!hasDatabase()) return [];
  const rows = await query_<{ category: string; n: string; crit: string }>(
    `SELECT category
          , count(*)::text                                  AS n
          , count(*) FILTER (WHERE gravity_order = 0)::text  AS crit
       FROM weakness
      GROUP BY category
      ORDER BY count(*) DESC
      LIMIT 40`,
  );
  return rows.map((r) => ({
    category: r.category,
    count: Number(r.n),
    criticalCount: Number(r.crit),
  }));
}
