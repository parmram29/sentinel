
import { createHash } from "node:crypto";
import type { AuditResult, Finding } from "../../types.js";
import { hasDatabase, query as query_, transaction } from "./pool.js";
import { fingerprintOf } from "./fingerprint.js";
import type { PoolClient } from "pg";
import type { Ledger, LedgerStep } from "../06-ai/ledger.js";


const GRAVITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};


function gravityOrder(severity: string): number {
  return GRAVITY_ORDER[severity?.toUpperCase()] ?? 4;
}


function gravity(severity: string): string {
  const upper = severity?.toUpperCase();
  return upper in GRAVITY_ORDER ? upper : "INFO";
}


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

  // The signed-in tenant this inspection belongs to, or null for an
  // operator/self-hosted run. See 02-data/fingerprint.ts - this is the
  // field that keeps two tenants' identical findings from colliding.
  tenantId?: number | null;
  payload: string;
  sourceLabel?: string | null;
  provider: string;
  model: string;
  replyRoute: "tool" | "json";
  report: AuditResult;
  tokensSent: number;
  tokensReturned: number;
  costUsd: number;
  
  ledger?: Ledger;
}

export interface StoredInspection {
  inspectionId: number;
  publicRef: string;
}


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
         (engagement_id, analyst_id, tenant_id, content_digest, content_bytes,
          source_label, provider, model_name, reply_route, run_state, verdict,
          clean_result, tokens_sent, tokens_returned, cost_usd, advice,
          jurisdiction, action_required, finished_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'succeeded', $10, $11, $12, $13,
               $14, $15, $16, $17, now())
       RETURNING inspection_id, public_ref`,
      [
        engagementId,
        input.analystId ?? null,
        input.tenantId ?? null,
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

      
      const identityId = await upsertIdentity(client, {
        fingerprint: fingerprintOf({
          category,
          offendingCode: f.affectedCode,
          sourceLabel: input.sourceLabel,
          summary: f.finding,
          tenantId: input.tenantId,
        }),
        category,
        gravity: gravity(f.severity),
        gravityOrder: gravityOrder(f.severity),
        sourceLabel: input.sourceLabel ?? null,
        tenantId: input.tenantId ?? null,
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
          
          
          
          f.detector ?? "model",
          f.confidence ?? "probable",
          normaliseCwe(f.cwe),
        ],
      );
    }

    
    
    
    await recordSteps(client, inspectionId, input.ledger ?? []);

    return {
      inspectionId,
      publicRef: inspection.rows[0].public_ref,
    };
  });
}



async function upsertIdentity(
  client: PoolClient,
  input: {
    fingerprint: Buffer;
    category: string;
    gravity: string;
    gravityOrder: number;
    sourceLabel: string | null;
    tenantId: number | null;
  },
): Promise<number> {
  const res = await client.query<{ weakness_identity_id: string }>(
    `INSERT INTO weakness_identity
       (fingerprint, category, gravity, gravity_order, source_label, tenant_id)
     VALUES ($1, $2, $3, $4, $5, $6)

     -- Column list, not ON CONFLICT ON CONSTRAINT: migration 260 replaced
     -- uq_weakness_identity_fp with uq_weakness_identity_fp_tenant, a plain
     -- UNIQUE INDEX rather than a named constraint. ON CONFLICT (columns)
     -- infers whichever unique index matches - including one declared
     -- NULLS NOT DISTINCT - so this still merges correctly for both a
     -- tenant's own repeat sighting and a NULL-tenant one.
     ON CONFLICT (tenant_id, fingerprint) DO UPDATE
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
      input.tenantId,
    ],
  );

  return Number(res.rows[0].weakness_identity_id);
}

async function resolveEngagement(
  client: { query: (t: string, v?: unknown[]) => Promise<{ rows: Array<Record<string, unknown>> }> },
  ref: string,
  analystId: number | null,
): Promise<number | null> {
  
  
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


export async function cachedInspection(
  payload: string,
  model: string,
  tenantId: number | null = null,
): Promise<{ publicRef: string; report: AuditResult } | null> {
  if (!hasDatabase()) return null;

  // tenant_id is part of the lookup, not just the write path: without it, a
  // cache hit could hand one tenant another tenant's publicRef/advice for
  // byte-identical content - unlikely to leak anything the requester didn't
  // already have (it's their own submitted payload), but the response
  // would be attributed to the wrong inspection, which is wrong on its own.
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
        AND tenant_id IS NOT DISTINCT FROM $3
      LIMIT 1`,
    [contentDigest(payload), model, tenantId],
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


export async function weaknessesFor(inspectionId: number): Promise<Finding[]> {
  const rows = await query_<{
    gravity: string;
    category: string;
    summary: string;
    remedy: string;
    offending_code: string | null;
    remedy_steps: string[] | null;
    weakness_identity_id: string;
    triage: string | null;
  }>(
    // Joined to weakness_identity for weakness_identity_id/triage, not
    // just selected off weakness - a tenant's own history/triage screen
    // (7.7) needs both to let them act on a specific finding, and neither
    // existed on this read path before that screen needed them.
    `SELECT w.gravity, w.category, w.summary, w.remedy, w.offending_code, w.remedy_steps,
            w.weakness_identity_id, wi.triage
       FROM weakness          AS w
       JOIN weakness_identity AS wi ON wi.weakness_identity_id = w.weakness_identity_id
      WHERE w.inspection_id = $1
      ORDER BY w.gravity_order, w.position_in_run`,
    [inspectionId],
  );

  return rows.map((r) => ({
    severity: r.gravity,
    domain: r.category,
    finding: r.summary,
    remediation: r.remedy,
    affectedCode: r.offending_code ?? undefined,
    detailedSteps: r.remedy_steps ?? undefined,
    weaknessIdentityId: Number(r.weakness_identity_id),
    triage: r.triage,
  }));
}


export async function inspectionHistory(
  analystId: number | null,
  limit: number,
  offset = 0,

  // Separate from analystId, not folded into one "owner" parameter: the
  // operator-facing route (historyRoute) always passes analystId=null to
  // mean "show everything", while a tenant's own history has to mean
  // "show ONLY mine" - the two callers want opposite defaults from the
  // same kind of filter, which a shared parameter could not express
  // without one of them having to pass a value that looks like a lie.
  tenantId: number | null = null,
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
        AND ($1::bigint IS NULL OR analyst_id = $1)
        AND ($2::bigint IS NULL OR tenant_id  = $2)`,
    [analystId, tenantId],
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
        AND ($4::bigint IS NULL OR i.tenant_id  = $4)
      GROUP BY i.inspection_id
      ORDER BY i.started_at DESC
      LIMIT $2 OFFSET $3`,
    [analystId, limit, offset, tenantId],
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


export async function inspectionByRef(
  ref: string,

  // Same reasoning as inspectionHistory's tenantId parameter: the
  // operator-facing historyItemRoute always passes null (no filter, every
  // inspection is reachable), while the tenant-facing route must refuse a
  // ref that is not theirs - 404, not a leak of another tenant's report.
  tenantId: number | null = null,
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
      WHERE public_ref = $1
        AND ($2::bigint IS NULL OR tenant_id = $2)`,
    [ref, tenantId],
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


export interface LedgerStageHealth {
  stage: string;
  ran: number;
  off: number;
  skipped: number;
  failed: number;
}

// Answers the question inspection_step (200) exists to answer cheaply: how
// often, over the window, did each pipeline stage actually run versus sit
// off or fail - a report with zero dependency findings reads very
// differently once this shows "off" 40 times in a row for that stage.
export async function ledgerStageHealth(
  days: number,
): Promise<LedgerStageHealth[]> {
  if (!hasDatabase()) return [];

  const rows = await query_<{
    stage: string;
    outcome: string;
    n: string;
  }>(
    `SELECT s.stage, s.outcome, count(*)::text AS n
       FROM inspection_step AS s
       JOIN inspection       AS i ON i.inspection_id = s.inspection_id
      WHERE i.started_at >= now() - ($1 || ' days')::interval
      GROUP BY s.stage, s.outcome`,
    [days],
  );

  const byStage = new Map<string, LedgerStageHealth>();
  for (const r of rows) {
    const entry =
      byStage.get(r.stage) ??
      byStage
        .set(r.stage, { stage: r.stage, ran: 0, off: 0, skipped: 0, failed: 0 })
        .get(r.stage)!;
    const n = Number(r.n);
    if (r.outcome === "ran") entry.ran += n;
    else if (r.outcome === "off") entry.off += n;
    else if (r.outcome === "skipped") entry.skipped += n;
    else if (r.outcome === "failed") entry.failed += n;
  }
  return [...byStage.values()].sort((a, b) => a.stage.localeCompare(b.stage));
}
