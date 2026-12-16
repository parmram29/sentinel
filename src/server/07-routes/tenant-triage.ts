
/**
 * ===========================================================================
 *  TENANT TRIAGE (7.x) - a tenant dismissing or accepting their own finding
 * ===========================================================================
 *
 *  WHY THIS IS THE FIRST PRODUCTION ROUTE THAT WRITES triage AT ALL
 *    weakness_identity.triage (180) and the triage_queue view have existed
 *    since that migration, but nothing before this route let anyone set
 *    it outside a test calling UPDATE directly. This is that route for
 *    tenants; an operator-facing equivalent does not exist yet either.
 *
 *  WHY ONLY false_positive AND accepted, NOT THE OTHER THREE STATES
 *    'confirmed' and 'fixed' describe an analyst's judgement about the
 *    pipeline's own accuracy and a follow-up audit's own finding (or lack
 *    of one), not a decision a tenant makes about their code. 'open' is
 *    the absence of a decision, never something to set TO. The two this
 *    route accepts are exactly the two a person looking at their own
 *    finding actually decides.
 *
 *  WHY THE UPDATE IS SCOPED TO tenant_id, NOT JUST weakness_identity_id
 *    This is the entire reason multi-tenancy needed a tenant dimension on
 *    this table in the first place (02-data/fingerprint.ts, migration
 *    260): without it, a tenant could triage - or even just discover the
 *    existence of - an identity row that belongs to someone else's
 *    audit. WHERE ... AND tenant_id = $2 makes a cross-tenant id simply
 *    not match any row, the same "wrong table, not wrong column" safety
 *    margin the rest of this phase relies on.
 *
 *  WHY 404, NOT 403, FOR SOMEONE ELSE'S FINDING
 *    Same reasoning as auth.ts's one message for a wrong password and a
 *    missing account: a 403 would confirm the id exists and belongs to
 *    someone else, which is itself information a tenant has no business
 *    learning about another tenant's audits.
 *
 *  RESUME(tenant-triage-attribution) KNOWN
 *    triaged_by (180) is a bigint FOREIGN KEY to analyst(analyst_id) -
 *    there is no column that can name WHICH tenant made a triage
 *    decision, only which analyst. This route leaves triaged_by NULL
 *    rather than invent a value or widen the column's meaning. The
 *    audit trail still answers "was this dismissed" and "when", just
 *    not "by which of this tenant's own collaborators" - there is only
 *    one tenant per account today, so that question has no second
 *    answer to lose yet. Revisit if a tenant ever has more than one
 *    identity acting on its behalf (a team, not a single GitHub login) -
 *    until then, widening triaged_by's meaning would be speculative.
 *
 *  EDIT THIS FILE WHEN
 *    - an operator-facing triage route is built - check whether it can
 *      reuse this one's validation rather than duplicating it.
 */
import type { Request, Response } from "express";
import { query } from "../02-data/pool.js";

const VALID_TENANT_TRIAGE = new Set(["false_positive", "accepted"]);
const MAX_NOTE_LENGTH = 1000;

export async function tenantTriageRoute(req: Request, res: Response) {
  const tenantId = req.tenant!.tenantId;

  const weaknessIdentityId = Number(req.params.id);
  if (!Number.isInteger(weaknessIdentityId) || weaknessIdentityId <= 0) {
    return res.status(400).json({ error: "Invalid weakness id." });
  }

  const triage = typeof req.body?.triage === "string" ? req.body.triage : "";
  if (!VALID_TENANT_TRIAGE.has(triage)) {
    return res.status(400).json({
      error: `triage must be one of: ${Array.from(VALID_TENANT_TRIAGE).join(", ")}.`,
    });
  }

  const note =
    typeof req.body?.note === "string" ? req.body.note.slice(0, MAX_NOTE_LENGTH) : null;

  const rows = await query<{ weakness_identity_id: string }>(
    `UPDATE weakness_identity
        SET triage      = $1
          , triage_note = $2
          , triaged_at  = now()
      WHERE weakness_identity_id = $3
        AND tenant_id             = $4
    RETURNING weakness_identity_id`,
    [triage, note, weaknessIdentityId, tenantId],
  );

  if (rows.length === 0) {
    return res.status(404).json({ error: "No such finding." });
  }

  res.json({ weaknessIdentityId, triage });
}
