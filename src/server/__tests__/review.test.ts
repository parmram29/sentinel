/**
 * Composing a pull request review (sections 6.6 and 6.7).
 *
 * WHAT THESE PROVE
 *   The value of this layer is SUBTRACTION. Every test below is about
 *   something that must NOT reach a reviewer, or about a status the tool is
 *   not entitled to set.
 *
 * ON THE MOCK
 *   A local server speaking the GitHub REST shape. Asserting against the real
 *   API would need a live repository, a token in CI, and would leave test
 *   comments on somebody's pull requests.
 */
import express from "express";
import type { Server } from "http";
import type { AddressInfo } from "net";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { publishReview, type FileFindings } from "../06-github/review.js";
import type { ChangedFile } from "../03-detect/diff.js";
import type { Finding } from "../../types.js";
import { fingerprintOf } from "../02-data/fingerprint.js";
import { hasDatabase, query } from "../02-data/pool.js";

let gh: Server;
let reviews: any[] = [];
let statuses: any[] = [];

beforeAll(async () => {
  const app = express();
  app.use(express.json());

  app.post("/repos/:owner/:repo/pulls/:n/reviews", (req, res) => {
    reviews.push(req.body);
    res.json({ id: 1 });
  });

  app.post("/repos/:owner/:repo/statuses/:sha", (req, res) => {
    statuses.push(req.body);
    res.json({ id: 1 });
  });

  gh = app.listen(0, "127.0.0.1");
  await new Promise((r) => gh.once("listening", r));

  process.env.GITHUB_API_URL = `http://127.0.0.1:${(gh.address() as AddressInfo).port}`;
  process.env.GITHUB_TOKEN = "test-token";
});

afterAll(async () => {
  await new Promise<void>((r) => gh.close(() => r()));
});

beforeEach(() => {
  reviews = [];
  statuses = [];
});

const finding = (over: Partial<Finding> = {}): Finding => ({
  finding: "User input concatenated into a query",
  domain: "SQL Injection",
  severity: "High",
  remediation: "Use a parameterised query",
  affectedCode: "db.query(sql + id)",
  cwe: "CWE-89",
  lineStart: 11,
  lineEnd: 11,
  confidence: "probable",
  detector: "model",
  ...over,
});

const changed = (path: string, lines: number[]): ChangedFile => ({
  path,
  changedLines: new Set(lines),
});

const run = (files: FileFindings[], diff: ChangedFile[]) =>
  publishReview("acme/app", 7, "abc123", files, diff);

describe("6.7 only the changed lines are annotated", () => {
  it("comments on a finding the author introduced", async () => {
    const out = await run(
      [{ path: "src/api.js", findings: [finding({ lineStart: 11 })] }],
      [changed("src/api.js", [10, 11, 12])],
    );

    expect(out.posted).toBe(1);
    expect(reviews[0].comments).toHaveLength(1);
    expect(reviews[0].comments[0]).toMatchObject({
      path: "src/api.js",
      line: 11,
      side: "RIGHT",
    });
  });

  it("says nothing about code this pull request did not touch", async () => {
    // The reviewer opened a one-line change. Forty comments about code they
    // did not write is how a review bot gets muted, and the one comment that
    // mattered goes unread with the rest.
    const out = await run(
      [{ path: "src/api.js", findings: [finding({ lineStart: 400 })] }],
      [changed("src/api.js", [10, 11, 12])],
    );

    expect(out.posted).toBe(0);
    expect(out.outsideDiff).toBe(1);
    expect(reviews[0].comments).toHaveLength(0);
  });

  it("ignores a file the diff never mentions", async () => {
    const out = await run(
      [{ path: "src/other.js", findings: [finding()] }],
      [changed("src/api.js", [11])],
    );
    expect(out.posted).toBe(0);
    expect(out.outsideDiff).toBe(1);
  });

  it("still reports how much it held back", async () => {
    // Silence with no explanation reads as the tool not having run.
    const out = await run(
      [
        {
          path: "src/api.js",
          findings: [finding({ lineStart: 11 }), finding({ lineStart: 400 })],
        },
      ],
      [changed("src/api.js", [11])],
    );

    expect(out.posted).toBe(1);
    expect(out.outsideDiff).toBe(1);
    expect(reviews[0].body).toMatch(/did not touch/);
  });
});

describe("6.7 what the commit status is allowed to claim", () => {
  it("fails on a mechanically verified finding", async () => {
    // A committed credential is not a matter of opinion, so blocking on it is
    // defensible to the person it blocks.
    await run(
      [
        {
          path: "src/config.js",
          findings: [
            finding({
              confidence: "certain",
              detector: "secret",
              domain: "Hardcoded Secret",
              severity: "Critical",
              cwe: "CWE-798",
            }),
          ],
        },
      ],
      [changed("src/config.js", [11])],
    );

    expect(statuses[0].state).toBe("failure");
    expect(statuses[0].context).toBe("sentinel/audit");
  });

  it("passes when the only findings are the model's opinions", async () => {
    // This project publishes its own precision, so it knows these are
    // sometimes wrong. Failing a build on one means the first false positive
    // costs somebody an afternoon and the second gets the check marked
    // not-required for ever.
    await run(
      [{ path: "src/api.js", findings: [finding({ confidence: "probable" })] }],
      [changed("src/api.js", [11])],
    );

    expect(statuses[0].state).toBe("success");
    // The finding is still raised. It just does not block.
    expect(reviews[0].comments).toHaveLength(1);
  });

  it("passes cleanly when there is nothing on the changed lines", async () => {
    await run([{ path: "src/api.js", findings: [] }], [changed("src/api.js", [11])]);

    expect(statuses[0].state).toBe("success");
    expect(reviews[0].body).toMatch(/found nothing new/);
  });

  it("keeps the description inside GitHub's silent 140 character limit", async () => {
    await run(
      [{ path: "src/api.js", findings: [finding()] }],
      [changed("src/api.js", [11])],
    );
    expect(statuses[0].description.length).toBeLessThanOrEqual(139);
  });
});

describe("6.7 the comment says how much to trust it", () => {
  it("marks a verified finding as verified", async () => {
    await run(
      [
        {
          path: "src/config.js",
          findings: [finding({ confidence: "certain", detector: "secret" })],
        },
      ],
      [changed("src/config.js", [11])],
    );

    expect(reviews[0].comments[0].body).toMatch(/Verified mechanically/);
  });

  it("admits when a finding is an assessment", async () => {
    // A comment that states an opinion as a fact is how an argument starts.
    await run(
      [{ path: "src/api.js", findings: [finding({ confidence: "probable" })] }],
      [changed("src/api.js", [11])],
    );

    expect(reviews[0].comments[0].body).toMatch(/may be wrong/);
  });

  it("carries the CWE and a short fingerprint", async () => {
    await run(
      [{ path: "src/api.js", findings: [finding()] }],
      [changed("src/api.js", [11])],
    );

    const body = reviews[0].comments[0].body;
    expect(body).toContain("CWE-89");
    expect(body).toMatch(/Sentinel [0-9a-f]{12}/);
  });
});

describe("6.7 one review, not twenty comments", () => {
  it("posts every comment in a single review", async () => {
    // One notification for the reviewer, one call that cannot half-succeed,
    // and no burst of requests for GitHub to throttle.
    await run(
      [
        {
          path: "src/api.js",
          findings: [
            finding({ lineStart: 11 }),
            finding({ lineStart: 12, affectedCode: "other" }),
          ],
        },
      ],
      [changed("src/api.js", [11, 12])],
    );

    expect(reviews).toHaveLength(1);
    expect(reviews[0].comments).toHaveLength(2);
  });

  it("comments rather than demanding changes", async () => {
    // A tool that blocks a merge on its own judgement gets removed the first
    // time it is wrong.
    await run(
      [{ path: "src/api.js", findings: [finding()] }],
      [changed("src/api.js", [11])],
    );
    expect(reviews[0].event).toBe("COMMENT");
  });

  it("anchors the review to the commit it audited", async () => {
    // Without this the comments attach to whatever is current, which may be
    // a later push whose lines have moved.
    await run(
      [{ path: "src/api.js", findings: [finding()] }],
      [changed("src/api.js", [11])],
    );
    expect(reviews[0].commit_id).toBe("abc123");
  });
});

describe("6.7 informational findings stay out of the way", () => {
  it("does not interrupt a review for an INFO finding", async () => {
    const out = await run(
      [
        {
          path: "src/api.js",
          findings: [finding({ severity: "Informational" })],
        },
      ],
      [changed("src/api.js", [11])],
    );

    expect(out.posted).toBe(0);
    expect(reviews[0].comments).toHaveLength(0);
  });
});

/**
 * The suppression filter, against a real database.
 *
 * The tests above run without one, so hasDatabase() is false and suppressed()
 * returns an empty set - meaning they never exercise the filter at all. This
 * block is the one that proves a dismissal actually holds, which is the
 * property that decides whether anybody trusts the dismiss button.
 */
describe("6.7 a dismissal holds across pushes", () => {
  const RUN = hasDatabase() ? it : it.skip;

  // Rows written here outlive the process. Without this, one run's fixtures
  // become the next run's mysterious failures.
  const planted: Buffer[] = [];
  afterEach(async () => {
    if (!hasDatabase() || planted.length === 0) return;
    await query("DELETE FROM weakness_identity WHERE fingerprint = ANY($1::bytea[])", [
      planted.splice(0),
    ]);
  });

  RUN("never repeats a finding somebody marked as a false positive", async () => {
    // Distinct offending code, so this row cannot suppress the shared fixture
    // used by every other test in this file. The first version reused the
    // default and silently muted six of them - and because the row outlived
    // the run, it muted them on the NEXT run too.
    const f = finding({ lineStart: 11, affectedCode: "dismissed-fixture-code" });
    const fp = fingerprintOf({
      category: f.domain,
      offendingCode: f.affectedCode,
      sourceLabel: "src/api.js",
      summary: f.finding,
    });

    await query("DELETE FROM weakness_identity WHERE fingerprint = $1", [fp]);
    await query(
      `INSERT INTO weakness_identity
         (fingerprint, category, gravity, gravity_order, triage, triaged_at)
       VALUES ($1, $2, 'HIGH', 1, 'false_positive', now())`,
      [fp, f.domain],
    );
    planted.push(fp);

    const out = await run(
      [{ path: "src/api.js", findings: [f] }],
      [changed("src/api.js", [11])],
    );

    expect(out.posted).toBe(0);
    expect(out.suppressed).toBe(1);
    expect(reviews[0].comments).toHaveLength(0);
    // Said once, quietly, so the silence is explained.
    expect(reviews[0].body).toMatch(/previously dismissed/);
  });

  RUN("respects an accepted risk the same way", async () => {
    // 'accepted' means real, understood, deliberately not being fixed. Raising
    // it again every push is nagging about a decision already made.
    const f = finding({ lineStart: 11, affectedCode: "accepted-risk-code" });
    const fp = fingerprintOf({
      category: f.domain,
      offendingCode: f.affectedCode,
      sourceLabel: "src/api.js",
      summary: f.finding,
    });

    await query("DELETE FROM weakness_identity WHERE fingerprint = $1", [fp]);
    await query(
      `INSERT INTO weakness_identity
         (fingerprint, category, gravity, gravity_order, triage, triaged_at)
       VALUES ($1, $2, 'HIGH', 1, 'accepted', now())`,
      [fp, f.domain],
    );
    planted.push(fp);

    const out = await run(
      [{ path: "src/api.js", findings: [f] }],
      [changed("src/api.js", [11])],
    );
    expect(out.posted).toBe(0);
  });

  RUN("still raises a finding that is merely open", async () => {
    // 'open' means nobody has looked at it. That is not a decision, so it
    // must not silence anything.
    const f = finding({ lineStart: 11, affectedCode: "still-open-code" });
    const fp = fingerprintOf({
      category: f.domain,
      offendingCode: f.affectedCode,
      sourceLabel: "src/api.js",
      summary: f.finding,
    });

    await query("DELETE FROM weakness_identity WHERE fingerprint = $1", [fp]);
    await query(
      `INSERT INTO weakness_identity
         (fingerprint, category, gravity, gravity_order)
       VALUES ($1, $2, 'HIGH', 1)`,
      [fp, f.domain],
    );
    planted.push(fp);

    const out = await run(
      [{ path: "src/api.js", findings: [f] }],
      [changed("src/api.js", [11])],
    );
    expect(out.posted).toBe(1);
  });
});
