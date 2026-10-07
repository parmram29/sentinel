/**
 * Auto-remediation PRs (7.15) - the manifest edits and the orchestration
 * that turns a DependencyRemediation into an open pull request.
 *
 * The bump functions are pure and get plain unit tests. remediateDependency
 * is tested against a real local server standing in for GitHub, same
 * reasoning as github-client.test.ts and kev-nvd.test.ts - the thing worth
 * proving is the real sequence of calls (branch from the real base sha,
 * file written with the sha it was read with, PR opened against the branch
 * just created), not a mock that already assumes that sequence is correct.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  bumpNpmManifest,
  bumpRequirementsTxt,
  remediateDependency,
} from "../06-github/remediate.js";
import type { DependencyRemediation } from "../03-detect/dependency.js";

describe("7.15 bumpNpmManifest", () => {
  const pkg = JSON.stringify(
    { name: "app", dependencies: { lodash: "^4.17.15" }, devDependencies: { tap: "16.0.0" } },
    null,
    2,
  );

  it("bumps a direct dependency and keeps the range prefix", () => {
    const result = bumpNpmManifest(pkg, "lodash", "4.17.19");
    expect("content" in result).toBe(true);
    const doc = JSON.parse((result as { content: string }).content);
    expect(doc.dependencies.lodash).toBe("^4.17.19");
  });

  it("bumps a dependency with no range prefix without inventing one", () => {
    const result = bumpNpmManifest(pkg, "tap", "16.0.1");
    const doc = JSON.parse((result as { content: string }).content);
    expect(doc.devDependencies.tap).toBe("16.0.1");
  });

  it("refuses a package that is not a direct dependency", () => {
    const result = bumpNpmManifest(pkg, "not-listed", "1.0.0");
    expect(result).toEqual({
      error: "not-listed is not a direct dependency in package.json - it cannot be bumped by editing this file alone",
    });
  });

  it("refuses manifest content that is not valid JSON", () => {
    expect(bumpNpmManifest("{ not json", "lodash", "4.17.19")).toEqual({
      error: "package.json is not valid JSON",
    });
  });
});

describe("7.15 bumpRequirementsTxt", () => {
  it("bumps a plain pin, leaving the rest of the file untouched", () => {
    const result = bumpRequirementsTxt("flask==2.0.0\nrequests==2.31.0\n", "flask", "2.3.3");
    expect((result as { content: string }).content).toBe("flask==2.3.3\nrequests==2.31.0\n");
  });

  it("keeps extras when bumping", () => {
    const result = bumpRequirementsTxt("requests[security]==2.31.0", "requests", "2.32.0");
    expect((result as { content: string }).content).toBe("requests[security]==2.32.0");
  });

  it("keeps a trailing comment", () => {
    const result = bumpRequirementsTxt("flask==2.0.0  # pinned for CI", "flask", "2.3.3");
    expect((result as { content: string }).content).toBe("flask==2.3.3  # pinned for CI");
  });

  it("matches the package name case-insensitively, as pip does", () => {
    const result = bumpRequirementsTxt("Flask==2.0.0", "flask", "2.3.3");
    expect("content" in result).toBe(true);
  });

  it("refuses a package that is not pinned with ==", () => {
    expect(bumpRequirementsTxt("flask>=2.0.0", "flask", "2.3.3")).toEqual({
      error: "flask was not found pinned with == in requirements.txt",
    });
  });
});

let mock: Server;
let calls: Array<{ method: string; path: string; body: unknown }>;

beforeAll(async () => {
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    calls.push({ method: req.method, path: req.path, body: req.body });
    next();
  });

  app.get("/repos/:owner/:repo", (_req, res) => res.json({ default_branch: "main" }));
  app.get("/repos/:owner/:repo/git/ref/heads/main", (_req, res) =>
    res.json({ object: { sha: "basesha" } }),
  );
  app.post("/repos/:owner/:repo/git/refs", (_req, res) => res.status(201).json({}));
  app.get("/repos/:owner/:repo/contents/package.json", (_req, res) =>
    res.json({
      content: Buffer.from(
        JSON.stringify({ dependencies: { lodash: "^4.17.15" } }),
        "utf8",
      ).toString("base64"),
      encoding: "base64",
      sha: "pkgsha",
    }),
  );
  app.put("/repos/:owner/:repo/contents/package.json", (_req, res) =>
    res.status(200).json({ content: { sha: "newsha" } }),
  );
  app.post("/repos/:owner/:repo/pulls", (_req, res) =>
    res.status(201).json({ number: 7, html_url: "https://github.com/acme/widgets/pull/7" }),
  );

  mock = app.listen(0, "127.0.0.1");
  await new Promise((r) => mock.once("listening", r));
  process.env.GITHUB_API_URL = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => mock.close(() => r()));
  delete process.env.GITHUB_API_URL;
});

beforeEach(() => {
  calls = [];
});

const LODASH_FIX: DependencyRemediation = {
  package: "lodash",
  ecosystem: "npm",
  currentVersion: "4.17.15",
  fixedVersion: "4.17.19",
  transitive: false,
  advisoryId: "CVE-2020-8203",
};

describe("7.15 remediateDependency", () => {
  it("opens a PR carrying the bumped manifest, branched from the real base sha", async () => {
    const outcome = await remediateDependency("acme/widgets", LODASH_FIX, "test-token");

    expect(outcome).toEqual({
      ok: true,
      pr: { number: 7, htmlUrl: "https://github.com/acme/widgets/pull/7" },
      branch: "sentinel/fix-lodash-4.17.19",
    });

    const createRef = calls.find((c) => c.path === "/repos/acme/widgets/git/refs");
    expect(createRef?.body).toEqual({ ref: "refs/heads/sentinel/fix-lodash-4.17.19", sha: "basesha" });

    const putContent = calls.find(
      (c) => c.method === "PUT" && c.path === "/repos/acme/widgets/contents/package.json",
    );
    const written = JSON.parse(
      Buffer.from((putContent?.body as any).content, "base64").toString("utf8"),
    );
    expect(written.dependencies.lodash).toBe("^4.17.19");
    expect((putContent?.body as any).sha).toBe("pkgsha");

    const pr = calls.find((c) => c.path === "/repos/acme/widgets/pulls");
    expect((pr?.body as any).head).toBe("sentinel/fix-lodash-4.17.19");
    expect((pr?.body as any).base).toBe("main");
  });

  it("refuses a transitive npm dependency rather than guessing at a fix", async () => {
    const outcome = await remediateDependency(
      "acme/widgets",
      { ...LODASH_FIX, transitive: true },
      "test-token",
    );
    expect(outcome.ok).toBe(false);
    expect((outcome as { reason: string }).reason).toMatch(/transitive dependency/);

    // Refused before any GitHub call at all - no branch, no read, nothing.
    expect(calls).toHaveLength(0);
  });
});
