/**
 * The GitHub write primitives (7.15) - the mechanism under a fix PR.
 *
 * WHY A REAL HTTP SERVER, NOT A STUBBED fetch
 *   Same reasoning as kev-nvd.test.ts: the behaviour under test is what a
 *   real response shape decodes to and what a real error status does, and a
 *   hand-stubbed fetch would only test the stub. This speaks the real wire
 *   format - base64 content, the GitHub error body shape - over a socket.
 *
 * WHY createBranch's 422 CASE GETS ITS OWN TEST
 *   A "generate fix PR" click is not guaranteed to be the only one for that
 *   finding - the operator can click it twice, or two tabs can race. GitHub
 *   answers a ref that already exists with 422, and the only wrong thing to
 *   do with that specific status is treat it as a failure.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  GithubError,
  defaultBranch,
  branchHeadSha,
  createBranch,
  fileWithSha,
  putFile,
  createPullRequest,
  installationRepos,
  repoTree,
} from "../06-github/client.js";

let mock: Server;
let base: string;
let lastRequest: { method: string; path: string; body: unknown } | null;

beforeAll(async () => {
  const app = express();
  app.use(express.json());

  app.use((req, _res, next) => {
    lastRequest = { method: req.method, path: req.path, body: req.body };
    next();
  });

  app.get("/repos/:owner/:repo", (req, res) => {
    res.json({ default_branch: "main" });
  });

  app.get("/repos/:owner/:repo/git/ref/heads/:branch", (req, res) => {
    if (req.params.branch === "missing") return res.status(404).json({ message: "Not Found" });
    res.json({ object: { sha: "deadbeef" } });
  });

  app.post("/repos/:owner/:repo/git/refs", (req, res) => {
    if (req.body.ref === "refs/heads/already-exists") {
      return res.status(422).json({ message: "Reference already exists" });
    }
    res.status(201).json({ ref: req.body.ref });
  });

  app.get("/repos/:owner/:repo/contents/:path", (req, res) => {
    if (req.params.path === "missing.json") return res.status(404).json({ message: "Not Found" });
    res.json({
      content: Buffer.from('{"name":"demo"}', "utf8").toString("base64"),
      encoding: "base64",
      sha: "filesha123",
    });
  });

  app.put("/repos/:owner/:repo/contents/:path", (req, res) => {
    res.status(200).json({ content: { sha: "newfilesha" } });
  });

  app.post("/repos/:owner/:repo/pulls", (req, res) => {
    res.status(201).json({ number: 42, html_url: `https://github.com/${req.params.owner}/${req.params.repo}/pull/42` });
  });

  app.get("/repos/:owner/:repo/git/trees/:ref", (req, res) => {
    if (req.params.ref === "huge") {
      return res.json({
        tree: [{ path: "src/index.js", type: "blob", sha: "a", size: 10 }],
        truncated: true,
      });
    }
    res.json({
      tree: [
        { path: "src/index.js", type: "blob", sha: "a", size: 120 },
        { path: "src", type: "tree", sha: "b" },
        { path: "vendor/lib", type: "commit", sha: "c" },
      ],
      truncated: false,
    });
  });

  app.get("/installation/repositories", (req, res) => {
    res.json({
      repositories: [
        { full_name: "acme/widgets", default_branch: "main", private: true },
        { full_name: "acme/gadgets", default_branch: "trunk", private: false },
      ],
    });
  });

  mock = app.listen(0, "127.0.0.1");
  await new Promise((r) => mock.once("listening", r));
  base = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
  process.env.GITHUB_API_URL = base;
});

afterAll(async () => {
  await new Promise<void>((r) => mock.close(() => r()));
  delete process.env.GITHUB_API_URL;
});

beforeEach(() => {
  lastRequest = null;
});

const TOKEN = "test-token";

describe("7.15 reading repo and branch state", () => {
  it("reads the default branch", async () => {
    expect(await defaultBranch("acme/widgets", TOKEN)).toBe("main");
  });

  it("reads a branch's head sha", async () => {
    expect(await branchHeadSha("acme/widgets", "main", TOKEN)).toBe("deadbeef");
  });

  it("raises a GithubError for a branch that does not exist", async () => {
    await expect(branchHeadSha("acme/widgets", "missing", TOKEN)).rejects.toBeInstanceOf(
      GithubError,
    );
  });
});

describe("7.15 createBranch", () => {
  it("creates a ref under refs/heads", async () => {
    await createBranch("acme/widgets", "sentinel/fix-lodash", "deadbeef", TOKEN);
    expect(lastRequest).toMatchObject({
      method: "POST",
      path: "/repos/acme/widgets/git/refs",
      body: { ref: "refs/heads/sentinel/fix-lodash", sha: "deadbeef" },
    });
  });

  it("treats an already-existing branch as success, not failure", async () => {
    await expect(
      createBranch("acme/widgets", "already-exists", "deadbeef", TOKEN),
    ).resolves.toBeUndefined();
  });
});

describe("7.15 reading and writing a file", () => {
  it("decodes base64 content and returns the blob sha", async () => {
    const file = await fileWithSha("acme/widgets", "main", "package.json", TOKEN);
    expect(file).toEqual({ content: '{"name":"demo"}', sha: "filesha123" });
  });

  it("returns null for a file that does not exist, rather than throwing", async () => {
    expect(await fileWithSha("acme/widgets", "main", "missing.json", TOKEN)).toBeNull();
  });

  it("base64-encodes the new content and carries the prior sha forward", async () => {
    await putFile(
      "acme/widgets",
      "package.json",
      "sentinel/fix-lodash",
      "fix: bump lodash",
      '{"name":"demo","version":"2"}',
      "filesha123",
      TOKEN,
    );
    expect(lastRequest?.body).toEqual({
      message: "fix: bump lodash",
      content: Buffer.from('{"name":"demo","version":"2"}', "utf8").toString("base64"),
      sha: "filesha123",
      branch: "sentinel/fix-lodash",
    });
  });
});

describe("7.15 createPullRequest", () => {
  it("returns the PR number and URL GitHub assigned", async () => {
    const pr = await createPullRequest(
      "acme/widgets",
      "fix: bump lodash to 4.17.19",
      "sentinel/fix-lodash",
      "main",
      "Fixes CVE-2020-8203.",
      TOKEN,
    );
    expect(pr).toEqual({ number: 42, htmlUrl: "https://github.com/acme/widgets/pull/42" });
  });
});

describe("repoTree", () => {
  it("keeps only blob entries - directories and submodules are not files", async () => {
    const tree = await repoTree("acme/widgets", "main", TOKEN);
    expect(tree.files).toEqual([{ path: "src/index.js", size: 120 }]);
    expect(tree.truncated).toBe(false);
  });

  it("surfaces truncated rather than silently scanning a partial tree", async () => {
    const tree = await repoTree("acme/widgets", "huge", TOKEN);
    expect(tree.truncated).toBe(true);
  });
});

describe("7.15 installationRepos", () => {
  it("maps GitHub's snake_case fields to the shape the repo picker uses", async () => {
    const repos = await installationRepos(TOKEN);
    expect(repos).toEqual([
      { fullName: "acme/widgets", defaultBranch: "main", private: true },
      { fullName: "acme/gadgets", defaultBranch: "trunk", private: false },
    ]);
  });
});
