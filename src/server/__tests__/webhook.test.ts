/**
 * The GitHub webhook route (webhook.ts) - signature verification, and the
 * push-event credential resolution closing RESUME(github-app-push-token).
 *
 * WHY THIS FILE DID NOT EXIST BEFORE
 * webhookRoute had no test at all. Fixing the push-token gap without
 * covering it first would have left the fix itself just as unverified as
 * the bug was - the exact "a check that did not run must never look like
 * a check that passed" mistake the rest of this codebase is careful about.
 *
 * WHY A REAL HTTP SERVER FOR THE GITHUB SIDE
 * Same reasoning as github-client.test.ts and app-auth.test.ts: the real
 * behaviour under test is which Authorization header actually reaches
 * GitHub's Contents API for a given payload shape, which a stubbed fetch
 * cannot show.
 *
 * WHY THESE TESTS DO NOT NEED A DATABASE
 * enqueueAudit degrades to returning null with no DATABASE_URL, the same
 * "best effort, never fatal" pattern used elsewhere in this codebase - the
 * push path still runs the full credential-resolution and file-fetch logic
 * first and only fails to enqueue at the very end, which is far enough to
 * prove this fix without standing up Postgres for it.
 */
import crypto from "crypto";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { webhookRoute } from "../07-routes/webhook.js";

const SECRET = "test-webhook-secret";

function sign(body: Buffer): string {
  return "sha256=" + crypto.createHmac("sha256", SECRET).update(body).digest("hex");
}

function freshKeypair(): string {
  return crypto
    .generateKeyPairSync("rsa", { modulusLength: 2048 })
    .privateKey.export({ type: "pkcs1", format: "pem" })
    .toString();
}

let app: ReturnType<typeof express>;
let server: Server;
let base: string;

beforeAll(async () => {
  app = express();
  app.post("/api/webhook", express.raw({ type: "application/json" }), webhookRoute);
  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

beforeEach(() => {
  process.env.GITHUB_WEBHOOK_SECRET = SECRET;
});

afterEach(() => {
  delete process.env.GITHUB_WEBHOOK_SECRET;
  delete process.env.GITHUB_TOKEN;
  delete process.env.GITHUB_APP_ID;
  delete process.env.GITHUB_APP_PRIVATE_KEY;
  delete process.env.GITHUB_API_URL;
});

function send(body: object, event: string, signature?: string) {
  const raw = Buffer.from(JSON.stringify(body));
  return fetch(`${base}/api/webhook`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-github-event": event,
      ...(signature !== undefined ? { "x-hub-signature-256": signature } : {}),
    },
    body: raw,
  });
}

describe("7.15 webhook signature verification", () => {
  it("refuses a request with no signature", async () => {
    const res = await send({ action: "deleted" }, "installation");
    expect(res.status).toBe(401);
  });

  it("refuses a request with a wrong signature", async () => {
    const res = await fetch(`${base}/api/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "installation",
        "x-hub-signature-256": "sha256=0000000000000000000000000000000000000000000000000000000000000000",
      },
      body: Buffer.from(JSON.stringify({ action: "deleted" })),
    });
    expect(res.status).toBe(401);
  });

  it("accepts a correctly signed request", async () => {
    const body = { action: "deleted", installation: { id: 1 } };
    const raw = Buffer.from(JSON.stringify(body));
    const res = await fetch(`${base}/api/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "installation",
        "x-hub-signature-256": sign(raw),
      },
      body: raw,
    });
    expect(res.status).toBe(200);
  });
});

describe("7.15 push-event credential resolution (RESUME(github-app-push-token))", () => {
  let mock: Server;
  let mockBase: string;
  let lastAuthHeader: string | undefined;
  let contentsRequests: number;

  beforeAll(async () => {
    const gh = express();
    gh.post("/app/installations/:id/access_tokens", (req, res) => {
      res.status(201).json({
        token: `installation-token-${req.params.id}`,
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
      });
    });
    // Wildcard, not :path - the push payload's file is "src/app.ts", a
    // nested path, and a plain :path segment parameter does not span the
    // "/" in it under Express 4's router.
    gh.get("/repos/:owner/:repo/contents/*", (req, res) => {
      contentsRequests++;
      lastAuthHeader = req.headers.authorization as string | undefined;
      res.json({
        content: Buffer.from("console.log(1)").toString("base64"),
        encoding: "base64",
        sha: "filesha",
      });
    });
    mock = gh.listen(0, "127.0.0.1");
    await new Promise((r) => mock.once("listening", r));
    mockBase = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((r) => mock.close(() => r()));
  });

  beforeEach(() => {
    contentsRequests = 0;
    lastAuthHeader = undefined;
    process.env.GITHUB_API_URL = mockBase;
  });

  function pushPayload(extra: Record<string, unknown> = {}) {
    return {
      ref: "refs/heads/main",
      after: "abc123def456",
      repository: { full_name: "acme/widgets" },
      pusher: { name: "mark" },
      commits: [{ added: ["src/app.ts"], modified: [] }],
      ...extra,
    };
  }

  it("skips cleanly, with no credential available at all", async () => {
    const body = pushPayload();
    const raw = Buffer.from(JSON.stringify(body));
    const res = await fetch(`${base}/api/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "push",
        "x-hub-signature-256": sign(raw),
      },
      body: raw,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ message: "No GitHub credential configured." });
    expect(contentsRequests).toBe(0);
  });

  it("refuses with no signature even for a push event", async () => {
    const res = await send(pushPayload(), "push");
    expect(res.status).toBe(401);
  });

  it("fetches with the legacy GITHUB_TOKEN when no installation is on the payload", async () => {
    process.env.GITHUB_TOKEN = "legacy-pat-123";
    const body = pushPayload();
    const raw = Buffer.from(JSON.stringify(body));
    const res = await fetch(`${base}/api/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "push",
        "x-hub-signature-256": sign(raw),
      },
      body: raw,
    });
    expect(res.status).toBe(200);
    expect(contentsRequests).toBe(1);
    expect(lastAuthHeader).toBe("Bearer legacy-pat-123");
  });

  it("fetches with a per-installation token when the payload names one, even with no legacy token configured", async () => {
    process.env.GITHUB_APP_ID = "55000";
    process.env.GITHUB_APP_PRIVATE_KEY = freshKeypair();
    const body = pushPayload({ installation: { id: 777 } });
    const raw = Buffer.from(JSON.stringify(body));
    const res = await fetch(`${base}/api/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "push",
        "x-hub-signature-256": sign(raw),
      },
      body: raw,
    });
    expect(res.status).toBe(200);
    expect(contentsRequests).toBe(1);
    expect(lastAuthHeader).toBe("Bearer installation-token-777");
  });

  it("prefers the installation token over a legacy GITHUB_TOKEN when both are available", async () => {
    process.env.GITHUB_TOKEN = "legacy-pat-should-not-be-used";
    process.env.GITHUB_APP_ID = "55000";
    process.env.GITHUB_APP_PRIVATE_KEY = freshKeypair();
    const body = pushPayload({ installation: { id: 888 } });
    const raw = Buffer.from(JSON.stringify(body));
    const res = await fetch(`${base}/api/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "push",
        "x-hub-signature-256": sign(raw),
      },
      body: raw,
    });
    expect(res.status).toBe(200);
    expect(lastAuthHeader).toBe("Bearer installation-token-888");
  });
});
