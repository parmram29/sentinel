/**
 * The challenge, against a real verifier over a real socket (3.16).
 *
 * WHY A REAL SERVER AND NOT A STUBBED fetch
 *   The same argument the NVD and audit end-to-end tests make. What is under
 *   test is the behaviour on a 403, on a timeout, and on a body whose shape
 *   is not what was expected, and a hand-stubbed fetch tests the stub.
 *
 * WHY THE FAILURE CASES OUTNUMBER THE SUCCESS CASE
 *   Every one of them refuses a request from a person who did nothing wrong,
 *   so the interesting question is never "does a valid token pass" - it is
 *   what happens when Cloudflare is slow, unreachable, or unhappy.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

let verifier: Server;
let calls: Array<{ secret: string; response: string; remoteip?: string }> = [];

/** What the mock Cloudflare does next. */
let mode: "pass" | "fail" | "down" | "hang" = "pass";

beforeAll(async () => {
  const mock = express();
  mock.use(express.urlencoded({ extended: false }));

  mock.post("/siteverify", (req, res) => {
    calls.push(req.body);

    if (mode === "down") return res.status(500).send("upstream error");
    // Never answers. The client's own timeout has to end this.
    if (mode === "hang") return;
    if (mode === "fail")
      return res.json({ success: false, "error-codes": ["invalid-input-response"] });

    return res.json({ success: true, challenge_ts: new Date().toISOString() });
  });

  verifier = mock.listen(0, "127.0.0.1");
  await new Promise((r) => verifier.once("listening", r));
  const { port } = verifier.address() as AddressInfo;

  process.env.TURNSTILE_VERIFY_URL = `http://127.0.0.1:${port}/siteverify`;
  process.env.TURNSTILE_TIMEOUT_MS = "300";
});

afterAll(async () => {
  for (const s of started) await new Promise((r) => s.close(r));
  await new Promise((r) => verifier.close(r));
});

beforeEach(() => {
  calls = [];
  mode = "pass";
  delete process.env.TURNSTILE_SECRET_KEY;
  delete process.env.TURNSTILE_SITE_KEY;
});

/**
 * A tiny app with one guard on it, listening on a real socket.
 *
 * A real server and fetch rather than an in-process harness, because that is
 * how every other integration test here drives an app - and because a header
 * that survives a socket is a header the browser will actually send.
 */
const started: Server[] = [];

async function guardedServer(kind: "always" | "public-only", isPublic?: boolean) {
  const { requireHuman, requireHumanIfPublic } = await import("../03-security/captcha.js");

  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    if (isPublic !== undefined) req.isPublic = isPublic;
    next();
  });
  app.post(
    "/guarded",
    kind === "always" ? requireHuman("test") : requireHumanIfPublic("test"),
    (_req, res) => res.json({ ok: true }),
  );

  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  started.push(server);
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/guarded`;
}

/** POST with an optional token, in the header or the body. */
function post(url: string, opts: { header?: string; body?: unknown } = {}) {
  return fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(opts.header ? { "X-Captcha-Token": opts.header } : {}),
    },
    body: JSON.stringify(opts.body ?? {}),
  });
}

describe("3.16 the challenge is absent unless configured", () => {
  it("lets everything through with no secret set", async () => {
    // THE DEFAULT, AND THE ONE MOST INSTALLS RUN. An offline machine must be
    // able to log in, and the test suite must not need Cloudflare.
    const url = await guardedServer("always");
    expect((await post(url)).status).toBe(200);
    expect(calls).toHaveLength(0);
  });

  it("does not even ask when the secret is blank rather than absent", async () => {
    // A blank line in .env is an empty STRING, which is defined - the exact
    // trap envStr exists for (1.1). Blank must mean off, not "verify against
    // an empty secret", which would refuse every request.
    process.env.TURNSTILE_SECRET_KEY = "";
    const url = await guardedServer("always");
    expect((await post(url)).status).toBe(200);
    expect(calls).toHaveLength(0);
  });
});

describe("3.16 with a challenge configured", () => {
  beforeEach(() => {
    process.env.TURNSTILE_SECRET_KEY = "test-secret";
    process.env.TURNSTILE_SITE_KEY = "test-site";
  });

  it("accepts a token the verifier approves, and sends the secret from .env", async () => {
    const url = await guardedServer("always");
    expect((await post(url, { header: "good" })).status).toBe(200);

    expect(calls).toHaveLength(1);
    expect(calls[0].secret).toBe("test-secret");
    expect(calls[0].response).toBe("good");
  });

  it("accepts the token in the body as well as the header", async () => {
    const url = await guardedServer("always");
    expect((await post(url, { body: { captchaToken: "good" } })).status).toBe(200);
    expect(calls[0].response).toBe("good");
  });

  it("refuses a request with no token, without calling the verifier", async () => {
    const url = await guardedServer("always");
    const res = await post(url);
    expect(res.status).toBe(403);
    expect((await res.json()).captchaRequired).toBe(true);
    // No round trip for a token that is definitionally invalid.
    expect(calls).toHaveLength(0);
  });

  it("refuses a token the verifier rejects", async () => {
    mode = "fail";
    const url = await guardedServer("always");
    expect((await post(url, { header: "forged" })).status).toBe(403);
  });

  it("FAILS CLOSED when the verifier errors", async () => {
    // Failing open would mean anybody who can break one outbound request -
    // or who simply waits for an outage - turns the check off. That is the
    // fail-open bug this project already fixed once in its IP guards.
    mode = "down";
    const url = await guardedServer("always");
    expect((await post(url, { header: "good" })).status).toBe(403);
  });

  it("FAILS CLOSED when the verifier never answers", async () => {
    mode = "hang";
    const url = await guardedServer("always");
    expect((await post(url, { header: "good" })).status).toBe(403);
  }, 10_000);

  it("refuses everything, loudly, when the site key is missing", async () => {
    // A secret with no site key means the widget cannot render, so no visitor
    // can obtain a token. Silently disabling the check instead would turn one
    // typo into an unprotected demo, so this is a 503 that names the setting.
    delete process.env.TURNSTILE_SITE_KEY;
    const url = await guardedServer("always");
    const res = await post(url, { header: "good" });
    expect(res.status).toBe(503);
    expect((await res.json()).error).toContain("TURNSTILE_SITE_KEY");
  });
});

describe("3.16 only anonymous traffic is challenged", () => {
  beforeEach(() => {
    process.env.TURNSTILE_SECRET_KEY = "test-secret";
    process.env.TURNSTILE_SITE_KEY = "test-site";
  });

  it("challenges a demo visitor", async () => {
    const url = await guardedServer("public-only", true);
    expect((await post(url)).status).toBe(403);
  });

  it("does not challenge an operator", async () => {
    // They proved who they are with a password argon2id verified, and they
    // are spending their own budget. A puzzle adds friction for the one
    // person entitled to be here and removes no risk at all.
    const url = await guardedServer("public-only", false);
    expect((await post(url)).status).toBe(200);
    expect(calls).toHaveLength(0);
  });

  it("does not challenge a service token, which cannot render a widget", async () => {
    // req.isPublic is left undefined for a bearer token (5.4). Challenging it
    // would break every CI integration the moment a CAPTCHA was configured.
    const url = await guardedServer("public-only");
    expect((await post(url)).status).toBe(200);
  });
});
