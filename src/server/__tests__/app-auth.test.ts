/**
 * GitHub App auth (app-auth.ts) - the App's own JWT and per-installation
 * tokens that 06-github/pull-request.ts and 07-routes/webhook.ts both
 * depend on. Had no coverage at all before this file; the gap surfaced
 * while closing RESUME(github-app-push-token), which threads
 * installationToken() into a second caller.
 *
 * WHY A REAL HTTP SERVER, NOT A STUBBED fetch
 *   Same reasoning as github-client.test.ts: a stubbed fetch only tests the
 *   stub. installationToken's real behaviour is what it does with a real
 *   201/non-200 response body, so this stands up an Express server exactly
 *   like that file does, pointed at by GITHUB_API_URL.
 *
 * WHY appJwt's OWN TEST ACTUALLY VERIFIES THE SIGNATURE
 *   Checking the JWT is three base64url parts proves nothing about whether
 *   crypto.sign was called correctly - a bug that produced garbage bytes in
 *   the right shape would still pass that. Generating a real keypair and
 *   running the signature back through crypto.verify is the only way to
 *   know appJwt actually signed what it claims to have signed.
 */
import crypto from "crypto";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { appJwt, hasGithubApp, installationToken } from "../06-github/app-auth.js";

function freshKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  return {
    publicKey: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKey: privateKey.export({ type: "pkcs1", format: "pem" }).toString(),
  };
}

describe("7.15 appJwt - the App's own identity token", () => {
  // Saved and restored, not just deleted in afterEach - a real .env (as
  // opposed to this suite's own sandbox, which never has one) can set
  // both of these for the operator's own GitHub App installation flow.
  // The old afterEach-only version both failed the "absent" case below
  // against such a .env (nothing cleared these before the FIRST test
  // ran) and permanently wiped them for the rest of the run afterward -
  // same class of bug startup.test.ts's KEYS/beforeEach pattern exists
  // to prevent.
  let savedAppId: string | undefined;
  let savedPrivateKey: string | undefined;

  beforeEach(() => {
    savedAppId = process.env.GITHUB_APP_ID;
    savedPrivateKey = process.env.GITHUB_APP_PRIVATE_KEY;
    delete process.env.GITHUB_APP_ID;
    delete process.env.GITHUB_APP_PRIVATE_KEY;
  });

  afterEach(() => {
    if (savedAppId === undefined) delete process.env.GITHUB_APP_ID;
    else process.env.GITHUB_APP_ID = savedAppId;
    if (savedPrivateKey === undefined) delete process.env.GITHUB_APP_PRIVATE_KEY;
    else process.env.GITHUB_APP_PRIVATE_KEY = savedPrivateKey;
  });

  it("is absent without both GITHUB_APP_ID and a private key", () => {
    expect(hasGithubApp()).toBe(false);
    process.env.GITHUB_APP_ID = "12345";
    expect(hasGithubApp()).toBe(false);
  });

  it("produces a header.payload.signature that verifies against its own public key", () => {
    const { publicKey, privateKey } = freshKeypair();
    process.env.GITHUB_APP_ID = "99887";
    process.env.GITHUB_APP_PRIVATE_KEY = privateKey;

    const jwt = appJwt();
    const parts = jwt.split(".");
    expect(parts).toHaveLength(3);

    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    expect(header).toMatchObject({ alg: "RS256", typ: "JWT" });
    expect(payload.iss).toBe("99887");
    expect(payload.exp).toBeGreaterThan(payload.iat);

    const signingInput = `${parts[0]}.${parts[1]}`;
    const signature = Buffer.from(parts[2], "base64url");
    expect(
      crypto.verify("RSA-SHA256", Buffer.from(signingInput), publicKey, signature),
    ).toBe(true);
  });

  it("does not verify against a different keypair's public key", () => {
    const { privateKey } = freshKeypair();
    const { publicKey: otherPublicKey } = freshKeypair();
    process.env.GITHUB_APP_ID = "99887";
    process.env.GITHUB_APP_PRIVATE_KEY = privateKey;

    const jwt = appJwt();
    const [h, p, s] = jwt.split(".");
    expect(
      crypto.verify(
        "RSA-SHA256",
        Buffer.from(`${h}.${p}`),
        otherPublicKey,
        Buffer.from(s, "base64url"),
      ),
    ).toBe(false);
  });
});

describe("7.15 installationToken - exchanging the App JWT for a scoped token", () => {
  let mock: Server;
  let base: string;
  let requestsReceived: number;
  let lastAuthHeader: string | undefined;

  beforeAll(async () => {
    const app = express();

    app.post("/app/installations/:id/access_tokens", (req, res) => {
      requestsReceived++;
      lastAuthHeader = req.headers.authorization as string | undefined;

      if (req.params.id === "403") {
        return res.status(403).json({ message: "Installation suspended" });
      }
      res.status(201).json({
        token: `installation-token-for-${req.params.id}`,
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
      });
    });

    mock = app.listen(0, "127.0.0.1");
    await new Promise((r) => mock.once("listening", r));
    base = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((r) => mock.close(() => r()));
  });

  beforeAll(() => {
    const { privateKey } = freshKeypair();
    process.env.GITHUB_APP_ID = "99887";
    process.env.GITHUB_APP_PRIVATE_KEY = privateKey;
  });

  afterAll(() => {
    delete process.env.GITHUB_APP_ID;
    delete process.env.GITHUB_APP_PRIVATE_KEY;
  });

  beforeAll(() => {
    process.env.GITHUB_API_URL = base;
  });

  afterAll(() => {
    delete process.env.GITHUB_API_URL;
  });

  it("exchanges the App JWT for an installation token, authenticated as the App", async () => {
    requestsReceived = 0;
    const token = await installationToken(1001);
    expect(token).toBe("installation-token-for-1001");
    expect(requestsReceived).toBe(1);
    expect(lastAuthHeader).toMatch(/^Bearer /);
  });

  it("caches the token rather than re-minting one for a second call", async () => {
    requestsReceived = 0;
    await installationToken(1002);
    await installationToken(1002);
    expect(requestsReceived).toBe(1);
  });

  it("throws, naming the installation and status, when GitHub refuses", async () => {
    await expect(installationToken(403)).rejects.toThrow(/403/);
  });
});
