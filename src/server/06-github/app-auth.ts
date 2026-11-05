
/**
 * ===========================================================================
 *  GITHUB APP AUTH - the App's own identity, and per-installation tokens
 * ===========================================================================
 *
 *  WHAT THIS IS, AND HOW IT DIFFERS FROM client.ts's githubToken()
 *    client.ts's single GITHUB_TOKEN is a personal access token: one
 *    credential, acting for whoever configured it, with whatever scopes
 *    that token was minted with. A GitHub App has no such single token - it
 *    proves its own identity with a JWT signed by its private key (good for
 *    ~10 minutes, and only usable against the handful of App-level
 *    endpoints), then exchanges that JWT for a short-lived installation
 *    access token scoped to exactly the repos one specific installation was
 *    granted. That second token is what actually calls the REST API on an
 *    installation's behalf - see client.ts's optional `token` parameter.
 *
 *  WHY THE JWT IS HAND-ROLLED INSTEAD OF A LIBRARY
 *    A GitHub App JWT is header.payload.signature with alg=RS256 and three
 *    claims (iat, exp, iss) - small enough that Node's built-in crypto
 *    module does it in a dozen lines, matching how client.ts already calls
 *    the REST API with raw fetch() instead of an SDK. Pulling in
 *    jsonwebtoken for this one shape would be a dependency for three lines
 *    of base64url encoding.
 *
 *  EDIT THIS FILE WHEN
 *    - the installation-token cache needs a different eviction policy under
 *      real load (it is an in-memory Map today, fine for one process, wrong
 *      for a multi-instance deployment - see the note above tokenCache).
 */
import crypto from "crypto";
import { envStr } from "../01-config/env.js";
import { installationsForAnalyst } from "../02-data/github-installation.js";

// Overridable the same way client.ts's own API() is, for the same reason:
// a test can point this at a real local server standing in for GitHub
// instead of either hitting the network or mocking fetch.
const API = () => envStr("GITHUB_API_URL", "https://api.github.com");

export function hasGithubApp(): boolean {
  return Boolean(process.env.GITHUB_APP_ID && process.env.GITHUB_APP_PRIVATE_KEY);
}

function appId(): string {
  const id = process.env.GITHUB_APP_ID?.trim();
  if (!id) throw new Error("GITHUB_APP_ID not configured.");
  return id;
}

function privateKey(): string {
  const raw = process.env.GITHUB_APP_PRIVATE_KEY?.trim();
  if (!raw) throw new Error("GITHUB_APP_PRIVATE_KEY not configured.");


  return raw.replace(/\\n/g, "\n");
}

function base64url(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function appJwt(): string {
  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64url(
    JSON.stringify({

      iat: now - 60,

      exp: now + 600,
      iss: appId(),
    }),
  );
  const signingInput = `${header}.${payload}`;
  const signature = crypto.sign("RSA-SHA256", Buffer.from(signingInput), privateKey());
  return `${signingInput}.${base64url(signature)}`;
}

interface CachedToken {
  token: string;
  expiresAtMs: number;
}

// Per-process cache, keyed by installation id. Fine for Sentinel's current
// single-instance deployment; a multi-instance deployment would need this
// moved to the database or Redis so every instance mints the same token
// instead of each burning its own against GitHub's installation-token rate
// limit (1000/hour per installation at time of writing).
const tokenCache = new Map<number, CachedToken>();

const EXPIRY_SAFETY_MARGIN_MS = 60_000;

export async function installationToken(installationId: number): Promise<string> {
  const cached = tokenCache.get(installationId);
  if (cached && cached.expiresAtMs - EXPIRY_SAFETY_MARGIN_MS > Date.now()) {
    return cached.token;
  }

  const res = await fetch(`${API()}/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    headers: {
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      authorization: `Bearer ${appJwt()}`,
      "user-agent": "Sentinel",
    },
  });

  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(
      `Could not mint an installation token for ${installationId}: ${res.status} ${detail.slice(0, 200)}`,
    );
  }

  const body = (await res.json()) as { token: string; expires_at: string };
  const expiresAtMs = new Date(body.expires_at).getTime();
  tokenCache.set(installationId, { token: body.token, expiresAtMs });
  return body.token;
}


// Originally local to 07-routes/github-remediate.ts, moved here once a
// second route needed the identical check: an operator-gated route that
// takes an installationId from the client has to re-verify ownership on
// every call, not just trust the id - otherwise an operator could type a
// different installation's id into the request and act against a repo they
// were never shown, under that installation's credentials. Two independently
// maintained copies of that check is exactly the kind of thing that quietly
// drifts apart after one of them gets a fix the other does not.
export async function ownedInstallationToken(
  analystId: number,
  installationId: number,
): Promise<string | null> {
  const owned = await installationsForAnalyst(analystId);
  if (!owned.some((i) => i.installationId === installationId)) return null;
  return installationToken(installationId);
}
