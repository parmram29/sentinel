
/**
 * ===========================================================================
 *  GITHUB APP SETUP CALLBACK (7.x) - where an install gets linked to an analyst
 * ===========================================================================
 *
 *  WHY THIS ROUTE, AND NOT THE "installation" WEBHOOK, WRITES THE LINK
 *    See the header comment on migration 240: the webhook proves which
 *    GitHub account installed the app, never which Sentinel operator was
 *    signed in when they did it. This route runs in that operator's own
 *    browser (GitHub redirects here after install, carrying the session
 *    cookie), so it is the only place that can honestly write both halves
 *    of "this operator connected this installation."
 *
 *  EDIT THIS FILE WHEN
 *    - the post-install UX changes (today: a plain redirect to the device
 *      panel with a query flag; a dedicated "connected!" page would replace
 *      the redirect target here).
 */
import type { Request, Response } from "express";
import { sessionTokenFrom, resolveSession } from "../05-auth/session.js";
import { recordInstallation, installationsForAnalyst } from "../02-data/github-installation.js";
import { appJwt } from "../06-github/app-auth.js";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";

async function installationAccountLogin(installationId: number): Promise<string> {
  const res = await fetch(`https://api.github.com/app/installations/${installationId}`, {
    headers: {
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      authorization: `Bearer ${appJwt()}`,
      "user-agent": "Sentinel",
    },
  });
  if (!res.ok) throw new Error(`Could not look up installation ${installationId}: ${res.status}`);
  const body = (await res.json()) as { account?: { login?: string } };
  return body.account?.login ?? "unknown";
}

export async function githubSetupRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  const token = sessionTokenFrom(req);
  const identity = token ? await resolveSession(token) : null;

  if (!identity) {


    return res.redirect(
      "/?github_setup=signed_out",
    );
  }

  const installationId = Number(req.query.installation_id);
  if (!installationId || Number.isNaN(installationId)) {
    return res.redirect("/?github_setup=missing_installation_id");
  }

  try {
    const accountLogin = await installationAccountLogin(installationId);
    await recordInstallation(installationId, accountLogin, identity.analystId);

    siem("INFO", "GITHUB_APP_INSTALLED", ip, rid, {
      user: identity.email,
      installationId,
      accountLogin,
    });

    res.redirect(`/?github_setup=connected&account=${encodeURIComponent(accountLogin)}`);
  } catch (err) {
    siem("HIGH", "GITHUB_APP_SETUP_FAILED", ip, rid, {
      user: identity.email,
      installationId,
      error: err instanceof Error ? err.message : String(err),
    });
    res.redirect("/?github_setup=error");
  }
}


export async function githubInstallationsRoute(req: Request, res: Response) {
  const token = sessionTokenFrom(req);
  const identity = token ? await resolveSession(token) : null;

  if (!identity) {
    return res.status(401).json({ error: "Not signed in." });
  }

  const installations = await installationsForAnalyst(identity.analystId);
  res.json({ installations });
}
