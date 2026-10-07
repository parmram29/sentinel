
/**
 * ===========================================================================
 *  OPERATOR-TRIGGERED DEPENDENCY SCAN AND REMEDIATION (7.15)
 * ===========================================================================
 *
 *  WHY THESE ROUTES CHECK installationsForAnalyst ON EVERY CALL, NOT ONLY AT
 *  LOGIN
 *    The repo picker (/api/github/repos) only ever shows installations this
 *    analyst connected. These two routes take an installationId straight
 *    from the client instead, so the same ownership check runs again here -
 *    otherwise an operator could type a different installation's id into
 *    the request and scan or open a PR against a repo they were never
 *    shown, using the credentials of whichever installation that id names.
 *
 *  EDIT THIS FILE WHEN
 *    - a remediation route for a non-dependency finding exists (secrets,
 *      host posture) - give it its own route rather than widening this one.
 */
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { sessionTokenFrom, resolveSession, type SessionIdentity } from "../05-auth/session.js";
import { installationsForAnalyst } from "../02-data/github-installation.js";
import { installationToken } from "../06-github/app-auth.js";
import { fileAtRef, installationRepos } from "../06-github/client.js";
import { lockfileKind } from "../03-detect/lockfile.js";
import { scanDependencies, type DependencyRemediation } from "../03-detect/dependency.js";
import { remediateDependency } from "../06-github/remediate.js";

const LOCKFILE_PATHS = ["package-lock.json", "requirements.txt"];


// requireOperator (already run before every route below) carries only
// {email, duty} on req.user - every other caller of resolveUser has no use
// for analystId, so it is not worth widening that shared contract just for
// these three routes. Resolving the session a second time here is one extra
// cheap lookup against the same token already proven valid.
async function currentIdentity(req: Request): Promise<SessionIdentity | null> {
  const token = sessionTokenFrom(req);
  return token ? resolveSession(token) : null;
}


async function ownedInstallationToken(
  analystId: number,
  installationId: number,
): Promise<string | null> {
  const owned = await installationsForAnalyst(analystId);
  if (!owned.some((i) => i.installationId === installationId)) return null;
  return installationToken(installationId);
}


export async function githubReposRoute(req: Request, res: Response) {
  const user = await currentIdentity(req);
  if (!user) return res.status(401).json({ error: "Authentication required." });

  const installations = await installationsForAnalyst(user.analystId);

  const repos = (
    await Promise.all(
      installations.map(async (inst) => {
        try {
          const token = await installationToken(inst.installationId);
          const list = await installationRepos(token);
          return list.map((r) => ({ ...r, installationId: inst.installationId, accountLogin: inst.accountLogin }));
        } catch {

          return [];
        }
      }),
    )
  ).flat();

  res.json({ repos });
}


export async function dependencyScanRoute(req: Request, res: Response) {
  const user = await currentIdentity(req);
  if (!user) return res.status(401).json({ error: "Authentication required." });

  const installationId = Number(req.body?.installationId);
  const repo = typeof req.body?.repo === "string" ? req.body.repo : null;
  const ref = typeof req.body?.ref === "string" ? req.body.ref : null;

  if (!installationId || !repo || !ref) {
    return res.status(400).json({ error: "installationId, repo, and ref are required." });
  }

  const token = await ownedInstallationToken(user.analystId, installationId);
  if (!token) {
    return res.status(403).json({ error: "That installation is not connected to your account." });
  }

  const findings = [];
  const remediations: DependencyRemediation[] = [];
  const checkedFiles: string[] = [];

  for (const path of LOCKFILE_PATHS) {
    if (!lockfileKind(path)) continue;
    const source = await fileAtRef(repo, ref, path, token);
    if (source === null) continue;

    checkedFiles.push(path);
    const result = await scanDependencies(path, source);
    findings.push(...result.findings.map((f) => ({ ...f, sourceFile: path })));
    remediations.push(...result.remediations.map((r) => ({ ...r, sourceFile: path }) as DependencyRemediation & { sourceFile: string }));
  }

  siem("INFO", "DEPENDENCY_SCAN_REQUESTED", getIP(req), getRid(req), {
    user: user.email,
    repo,
    checkedFiles,
    findingCount: findings.length,
  });

  res.json({ repo, ref, checkedFiles, findings, remediations });
}


export async function remediateRoute(req: Request, res: Response) {
  const user = await currentIdentity(req);
  if (!user) return res.status(401).json({ error: "Authentication required." });

  const installationId = Number(req.body?.installationId);
  const repo = typeof req.body?.repo === "string" ? req.body.repo : null;
  const remediation = req.body?.remediation as DependencyRemediation | undefined;

  if (!installationId || !repo || !remediation) {
    return res.status(400).json({ error: "installationId, repo, and remediation are required." });
  }


  const SAFE = /^[\w@/.+-]{1,214}$/;
  if (
    !SAFE.test(remediation.package) ||
    !SAFE.test(remediation.fixedVersion) ||
    (remediation.ecosystem !== "npm" && remediation.ecosystem !== "PyPI")
  ) {
    return res.status(400).json({ error: "Malformed remediation payload." });
  }

  const token = await ownedInstallationToken(user.analystId, installationId);
  if (!token) {
    return res.status(403).json({ error: "That installation is not connected to your account." });
  }

  const ip = getIP(req);
  const rid = getRid(req);

  siem("HIGH", "REMEDIATION_PR_REQUESTED", ip, rid, {
    user: user.email,
    repo,
    package: remediation.package,
    fixedVersion: remediation.fixedVersion,
  });

  try {
    const outcome = await remediateDependency(repo, remediation, token);

    siem(outcome.ok ? "INFO" : "WARN", "REMEDIATION_PR_RESULT", ip, rid, {
      user: user.email,
      repo,
      package: remediation.package,
      ...outcome,
    });

    if (!outcome.ok) return res.status(422).json(outcome);
    res.json(outcome);
  } catch (err) {
    siem("HIGH", "REMEDIATION_PR_FAILED", ip, rid, {
      user: user.email,
      repo,
      package: remediation.package,
      error: err instanceof Error ? err.message : String(err),
    });
    res.status(502).json({
      error: `GitHub refused the remediation: ${err instanceof Error ? err.message : err}`,
    });
  }
}
