
/**
 * ===========================================================================
 *  AUTO-REMEDIATION PRs (7.15) - the step after "here is what's wrong"
 * ===========================================================================
 *
 *  WHAT THIS ANSWERS
 *    The dependency scanner (3.11) already says "upgrade lodash to 4.17.19."
 *    Until this file existed, that sentence was the end of the road - an
 *    operator still had to go edit the manifest, commit, and open the PR by
 *    hand. This closes that loop: given a DependencyRemediation, it opens a
 *    real pull request with the fix already applied.
 *
 *  WHY A MANIFEST EDIT, NOT A LOCKFILE EDIT
 *    scanDependencies reads package-lock.json's resolved tree, but this
 *    module edits package.json instead. A lockfile's entries carry resolved
 *    sub-dependencies and integrity hashes that only a real `npm install`
 *    computes correctly - hand-editing one field would leave a lockfile that
 *    is syntactically valid and semantically wrong, which is worse than not
 *    touching it. The PR body says so and asks the reviewer to run install
 *    before merging. requirements.txt has no such split - it is its own
 *    lockfile - so that edit is the real fix, not a partial one.
 *
 *  WHY A TRANSITIVE NPM DEPENDENCY IS REFUSED, NOT ATTEMPTED
 *    Nothing in package.json names it, so there is no line to edit. The
 *    honest answer is "cannot auto-fix this one," matching the finding's own
 *    remediation text ("may need an override"), not a guess at which direct
 *    dependency to bump instead.
 *
 *  EDIT THIS FILE WHEN
 *    - a new ecosystem's manifest format needs a bump function
 *    - the branch naming or PR body template changes
 */
import type { DependencyRemediation } from "../03-detect/dependency.js";
import {
  branchHeadSha,
  createBranch,
  createPullRequest,
  defaultBranch,
  fileWithSha,
  putFile,
  type CreatedPullRequest,
} from "./client.js";

export type RemediationOutcome =
  | { ok: true; pr: CreatedPullRequest; branch: string }
  | { ok: false; reason: string };

const MANIFEST_PATH: Record<DependencyRemediation["ecosystem"], string> = {
  npm: "package.json",
  PyPI: "requirements.txt",
};


// Only the version value changes - the range character in front of it
// (^, ~, or none) is preserved, because that character is the maintainer's
// own policy choice about how much drift to accept on future installs, not
// something this fix should be silently overriding.
export function bumpNpmManifest(
  content: string,
  packageName: string,
  fixedVersion: string,
): { content: string } | { error: string } {
  let doc: any;
  try {
    doc = JSON.parse(content);
  } catch {
    return { error: "package.json is not valid JSON" };
  }

  const sections = ["dependencies", "devDependencies", "optionalDependencies"] as const;
  let found = false;

  for (const section of sections) {
    const current = doc[section]?.[packageName];
    if (typeof current !== "string") continue;

    const prefix = /^[\^~]/.exec(current)?.[0] ?? "";
    doc[section][packageName] = `${prefix}${fixedVersion}`;
    found = true;
  }

  if (!found) {
    return {
      error: `${packageName} is not a direct dependency in package.json - it cannot be bumped by editing this file alone`,
    };
  }


  return { content: JSON.stringify(doc, null, 2) + "\n" };
}


export function bumpRequirementsTxt(
  content: string,
  packageName: string,
  fixedVersion: string,
): { content: string } | { error: string } {
  const lines = content.split(/\r?\n/);
  let found = false;

  const pattern = new RegExp(
    `^(\\s*${escapeRegExp(packageName)}\\s*(?:\\[[^\\]]*\\])?\\s*==\\s*)([A-Za-z0-9._*+!-]+)(.*)$`,
    "i",
  );

  const bumped = lines.map((line) => {
    const [text, comment] = splitComment(line);
    const match = pattern.exec(text);
    if (!match) return line;

    found = true;
    return `${match[1]}${fixedVersion}${match[3]}${comment}`;
  });

  if (!found) {
    return { error: `${packageName} was not found pinned with == in requirements.txt` };
  }

  return { content: bumped.join("\n") };
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function splitComment(line: string): [string, string] {
  const i = line.indexOf("#");
  return i === -1 ? [line, ""] : [line.slice(0, i), line.slice(i)];
}


function branchNameFor(remediation: DependencyRemediation): string {
  const safePackage = remediation.package.replace(/[^a-zA-Z0-9._-]/g, "-");
  return `sentinel/fix-${safePackage}-${remediation.fixedVersion}`;
}

function prBody(remediation: DependencyRemediation, manifestPath: string): string {
  const lines = [
    `Sentinel found that **${remediation.package} ${remediation.currentVersion}** is affected by ` +
      `[${remediation.advisoryId}](https://osv.dev/vulnerability/${remediation.advisoryId}).`,
    "",
    `This bumps it to **${remediation.fixedVersion}** in \`${manifestPath}\`.`,
  ];
  if (remediation.ecosystem === "npm") {
    lines.push(
      "",
      "`package-lock.json` is not touched by this PR - run `npm install` (or let CI " +
        "do it) before merging, so the lockfile's resolved tree matches this change.",
    );
  }
  lines.push("", "Opened by Sentinel's dependency checker, on operator request.");
  return lines.join("\n");
}


export async function remediateDependency(
  repo: string,
  remediation: DependencyRemediation,
  token: string,
): Promise<RemediationOutcome> {
  if (remediation.ecosystem === "npm" && remediation.transitive) {
    return {
      ok: false,
      reason:
        `${remediation.package} is a transitive dependency - nothing in package.json names ` +
        `it directly, so there is no line here to bump. It needs an override, or a bump to ` +
        `whatever direct dependency pulls it in.`,
    };
  }

  const manifestPath = MANIFEST_PATH[remediation.ecosystem];
  const base = await defaultBranch(repo, token);
  const baseSha = await branchHeadSha(repo, base, token);

  const file = await fileWithSha(repo, base, manifestPath, token);
  if (!file) {
    return { ok: false, reason: `Could not read ${manifestPath} from ${repo}@${base}.` };
  }

  const bumped =
    remediation.ecosystem === "npm"
      ? bumpNpmManifest(file.content, remediation.package, remediation.fixedVersion)
      : bumpRequirementsTxt(file.content, remediation.package, remediation.fixedVersion);

  if ("error" in bumped) return { ok: false, reason: bumped.error };

  const branch = branchNameFor(remediation);
  await createBranch(repo, branch, baseSha, token);

  await putFile(
    repo,
    manifestPath,
    branch,
    `fix: bump ${remediation.package} to ${remediation.fixedVersion}\n\n` +
      `Fixes ${remediation.advisoryId}.`,
    bumped.content,
    file.sha,
    token,
  );

  const pr = await createPullRequest(
    repo,
    `fix: bump ${remediation.package} to ${remediation.fixedVersion} (${remediation.advisoryId})`,
    branch,
    base,
    prBody(remediation, manifestPath),
    token,
  );

  return { ok: true, pr, branch };
}
