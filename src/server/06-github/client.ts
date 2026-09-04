/**
 * ===========================================================================
 *  6.6  GITHUB - telling the reviewer what was found
 * ===========================================================================
 *
 *  WHY 06, AND WHY A SIBLING OF 06-ai
 *    It needs configuration (01), the database (02) and the detectors (03),
 *    and it must be usable by the routes (07). That places it at 06.
 *
 *    06-ai and 06-github are siblings and neither imports the other, the same
 *    arrangement as 02-data and 02-observability. The reason is the same:
 *    posting a comment must not depend on the model, and calling the model
 *    must not depend on GitHub being reachable.
 *
 *  WHY A TOKEN AND NOT A GITHUB APP
 *    A GitHub App is the better long-term answer. It gets short-lived
 *    installation tokens, its own identity in the UI, and access to the
 *    Checks API, which is the only way to produce the "checks" panel with
 *    inline annotations.
 *
 *    It also needs an App registration, a private key, RS256 JWT signing, an
 *    installation lookup and a token exchange before a single comment can be
 *    posted. That is a large amount of machinery to stand between this
 *    project and its first working review.
 *
 *    A fine-grained personal access token reaches everything used here:
 *    pull request review comments, which ARE inline annotations on changed
 *    lines, and commit statuses, which produce the green tick or red cross
 *    on the pull request. The visible result is nearly the same and the
 *    setup is one screen.
 *
 *    The trade is honest and worth stating: a token acts as a PERSON, so
 *    comments appear under your name, and it does not expire on its own. An
 *    App would be the right upgrade before anybody else used this.
 *
 *  WHAT IT NEVER DOES
 *    It has no write access to code. It posts comments and statuses. A
 *    security tool with permission to push to the repository it audits is a
 *    supply chain risk wearing a helpful face.
 *
 *  EDIT THIS FILE WHEN
 *    - you move to a GitHub App (replace token() with an installation token)
 *    - you need an endpoint this does not wrap
 */
import { envNum, envStr } from "../01-config/env.js";

const API = () => envStr("GITHUB_API_URL", "https://api.github.com");
const TIMEOUT_MS = () => envNum("GITHUB_TIMEOUT_MS", 10_000);

/**
 * A FUNCTION, not a constant, for the reason this codebase has now learned
 * four times: a module-level read of process.env freezes at import, which
 * makes the module untestable and silently ignores a later setting.
 */
export function githubToken(): string | null {
  const raw = process.env.GITHUB_TOKEN?.trim();
  return raw ? raw : null;
}

export function hasGithub(): boolean {
  return githubToken() !== null;
}

export class GithubError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "GithubError";
  }
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const token = githubToken();
  if (!token) throw new GithubError("No GITHUB_TOKEN configured.", 0);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(`${API()}${path}`, {
      method,
      headers: {
        // The explicit version header. Without it GitHub serves whatever is
        // current, so a future API change alters this code's behaviour with
        // no commit here to explain it.
        accept: "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
        authorization: `Bearer ${token}`,
        "user-agent": "Sentinel",
        ...(body ? { "content-type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    if (!res.ok) {
      // The response body carries GitHub's own explanation, which is far more
      // useful than the status alone - "Validation Failed" plus a field name
      // beats a bare 422 when a comment lands on a line not in the diff.
      const detail = await res.text().catch(() => "");
      throw new GithubError(
        `GitHub ${method} ${path} returned ${res.status}. ${detail.slice(0, 300)}`,
        res.status,
      );
    }

    // 204 No Content has no body to parse.
    if (res.status === 204) return undefined as T;
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export interface ReviewComment {
  path: string;
  /** Line in the file as it exists AFTER the change. */
  line: number;
  body: string;
}

/**
 * Post one review carrying every comment, rather than one comment at a time.
 *
 * Three reasons, and the third is the one that bites:
 *
 *   - a reviewer gets one notification instead of twenty
 *   - it is one API call, so it cannot half-succeed and leave a partial
 *     review that the next run duplicates
 *   - GitHub rate-limits secondary requests aggressively, and a burst of
 *     individual comment calls is exactly the shape it throttles
 *
 * event is COMMENT rather than REQUEST_CHANGES. A tool that blocks a merge on
 * its own judgement will be removed the first time it is wrong, and this one
 * publishes its own false-positive rate, so it is in no position to insist.
 * The commit status carries the pass or fail signal instead, where a human
 * can decide whether it is required.
 */
export async function postReview(
  repo: string,
  pullNumber: number,
  commitSha: string,
  body: string,
  comments: ReviewComment[],
): Promise<void> {
  await request("POST", `/repos/${repo}/pulls/${pullNumber}/reviews`, {
    commit_id: commitSha,
    body,
    event: "COMMENT",
    comments: comments.map((c) => ({
      path: c.path,
      line: c.line,
      side: "RIGHT",
      body: c.body,
    })),
  });
}

export type StatusState = "success" | "failure" | "pending" | "error";

/**
 * The tick or cross on the pull request.
 *
 * The context string is the status's identity: posting again with the same
 * context REPLACES the previous one rather than adding a second. Without a
 * stable context every push would leave another row of results behind.
 */
export async function setCommitStatus(
  repo: string,
  commitSha: string,
  state: StatusState,
  description: string,
  targetUrl?: string,
): Promise<void> {
  await request("POST", `/repos/${repo}/statuses/${commitSha}`, {
    state,
    // GitHub truncates at 140 characters and does not say so.
    description: description.slice(0, 139),
    context: "sentinel/audit",
    target_url: targetUrl,
  });
}

/** The unified diff for a pull request, for 3.12 to parse. */
export async function pullRequestDiff(
  repo: string,
  pullNumber: number,
): Promise<string> {
  const token = githubToken();
  if (!token) throw new GithubError("No GITHUB_TOKEN configured.", 0);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(`${API()}/repos/${repo}/pulls/${pullNumber}`, {
      headers: {
        // A different accept header on the same endpoint returns the diff
        // itself rather than JSON about it. Not a separate route.
        accept: "application/vnd.github.diff",
        "x-github-api-version": "2022-11-28",
        authorization: `Bearer ${token}`,
        "user-agent": "Sentinel",
      },
      signal: controller.signal,
    });
    if (!res.ok)
      throw new GithubError(`Could not fetch diff: ${res.status}`, res.status);
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

/** File contents at a specific commit. */
export async function fileAtRef(
  repo: string,
  ref: string,
  path: string,
): Promise<string | null> {
  const token = githubToken();
  if (!token) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(
      `${API()}/repos/${repo}/contents/${encodeURI(path)}?ref=${encodeURIComponent(ref)}`,
      {
        headers: {
          accept: "application/vnd.github.raw",
          "x-github-api-version": "2022-11-28",
          authorization: `Bearer ${token}`,
          "user-agent": "Sentinel",
        },
        signal: controller.signal,
      },
    );
    // A file that cannot be read is skipped, not fatal: one unreadable file
    // must not lose the findings from the others in the same pull request.
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
