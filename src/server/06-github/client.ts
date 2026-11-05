
import { envNum, envStr } from "../01-config/env.js";

const API = () => envStr("GITHUB_API_URL", "https://api.github.com");
const TIMEOUT_MS = () => envNum("GITHUB_TIMEOUT_MS", 10_000);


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
  tokenOverride?: string,
): Promise<T> {
  const token = tokenOverride ?? githubToken();
  if (!token) throw new GithubError("No GitHub credential configured.", 0);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(`${API()}${path}`, {
      method,
      headers: {
        
        
        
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
      
      
      
      const detail = await res.text().catch(() => "");
      throw new GithubError(
        `GitHub ${method} ${path} returned ${res.status}. ${detail.slice(0, 300)}`,
        res.status,
      );
    }

    
    if (res.status === 204) return undefined as T;
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export interface ReviewComment {
  path: string;
  
  line: number;
  body: string;
}


export async function postReview(
  repo: string,
  pullNumber: number,
  commitSha: string,
  body: string,
  comments: ReviewComment[],
  token?: string,
): Promise<void> {
  await request(
    "POST",
    `/repos/${repo}/pulls/${pullNumber}/reviews`,
    {
      commit_id: commitSha,
      body,
      event: "COMMENT",
      comments: comments.map((c) => ({
        path: c.path,
        line: c.line,
        side: "RIGHT",
        body: c.body,
      })),
    },
    token,
  );
}

export type StatusState = "success" | "failure" | "pending" | "error";


export async function setCommitStatus(
  repo: string,
  commitSha: string,
  state: StatusState,
  description: string,
  targetUrl?: string,
  token?: string,
): Promise<void> {
  await request(
    "POST",
    `/repos/${repo}/statuses/${commitSha}`,
    {
      state,

      description: description.slice(0, 139),
      context: "sentinel/audit",
      target_url: targetUrl,
    },
    token,
  );
}


export async function pullRequestDiff(
  repo: string,
  pullNumber: number,
  tokenOverride?: string,
): Promise<string> {
  const token = tokenOverride ?? githubToken();
  if (!token) throw new GithubError("No GitHub credential configured.", 0);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(`${API()}/repos/${repo}/pulls/${pullNumber}`, {
      headers: {
        
        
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


export async function fileAtRef(
  repo: string,
  ref: string,
  path: string,
  tokenOverride?: string,
): Promise<string | null> {
  const token = tokenOverride ?? githubToken();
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
    
    
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}


export interface RepoTreeEntry {
  path: string;
  size: number;
}

export interface RepoTree {
  files: RepoTreeEntry[];


  truncated: boolean;
}


// tree_sha accepts a branch name directly - GitHub resolves it - so this
// needs no separate branchHeadSha lookup first.
export async function repoTree(
  repo: string,
  ref: string,
  tokenOverride?: string,
): Promise<RepoTree> {
  const data = await request<{
    tree: Array<{ path: string; type: string; size?: number }>;
    truncated: boolean;
  }>(
    "GET",
    `/repos/${repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`,
    undefined,
    tokenOverride,
  );

  return {

    files: data.tree
      .filter((e) => e.type === "blob")
      .map((e) => ({ path: e.path, size: e.size ?? 0 })),
    truncated: data.truncated,
  };
}


// ===========================================================================
//  WRITE PRIMITIVES (7.15) - everything above this line only ever read
// ===========================================================================
//
//  The GitHub App's Contents permission has to be Read and write for any of
//  these to succeed - a setting only the app owner can flip, in GitHub's UI,
//  not from here. Every call below fails the same way a read would if that
//  permission is still read-only: a GithubError with a 403 from GitHub
//  itself, not a special case this file needs to detect.


export async function defaultBranch(
  repo: string,
  tokenOverride?: string,
): Promise<string> {
  const info = await request<{ default_branch: string }>(
    "GET",
    `/repos/${repo}`,
    undefined,
    tokenOverride,
  );
  return info.default_branch;
}


export async function branchHeadSha(
  repo: string,
  branch: string,
  tokenOverride?: string,
): Promise<string> {
  const ref = await request<{ object: { sha: string } }>(
    "GET",
    `/repos/${repo}/git/ref/heads/${encodeURIComponent(branch)}`,
    undefined,
    tokenOverride,
  );
  return ref.object.sha;
}


// Idempotent on purpose: a remediation branch that already exists (a second
// "generate fix" click on the same finding) is not an error, it is the same
// request arriving twice. GitHub itself returns 422 for a ref that already
// exists; that specific case is swallowed, every other failure is not.
export async function createBranch(
  repo: string,
  branch: string,
  fromSha: string,
  tokenOverride?: string,
): Promise<void> {
  try {
    await request(
      "POST",
      `/repos/${repo}/git/refs`,
      { ref: `refs/heads/${branch}`, sha: fromSha },
      tokenOverride,
    );
  } catch (err) {
    if (err instanceof GithubError && err.status === 422) return;
    throw err;
  }
}


export interface FileContent {
  content: string;
  sha: string;
}


export async function fileWithSha(
  repo: string,
  ref: string,
  path: string,
  tokenOverride?: string,
): Promise<FileContent | null> {
  try {
    const file = await request<{ content: string; encoding: string; sha: string }>(
      "GET",
      `/repos/${repo}/contents/${encodeURI(path)}?ref=${encodeURIComponent(ref)}`,
      undefined,
      tokenOverride,
    );
    if (file.encoding !== "base64") return null;
    return {
      content: Buffer.from(file.content, "base64").toString("utf8"),
      sha: file.sha,
    };
  } catch (err) {
    if (err instanceof GithubError && err.status === 404) return null;
    throw err;
  }
}


export async function putFile(
  repo: string,
  path: string,
  branch: string,
  message: string,
  content: string,
  previousSha: string,
  tokenOverride?: string,
): Promise<void> {
  await request(
    "PUT",
    `/repos/${repo}/contents/${encodeURI(path)}`,
    {
      message,
      content: Buffer.from(content, "utf8").toString("base64"),
      sha: previousSha,
      branch,
    },
    tokenOverride,
  );
}


export interface CreatedPullRequest {
  number: number;
  htmlUrl: string;
}


export async function createPullRequest(
  repo: string,
  title: string,
  head: string,
  base: string,
  body: string,
  tokenOverride?: string,
): Promise<CreatedPullRequest> {
  const pr = await request<{ number: number; html_url: string }>(
    "POST",
    `/repos/${repo}/pulls`,
    { title, head, base, body },
    tokenOverride,
  );
  return { number: pr.number, htmlUrl: pr.html_url };
}


export interface InstallationRepo {
  fullName: string;
  defaultBranch: string;
  private: boolean;
}


export async function installationRepos(
  tokenOverride?: string,
): Promise<InstallationRepo[]> {
  const page = await request<{
    repositories: Array<{
      full_name: string;
      default_branch: string;
      private: boolean;
    }>;
  }>("GET", `/installation/repositories?per_page=100`, undefined, tokenOverride);

  return page.repositories.map((r) => ({
    fullName: r.full_name,
    defaultBranch: r.default_branch,
    private: r.private,
  }));
}
