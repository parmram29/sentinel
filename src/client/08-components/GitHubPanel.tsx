
import { useEffect, useState } from "react";
import {
  ExternalLink,
  Github,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Wrench,
  FileSearch,
} from "lucide-react";
import { formatTokens, formatUsd } from "../../lib/estimate.js";

interface Installation {
  installationId: number;
  accountLogin: string;
  installedAt: string;
}

interface Repo {
  fullName: string;
  defaultBranch: string;
  private: boolean;
  installationId: number;
  accountLogin: string;
}

interface Remediation {
  package: string;
  ecosystem: "npm" | "PyPI";
  currentVersion: string;
  fixedVersion: string;
  transitive: boolean;
  advisoryId: string;
  sourceFile: string;
}

interface ScanResult {
  checkedFiles: string[];
  findingCount: number;
  remediations: Remediation[];
}

type RemediationOutcome =
  | { ok: true; pr: { number: number; htmlUrl: string }; branch: string }
  | { ok: false; reason: string };

interface RepoScanPreview {
  fileCount: number;
  skippedByFilter: number;
  droppedByCap: number;
  truncated: boolean;
  estimatedTokens: number;
  estimatedCostUsd: number;
}

interface RepoScanRun {
  batchId: string;
  requested: number;
}

interface Props {
  available: boolean;
  githubAppSlug: string | null | undefined;
}

function setupBanner(): { kind: "success" | "error"; text: string } | null {
  const params = new URLSearchParams(window.location.search);
  const status = params.get("github_setup");
  if (!status) return null;

  const account = params.get("account");
  switch (status) {
    case "connected":
      return { kind: "success", text: `Connected to ${account ?? "GitHub"}.` };
    case "signed_out":
      return { kind: "error", text: "Sign in before connecting a GitHub installation." };
    case "missing_installation_id":
      return { kind: "error", text: "GitHub did not send an installation id - try connecting again." };
    default:
      return { kind: "error", text: "Could not finish connecting that installation." };
  }
}

function remediationKey(repo: string, r: Remediation): string {
  return `${repo}::${r.package}::${r.fixedVersion}`;
}

export default function GitHubPanel({ available, githubAppSlug }: Props) {
  const [installations, setInstallations] = useState<Installation[] | null>(null);
  const [repos, setRepos] = useState<Repo[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [banner] = useState(setupBanner);

  const [scanning, setScanning] = useState<Record<string, boolean>>({});
  const [scanResults, setScanResults] = useState<Record<string, ScanResult | { error: string }>>({});
  const [remediating, setRemediating] = useState<Record<string, boolean>>({});
  const [remediationOutcomes, setRemediationOutcomes] = useState<
    Record<string, RemediationOutcome>
  >({});

  const [previewing, setPreviewing] = useState<Record<string, boolean>>({});
  const [previews, setPreviews] = useState<
    Record<string, RepoScanPreview | { error: string }>
  >({});
  const [running, setRunning] = useState<Record<string, boolean>>({});
  const [runResults, setRunResults] = useState<
    Record<string, RepoScanRun | { error: string }>
  >({});
  const [queuePolling, setQueuePolling] = useState<string | null>(null);
  const [queueStatus, setQueueStatus] = useState<{
    active: number;
    queued: number;
    retrying: number;
  } | null>(null);

  async function load() {
    setLoading(true);
    try {
      const [instRes, repoRes] = await Promise.all([
        fetch("/api/github/installations", { credentials: "same-origin" }),
        fetch("/api/github/repos", { credentials: "same-origin" }),
      ]);
      if (instRes.ok) setInstallations((await instRes.json()).installations ?? []);
      if (repoRes.ok) setRepos((await repoRes.json()).repos ?? []);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (available) void load();

  }, [available]);

  async function scanRepo(repo: Repo) {
    setScanning((s) => ({ ...s, [repo.fullName]: true }));
    try {
      const res = await fetch("/api/github/dependency-scan", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          installationId: repo.installationId,
          repo: repo.fullName,
          ref: repo.defaultBranch,
        }),
      });
      const body = await res.json();
      setScanResults((s) => ({
        ...s,
        [repo.fullName]: res.ok
          ? {
              checkedFiles: body.checkedFiles,
              findingCount: body.findings.length,
              remediations: body.remediations,
            }
          : { error: body.error ?? "Scan failed." },
      }));
    } catch {
      setScanResults((s) => ({
        ...s,
        [repo.fullName]: { error: "Could not reach Sentinel's server." },
      }));
    } finally {
      setScanning((s) => ({ ...s, [repo.fullName]: false }));
    }
  }

  async function generateFix(repo: Repo, remediation: Remediation) {
    const key = remediationKey(repo.fullName, remediation);
    setRemediating((s) => ({ ...s, [key]: true }));
    try {
      const res = await fetch("/api/github/remediate", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          installationId: repo.installationId,
          repo: repo.fullName,
          remediation,
        }),
      });
      const body = await res.json();
      setRemediationOutcomes((s) => ({ ...s, [key]: body }));
    } catch {
      setRemediationOutcomes((s) => ({
        ...s,
        [key]: { ok: false, reason: "Could not reach Sentinel's server." },
      }));
    } finally {
      setRemediating((s) => ({ ...s, [key]: false }));
    }
  }

  // Two calls, not one - a repo can hold hundreds of files, and every one
  // queued costs real money through the model. This gets the count and an
  // estimate without spending anything; runRepoScan is the separate,
  // explicit step that actually queues them.
  async function previewRepoScan(repo: Repo) {
    setPreviewing((s) => ({ ...s, [repo.fullName]: true }));
    setRunResults((s) => {
      const next = { ...s };
      delete next[repo.fullName];
      return next;
    });
    try {
      const res = await fetch("/api/github/repo-scan/preview", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          installationId: repo.installationId,
          repo: repo.fullName,
          ref: repo.defaultBranch,
        }),
      });
      const body = await res.json();
      setPreviews((s) => ({
        ...s,
        [repo.fullName]: res.ok
          ? {
              fileCount: body.fileCount,
              skippedByFilter: body.skippedByFilter,
              droppedByCap: body.droppedByCap,
              truncated: body.truncated,
              estimatedTokens: body.estimatedTokens,
              estimatedCostUsd: body.estimatedCostUsd,
            }
          : { error: body.error ?? "Could not preview this repo." },
      }));
    } catch {
      setPreviews((s) => ({
        ...s,
        [repo.fullName]: { error: "Could not reach Sentinel's server." },
      }));
    } finally {
      setPreviewing((s) => ({ ...s, [repo.fullName]: false }));
    }
  }

  async function runRepoScan(repo: Repo) {
    setRunning((s) => ({ ...s, [repo.fullName]: true }));
    try {
      const res = await fetch("/api/github/repo-scan", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          installationId: repo.installationId,
          repo: repo.fullName,
          ref: repo.defaultBranch,
        }),
      });
      const body = await res.json();
      setRunResults((s) => ({
        ...s,
        [repo.fullName]: res.ok
          ? { batchId: body.batchId, requested: body.requested }
          : { error: body.error ?? "Could not start the scan." },
      }));
      if (res.ok) {
        setPreviews((s) => {
          const next = { ...s };
          delete next[repo.fullName];
          return next;
        });
        void pollQueue(repo.fullName);
      }
    } catch {
      setRunResults((s) => ({
        ...s,
        [repo.fullName]: { error: "Could not reach Sentinel's server." },
      }));
    } finally {
      setRunning((s) => ({ ...s, [repo.fullName]: false }));
    }
  }

  // /api/audit/batch/status reports the WHOLE queue, not just this run's
  // files - there is no per-batch column to filter by. Honest for a
  // single-operator deployment (nothing else is realistically queueing
  // audits at the same time), so it is shown as "queue status," not
  // claimed to be this run specifically. Stops once the queue has been
  // empty for a few consecutive polls, or after a hard time cap either way.
  const POLL_INTERVAL_MS = 4000;
  const IDLE_POLLS_BEFORE_STOP = 3;
  const MAX_POLLS = 300; // ~20 minutes at the interval above

  async function pollQueue(repoFullName: string) {
    setQueuePolling(repoFullName);
    let idle = 0;
    for (let i = 0; i < MAX_POLLS; i++) {
      await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
      try {
        const res = await fetch("/api/audit/batch/status", { credentials: "same-origin" });
        if (!res.ok) break;
        const body = await res.json();
        const q = body.queue ?? {};
        const active = q.active ?? 0;
        const queued = q.queued ?? 0;
        const retrying = q.retrying ?? 0;
        setQueueStatus({ active, queued, retrying });

        if (active === 0 && queued === 0 && retrying === 0) {
          idle++;
          if (idle >= IDLE_POLLS_BEFORE_STOP) break;
        } else {
          idle = 0;
        }
      } catch {
        break;
      }
    }
    setQueuePolling(null);
  }

  if (!available) {
    return (
      <div className="mx-auto mt-14 max-w-md text-center font-mono text-[12px] text-muted">
        <ShieldCheck className="mx-auto mb-3 h-8 w-8 text-eyeshine-dim" />
        <p className="text-ash">GitHub integration needs an operator session.</p>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 font-mono text-[12px]">
      {banner && (
        <div
          className={`border px-3 py-2.5 text-[11px] leading-relaxed ${
            banner.kind === "success"
              ? "border-eyeshine-dim/40 bg-eyeshine/5 text-eyeshine"
              : "border-[var(--color-gravity-0)]/40 bg-[var(--color-gravity-0-bg)] text-[var(--color-gravity-0)]"
          }`}
        >
          {banner.text}
        </div>
      )}

      {}
      <div className="flex flex-wrap items-center gap-2">
        {githubAppSlug ? (
          <a
            href={`https://github.com/apps/${githubAppSlug}/installations/new`}
            className="flex items-center gap-2 h-9 px-4 bg-eyeshine hover:bg-eyeshine-dim text-ground font-bold uppercase tracking-[0.1em] text-[11px] transition-colors"
          >
            <Github className="h-3.5 w-3.5" />
            {installations && installations.length > 0 ? "Connect another account" : "Connect a repo"}
          </a>
        ) : (
          <span className="text-muted">
            GitHub App integration is not configured on this server.
          </span>
        )}
        <button
          onClick={() => void load()}
          disabled={loading}
          className="flex items-center gap-2 h-9 px-4 border border-line text-ash hover:border-eyeshine-dim hover:text-eyeshine disabled:opacity-40 uppercase tracking-[0.1em] text-[11px] transition-colors"
        >
          {loading ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <RefreshCw className="h-3.5 w-3.5" />
          )}
          Refresh
        </button>
      </div>

      {}
      <section>
        <div className="mb-1.5 text-[10px] uppercase tracking-[0.16em] text-muted">
          Connected accounts
        </div>
        <div className="border border-line bg-ground">
          {installations === null ? (
            <div className="px-3 py-2 text-muted">(loading)</div>
          ) : installations.length === 0 ? (
            <div className="px-3 py-2 text-muted">
              Nothing connected yet - click "Connect a repo" above, pick a repo on GitHub,
              and Sentinel will audit its pull requests automatically.
            </div>
          ) : (
            installations.map((inst) => (
              <div
                key={inst.installationId}
                className="flex items-center gap-2 border-b border-line px-3 py-1.5 last:border-b-0"
              >
                <Github className="h-3.5 w-3.5 shrink-0 text-eyeshine-dim" />
                <span className="flex-1 truncate text-bone">{inst.accountLogin}</span>
                <span className="text-[10px] text-muted">
                  connected {new Date(inst.installedAt).toLocaleDateString()}
                </span>
                <a
                  href={`https://github.com/settings/installations/${inst.installationId}`}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center h-6 px-2 border border-line text-muted hover:border-eyeshine-dim hover:text-eyeshine text-[10px] uppercase tracking-wider transition-colors"
                >
                  Manage repos
                </a>
              </div>
            ))
          )}
        </div>
      </section>

      {}
      {repos && repos.length > 0 && (
        <section>
          <div className="mb-1.5 text-[10px] uppercase tracking-[0.16em] text-muted">
            Repos - scan and treat
          </div>
          <div className="flex flex-col gap-2">
            {repos.map((repo) => {
              const result = scanResults[repo.fullName];
              const preview = previews[repo.fullName];
              const runResult = runResults[repo.fullName];
              return (
                <div key={repo.fullName} className="border border-line bg-ground">
                  <div className="flex items-center gap-2 px-3 py-1.5">
                    <Github className="h-3.5 w-3.5 shrink-0 text-eyeshine-dim" />
                    <span className="flex-1 truncate text-bone">{repo.fullName}</span>
                    <span className="text-[10px] text-muted">{repo.defaultBranch}</span>
                    <button
                      onClick={() => void scanRepo(repo)}
                      disabled={scanning[repo.fullName]}
                      className="flex items-center gap-1.5 h-6 px-2.5 border border-line text-muted hover:border-eyeshine-dim hover:text-eyeshine disabled:opacity-40 text-[10px] uppercase tracking-wider transition-colors"
                    >
                      {scanning[repo.fullName] ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <ShieldCheck className="h-3 w-3" />
                      )}
                      Scan dependencies
                    </button>
                    <button
                      onClick={() => void previewRepoScan(repo)}
                      disabled={previewing[repo.fullName] || running[repo.fullName]}
                      className="flex items-center gap-1.5 h-6 px-2.5 border border-line text-muted hover:border-eyeshine-dim hover:text-eyeshine disabled:opacity-40 text-[10px] uppercase tracking-wider transition-colors"
                    >
                      {previewing[repo.fullName] ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <FileSearch className="h-3 w-3" />
                      )}
                      Audit whole repo
                    </button>
                  </div>

                  {preview && "error" in preview && (
                    <div className="border-t border-line px-3 py-2 text-[11px] text-[var(--color-gravity-0)]">
                      {preview.error}
                    </div>
                  )}

                  {preview && !("error" in preview) && (
                    <div className="border-t border-line px-3 py-2">
                      {preview.fileCount === 0 ? (
                        <p className="text-[11px] text-muted">
                          Nothing left to audit after filtering - {preview.skippedByFilter}{" "}
                          file(s) skipped (binaries, lockfiles, vendored code, anything
                          that looks like a secret).
                        </p>
                      ) : (
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px]">
                          <span className="text-bone">
                            {preview.fileCount} file{preview.fileCount === 1 ? "" : "s"} to
                            audit
                          </span>
                          <span className="text-muted">
                            est. {formatTokens(preview.estimatedTokens)} tokens
                          </span>
                          <span className="text-eyeshine-dim">
                            est. {formatUsd(preview.estimatedCostUsd)}
                          </span>
                          {preview.skippedByFilter > 0 && (
                            <span className="text-muted">
                              {preview.skippedByFilter} filtered out
                            </span>
                          )}
                          {preview.droppedByCap > 0 && (
                            <span className="text-[var(--color-gravity-0)]">
                              {preview.droppedByCap} more past the per-run cap
                            </span>
                          )}
                          {preview.truncated && (
                            <span className="text-[var(--color-gravity-0)]">
                              repo tree was truncated by GitHub - this is a partial view
                            </span>
                          )}
                          <span className="flex-1" />
                          <button
                            onClick={() => void runRepoScan(repo)}
                            disabled={running[repo.fullName]}
                            className="flex items-center gap-1.5 h-6 px-2.5 bg-eyeshine hover:bg-eyeshine-dim text-ground disabled:opacity-40 text-[10px] font-bold uppercase tracking-wider transition-colors"
                          >
                            {running[repo.fullName] ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <FileSearch className="h-3 w-3" />
                            )}
                            Confirm and audit
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {runResult && "error" in runResult && (
                    <div className="border-t border-line px-3 py-2 text-[11px] text-[var(--color-gravity-0)]">
                      {runResult.error}
                    </div>
                  )}

                  {runResult && !("error" in runResult) && (
                    <div className="border-t border-line px-3 py-2 text-[11px] text-muted">
                      <p>
                        Accepted - fetching and queueing {runResult.requested} file(s). The
                        queue processes one audit at a time, so this can take a while for a
                        larger repo.
                      </p>
                      {queuePolling === repo.fullName && queueStatus && (
                        <p className="mt-1 flex items-center gap-1.5">
                          <Loader2 className="h-3 w-3 animate-spin text-eyeshine-dim" />
                          <span className="text-bone">Queue status:</span>{" "}
                          {queueStatus.active} running, {queueStatus.queued} waiting
                          {queueStatus.retrying > 0 && `, ${queueStatus.retrying} retrying`}.
                          Not scoped to just this run - the whole audit queue, which on this
                          deployment is realistically just you.
                        </p>
                      )}
                      {queuePolling === null &&
                        queueStatus &&
                        queueStatus.active === 0 &&
                        queueStatus.queued === 0 && (
                          <p className="mt-1 text-eyeshine-dim">
                            Queue is empty - results should be in Audit History now.
                          </p>
                        )}
                    </div>
                  )}

                  {result && "error" in result && (
                    <div className="border-t border-line px-3 py-2 text-[11px] text-[var(--color-gravity-0)]">
                      {result.error}
                    </div>
                  )}

                  {result && !("error" in result) && (
                    <div className="border-t border-line px-3 py-2">
                      {result.checkedFiles.length === 0 ? (
                        <p className="text-[11px] text-muted">
                          No package-lock.json or requirements.txt at the root of{" "}
                          {repo.defaultBranch}.
                        </p>
                      ) : result.remediations.length === 0 ? (
                        <p className="text-[11px] text-muted">
                          Checked {result.checkedFiles.join(", ")} - nothing with a known fix.
                        </p>
                      ) : (
                        <div className="flex flex-col gap-1.5">
                          {result.remediations.map((rem) => {
                            const key = remediationKey(repo.fullName, rem);
                            const outcome = remediationOutcomes[key];
                            return (
                              <div
                                key={key}
                                className="flex flex-wrap items-center gap-2 border border-line-soft bg-raised/40 px-2.5 py-1.5"
                              >
                                <span className="text-bone">{rem.package}</span>
                                <span className="text-[10px] text-muted">
                                  {rem.currentVersion} {"->"} {rem.fixedVersion}
                                </span>
                                <span className="text-[10px] text-eyeshine-dim">
                                  {rem.advisoryId}
                                </span>
                                <span className="flex-1" />

                                {outcome?.ok ? (
                                  <a
                                    href={outcome.pr.htmlUrl}
                                    target="_blank"
                                    rel="noreferrer"
                                    className="flex items-center gap-1.5 h-6 px-2.5 border border-eyeshine-dim text-eyeshine text-[10px] uppercase tracking-wider transition-colors"
                                  >
                                    <ExternalLink className="h-3 w-3" />
                                    PR #{outcome.pr.number}
                                  </a>
                                ) : rem.transitive ? (
                                  <span className="text-[10px] text-muted">
                                    transitive - cannot auto-fix
                                  </span>
                                ) : (
                                  <button
                                    onClick={() => void generateFix(repo, rem)}
                                    disabled={remediating[key]}
                                    className="flex items-center gap-1.5 h-6 px-2.5 bg-eyeshine hover:bg-eyeshine-dim text-ground disabled:opacity-40 text-[10px] font-bold uppercase tracking-wider transition-colors"
                                  >
                                    {remediating[key] ? (
                                      <Loader2 className="h-3 w-3 animate-spin" />
                                    ) : (
                                      <Wrench className="h-3 w-3" />
                                    )}
                                    Generate fix PR
                                  </button>
                                )}

                                {outcome && "reason" in outcome && (
                                  <p className="w-full text-[10px] text-[var(--color-gravity-0)]">
                                    {outcome.reason}
                                  </p>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {}
      <div className="border border-line bg-raised/40 px-3 py-2.5 text-[11px] leading-relaxed text-muted">
        <span className="text-ash">How this works.</span> Connecting installs Sentinel's
        GitHub App on the repos you pick - no access token to manage. Every pull request
        opened against a connected repo gets audited automatically: findings post as a
        real PR review comment, and the commit status reflects whether anything blocking
        was found. "Scan dependencies" checks a repo's current lockfile against known
        advisories on request, and "Generate fix PR" opens a real pull request bumping
        the vulnerable package - diagnosis and treatment, not just the former. Neither
        one touches the rest of the repo's code - for that, "Audit whole repo" walks
        every file at the current branch through the same four-detector pipeline a
        pasted payload goes through, after showing the file count and an estimated
        cost and waiting for confirmation before anything is queued.
      </div>
    </div>
  );
}
