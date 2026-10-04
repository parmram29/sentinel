
import { useEffect, useState } from "react";
import { Github, Loader2, RefreshCw, ShieldCheck } from "lucide-react";

interface Installation {
  installationId: number;
  accountLogin: string;
  installedAt: string;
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

export default function GitHubPanel({ available, githubAppSlug }: Props) {
  const [installations, setInstallations] = useState<Installation[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [banner] = useState(setupBanner);

  async function load() {
    setLoading(true);
    try {
      const res = await fetch("/api/github/installations", { credentials: "same-origin" });
      if (res.ok) {
        const body = await res.json();
        setInstallations(body.installations ?? []);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (available) void load();

  }, [available]);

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
      <div className="border border-line bg-raised/40 px-3 py-2.5 text-[11px] leading-relaxed text-muted">
        <span className="text-ash">How this works.</span> Connecting installs Sentinel's
        GitHub App on the repos you pick - no access token to manage. Every pull request
        opened against a connected repo gets audited automatically: findings post as a
        real PR review comment, and the commit status reflects whether anything blocking
        was found.
      </div>
    </div>
  );
}
