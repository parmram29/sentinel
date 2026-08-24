import React, { useState, useRef, useEffect } from 'react';
import { Shield, ShieldAlert, ShieldCheck, Terminal, Code, Lock, AlertTriangle, CheckCircle, Loader2, Upload, Download, FileText, ChevronRight, ChevronDown, Play, History, Clock, X, Globe, LogOut, Files, Trash2, RotateCcw } from 'lucide-react';
import { AuditResult, CliExecutionResult, HistoryEntry, LoadedFile } from './types';
import { performAudit, executeCliCommand, fetchUrlContent } from './services/auditService';
import { exportReport } from './utils/exportUtils';
import { supabase, supabaseConfigured } from './lib/supabase';
import { ModelRate, estimateCost, estimateInputTokens, formatTokens, formatUsd } from './lib/estimate';
import AuthGate from './components/AuthGate';

interface RuntimeConfig {
  publicDemo: boolean;
  cliEnabled: boolean;
  maxPayload: number;
  demoAvailable: boolean | null;
  /** Cost fields below are served only to operators. */
  isOperator: boolean;
  model?: string;
  rate?: ModelRate;
  maxOutputTokens?: number;
  runBudgetUsd?: number;
  ladder?: { model: string; fromChars: number; rate: ModelRate }[];
}

export default function App() {
  const [session, setSession] = useState<any>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [config, setConfig] = useState<RuntimeConfig | null>(null);
  const [showLogin, setShowLogin] = useState(false);

  // The server decides whether login is required, which features exist, and
  // whether this caller may see cost detail. Refetched when the session
  // changes, because operator status is derived from the token.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const headers: Record<string, string> = {};
      if (supabaseConfigured) {
        const { data } = await supabase.auth.getSession();
        const token = data.session?.access_token;
        if (token) headers.Authorization = `Bearer ${token}`;
      }
      try {
        const r = await fetch('/api/runtime', { headers });
        if (!cancelled) setConfig(r.ok ? await r.json() : null);
      } catch {
        if (!cancelled) setConfig(null);
      }
    })();
    return () => { cancelled = true; };
  }, [session]);

  useEffect(() => {
    // Without client config there is no Supabase client to talk to; touching
    // it here would throw after render and unmount the whole tree, replacing
    // the explanatory screen below with a blank page.
    if (!supabaseConfigured) {
      setAuthLoading(false);
      return;
    }
    supabase.auth.getSession().then(({ data: { session } }) => {
      setSession(session);
      setAuthLoading(false);
    });
    const { data: { subscription } } = supabase.auth.onAuthStateChange((_event, session) => {
      setSession(session);
    });
    return () => subscription.unsubscribe();
  }, []);

  const handleLogout = async () => {
    await supabase.auth.signOut();
    setSession(null);
  };

  const [inputCode, setInputCode] = useState('');
  const [isAuditing, setIsAuditing] = useState(false);
  const [auditResult, setAuditResult] = useState<AuditResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const HISTORY_KEY = 'sentinel_audit_history';
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [rightView, setRightView] = useState<'report' | 'history'>('report');

  const [files, setFiles] = useState<LoadedFile[]>([]);
  const [activePath, setActivePath] = useState<string | null>(null);
  const [skippedCount, setSkippedCount] = useState(0);
  const [showFileList, setShowFileList] = useState(true);

  // Real spend this run, accumulated from what each call reported - the batch
  // budget is enforced against this, not against estimates.
  const [spentUsd, setSpentUsd] = useState(0);
  const [isBatchRunning, setIsBatchRunning] = useState(false);
  const [batchCurrent, setBatchCurrent] = useState<string | null>(null);
  const [batchStop, setBatchStop] = useState<string | null>(null);

  // A session ties together every audit run without a manual reset, so a file
  // uploaded in parts continues one report instead of starting a new one each
  // time. Persisted so a page refresh does not silently split the session.
  const SESSION_KEY = 'sentinel_session_id';
  const [sessionId, setSessionId] = useState<string>(() => {
    try {
      const existing = localStorage.getItem(SESSION_KEY);
      if (existing) return existing;
    } catch {}
    const fresh = crypto.randomUUID();
    try { localStorage.setItem(SESSION_KEY, fresh); } catch {}
    return fresh;
  });

  const startNewSession = () => {
    const fresh = crypto.randomUUID();
    try { localStorage.setItem(SESSION_KEY, fresh); } catch {}
    setSessionId(fresh);
  };

  useEffect(() => {
    try {
      const stored = localStorage.getItem(HISTORY_KEY);
      if (stored) setHistory(JSON.parse(stored));
    } catch {
      localStorage.removeItem(HISTORY_KEY);
    }
  }, []);

  const saveToHistory = (result: AuditResult, input: string, filePath?: string) => {
    const entry: HistoryEntry = {
      id: crypto.randomUUID(),
      timestamp: Date.now(),
      trailId: result.managementSummary.auditTrailId,
      complianceStatus: result.managementSummary.complianceStatus,
      isSecure: result.isSecure,
      findingCount: result.findings.length,
      inputSummary: input.slice(0, 120).replace(/\s+/g, ' '),
      result,
      sessionId,
      filePath,
    };
    setHistory((prev) => {
      const updated = [entry, ...prev].slice(0, 50);
      try { localStorage.setItem(HISTORY_KEY, JSON.stringify(updated)); } catch {}
      return updated;
    });
  };

  const loadFromHistory = (entry: HistoryEntry) => {
    setAuditResult(entry.result);
    setError(null);
    setRightView('report');
  };

  const clearHistory = () => {
    setHistory([]);
    localStorage.removeItem(HISTORY_KEY);
  };

  const [activeTab, setActiveTab] = useState<'payload' | 'cli' | 'url'>('payload');
  const [cliCommand, setCliCommand] = useState('');
  const [isExecutingCli, setIsExecutingCli] = useState(false);
  const [cliOutput, setCliOutput] = useState<CliExecutionResult | null>(null);

  const [urlInput, setUrlInput] = useState('');
  const [isFetchingUrl, setIsFetchingUrl] = useState(false);
  const [urlFetchResult, setUrlFetchResult] = useState<{ content: string; scriptCount: number; url: string } | null>(null);
  const [showSourcePrompt, setShowSourcePrompt] = useState(false);
  const [urlSourceCode, setUrlSourceCode] = useState('');

  const handleFetchUrl = async () => {
    if (!urlInput.trim()) return;
    setIsFetchingUrl(true);
    setUrlFetchResult(null);
    setShowSourcePrompt(false);
    setUrlSourceCode('');
    setError(null);
    try {
      const result = await fetchUrlContent(urlInput.trim());
      setUrlFetchResult(result);
      setShowSourcePrompt(true);
    } catch (err: any) {
      setError(err.message || "Failed to fetch URL.");
    } finally {
      setIsFetchingUrl(false);
    }
  };

  const runUrlAudit = async (includeSource: boolean) => {
    if (!urlFetchResult) return;
    setShowSourcePrompt(false);
    const combined = includeSource && urlSourceCode.trim()
      ? `${urlFetchResult.content}\n\n--- User-Provided Source Code ---\n${urlSourceCode}`
      : urlFetchResult.content;
    setInputCode(combined);
    setActiveTab('payload');
    setIsAuditing(true);
    setError(null);
    setAuditResult(null);
    try {
      const { result, usage } = await performAudit(combined);
      setAuditResult(result);
      setSpentUsd((s) => s + usage.costUsd);
      saveToHistory(result, combined);
    } catch (err: any) {
      setError(err.message || "An error occurred during the audit.");
    } finally {
      setIsAuditing(false);
    }
  };

  const PRESET_COMMANDS = [
    { label: 'npm audit', cmd: 'npm audit' },
    { label: 'npm outdated', cmd: 'npm outdated' },
    { label: 'pip-audit', cmd: 'pip-audit' },
    { label: 'bandit', cmd: 'bandit -r .' },
    { label: 'semgrep', cmd: 'semgrep --config auto .' },
    { label: 'trivy fs', cmd: 'trivy fs .' },
    { label: 'git log', cmd: 'git log --oneline -20' },
    { label: 'package.json', cmd: 'cat package.json' },
    { label: 'requirements.txt', cmd: 'cat requirements.txt' },
  ] as const;

  const [isDevMode, setIsDevMode] = useState(false);

  // Cosmetic UI toggle only. Anything checked in the browser is public, so this
  // must never gate data or privileged actions - those are enforced server-side.
  const handleShieldClick = () => {
    setIsDevMode((d) => !d);
  };

  const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', '.next', 'build', '.cache', '__pycache__', '.venv', 'venv', '.idea', '.vscode']);
  const SKIP_EXTS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.zip', '.tar', '.gz', '.lock', '.map']);

  // Files matched by exact name rather than extension. Splitting a dotfile on
  // "." yields the whole name (".DS_Store" -> ".ds_store"), so an extension
  // list never catches them.
  //
  // Two different reasons to skip, both important:
  //   - OS/editor noise (.DS_Store, Thumbs.db) is binary and produces the
  //     mojibake that made this list necessary.
  //   - Credential files are worse than noise: uploading a folder would
  //     otherwise send the user's own secrets to a third-party model.
  const SKIP_NAMES = new Set([
    '.ds_store', 'thumbs.db', 'desktop.ini', '.localized',
    '.env', '.env.local', '.env.production', '.env.development', '.env.test',
    'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', '.npmrc', '.netrc',
    'credentials', 'secrets.json',
  ]);
  const SECRET_EXTS = new Set(['.pem', '.key', '.p12', '.pfx', '.keystore', '.jks']);

  /**
   * Extension and name lists only catch what they have been told about. A
   * content check catches the rest: binary files contain NUL bytes and a high
   * proportion of non-printable characters, which no source file does.
   *
   * This matters beyond cosmetics - binary bytes read as text become invalid
   * sequences that the provider can reject outright, so an unfiltered file
   * takes the whole audit down with it.
   */
  const looksBinary = (text: string) => {
    const sample = text.slice(0, 2000);
    if (sample.includes('\u0000')) return true; // NUL - never in source text
    if (sample.length === 0) return false;
    // Count control characters other than tab, newline, carriage return.
    let odd = 0;
    for (const ch of sample) {
      const c = ch.charCodeAt(0);
      if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffd) odd++;
    }
    return odd / sample.length > 0.05;
  };

  /** Too large for the server to accept, so it can never be audited as-is. */
  const isOversized = (f: LoadedFile) => f.content.length > config.maxPayload;

  const clearAll = () => {
    setInputCode('');
    setFiles([]);
    setActivePath(null);
    setAuditResult(null);
    setError(null);
    setSkippedCount(0);
    setSpentUsd(0);
    setBatchStop(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
    if (folderInputRef.current) folderInputRef.current.value = '';
  };

  // Files are kept as a list rather than concatenated into one payload.
  // A folder flattened into a single blob is both too large to audit and
  // impossible to navigate; as separate entries each can be opened and
  // audited on its own, and its findings kept alongside it.
  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const uploaded = e.target.files;
    if (!uploaded || uploaded.length === 0) return;

    const loaded: LoadedFile[] = [];
    let skipped = 0;
    for (let i = 0; i < uploaded.length; i++) {
      const file = uploaded[i];
      const path = (file as any).webkitRelativePath || file.name;
      const parts = path.split('/');
      const name = file.name.toLowerCase();
      const ext = '.' + name.split('.').pop();
      if (parts.some((p: string) => SKIP_DIRS.has(p))) { skipped++; continue; }
      if (SKIP_NAMES.has(name)) { skipped++; continue; }
      if (name.startsWith('.env.')) { skipped++; continue; }
      if (SKIP_EXTS.has(ext) || SECRET_EXTS.has(ext)) { skipped++; continue; }
      if (file.size > 100_000) { skipped++; continue; }
      try {
        const content = await file.text();
        // Last line of defence: anything that reads as binary regardless of
        // its name. Sending these produces mojibake at best and a rejected
        // request at worst.
        if (looksBinary(content)) { skipped++; continue; }
        loaded.push({ path, content, size: file.size, status: 'pending' });
      } catch { skipped++; }
    }

    loaded.sort((a, b) => a.path.localeCompare(b.path));
    setFiles((prev) => {
      // Re-uploading the same path replaces it rather than duplicating.
      const byPath = new Map(prev.map((f) => [f.path, f]));
      for (const f of loaded) byPath.set(f.path, f);
      return [...byPath.values()].sort((a, b) => a.path.localeCompare(b.path));
    });
    setSkippedCount(skipped);
    if (loaded.length > 0) openFile(loaded[0].path, loaded);

    if (fileInputRef.current) fileInputRef.current.value = '';
    if (folderInputRef.current) folderInputRef.current.value = '';
  };

  /** Show a file's content, and its findings if it has already been audited. */
  const openFile = (path: string, source?: LoadedFile[]) => {
    const list = source ?? files;
    const file = list.find((f) => f.path === path);
    if (!file) return;
    setActivePath(path);
    setInputCode(file.content);
    setAuditResult(file.result ?? null);
    setError(file.error ?? null);
    setRightView('report');
  };

  const removeFile = (path: string) => {
    setFiles((prev) => {
      const next = prev.filter((f) => f.path !== path);
      if (activePath === path) {
        if (next.length > 0) openFile(next[0].path, next);
        else { setActivePath(null); setInputCode(''); setAuditResult(null); }
      }
      return next;
    });
  };

  const runAudit = async () => {
    if (!inputCode.trim()) return;
    setIsAuditing(true);
    setError(null);
    setAuditResult(null);
    const path = activePath;
    if (path) setFiles((prev) => prev.map((f) => f.path === path ? { ...f, status: 'auditing' } : f));
    try {
      const { result, usage } = await performAudit(inputCode);
      setAuditResult(result);
      setSpentUsd((s) => s + usage.costUsd);
      saveToHistory(result, inputCode, path ?? undefined);
      // Keep the result on the file so switching away and back does not lose
      // it, and so the list can show what has already been covered.
      if (path)
        setFiles((prev) => prev.map((f) =>
          f.path === path ? { ...f, status: 'done', result, error: undefined } : f));
    } catch (err: any) {
      const message = err.message || "An error occurred during the audit.";
      setError(message);
      if (path)
        setFiles((prev) => prev.map((f) =>
          f.path === path ? { ...f, status: 'error', error: message } : f));
    } finally {
      setIsAuditing(false);
    }
  };

  /**
   * Audit every file that has not been audited yet, one at a time.
   *
   * Sequential rather than parallel: the server rate-limits audits, and a
   * batch has to stop the moment it would cross the budget - which is only
   * knowable after each call reports what it actually cost. Estimates decide
   * whether to start a file; real spend decides whether to continue.
   */
  // SCALE (5k users): audits run one at a time from the browser, so a 40-file
  // batch is 40 sequential round trips and the tab must stay open. For real
  // volume, POST the batch to a server-side job queue (BullMQ/SQS) with a small
  // worker pool and stream progress back over SSE. See docs/COST-MODEL.md.
  const runBatchAudit = async () => {
    const queue = files.filter((f) => f.status !== 'done' && !isOversized(f));
    if (queue.length === 0) return;

    setIsBatchRunning(true);
    setError(null);
    setBatchStop(null);
    let spent = spentUsd;
    let completed = 0;

    for (const file of queue) {
      // Only an operator has the pricing needed to project ahead; for anyone
      // else the server's own budget is the stop, and it returns a clear
      // message when it trips.
      if (config.isOperator && config.rate && config.runBudgetUsd != null) {
        const projected = estimateCost(file.content.length, maxOut, rate);
        if (spent + projected > config.runBudgetUsd) {
          setBatchStop(
            `Stopped at the ${formatUsd(config.runBudgetUsd)} run limit after ${completed} file${completed === 1 ? '' : 's'}. ` +
            `${queue.length - completed} not audited. Raise AUDIT_RUN_BUDGET_USD or audit the rest individually.`
          );
          break;
        }
      }

      setBatchCurrent(file.path);
      setFiles((prev) => prev.map((f) => f.path === file.path ? { ...f, status: 'auditing' } : f));
      try {
        const { result, usage } = await performAudit(file.content);
        spent += usage.costUsd;
        setSpentUsd(spent);
        completed++;
        setFiles((prev) => prev.map((f) =>
          f.path === file.path ? { ...f, status: 'done', result, error: undefined } : f));
        saveToHistory(result, file.content, file.path);
        // Show progress as it happens rather than only at the end.
        setActivePath(file.path);
        setInputCode(file.content);
        setAuditResult(result);
      } catch (err: any) {
        const message = err.message || 'Audit failed.';
        setFiles((prev) => prev.map((f) =>
          f.path === file.path ? { ...f, status: 'error', error: message } : f));
        // One bad file should not abandon the rest of the batch, but a budget
        // or auth failure will hit every remaining file the same way.
        if (/limit|budget|denied|authoriz|Authentication/i.test(message)) {
          setBatchStop(`Stopped after ${completed} file${completed === 1 ? '' : 's'}: ${message}`);
          break;
        }
      }
    }

    setBatchCurrent(null);
    setIsBatchRunning(false);
  };

  const runCliCommand = async () => {
    if (!cliCommand.trim()) return;
    setIsExecutingCli(true);
    setCliOutput(null);
    try {
      const result = await executeCliCommand(cliCommand);
      setCliOutput(result);
    } catch (err: any) {
      setCliOutput({ stdout: '', stderr: '', error: err.message || "Execution failed." });
    } finally {
      setIsExecutingCli(false);
    }
  };

  // Without the client-side Supabase config there is nothing to render, and
  // failing silently costs more time than any other error here - the variables
  // are baked in at build time, so this needs a rebuild, not a restart.
  if (!supabaseConfigured) {
    return (
      <div className="min-h-screen bg-zinc-950 flex items-center justify-center px-4">
        <div className="max-w-lg rounded-lg border border-amber-500/30 bg-amber-500/5 p-6">
          <h1 className="flex items-center gap-2 font-mono text-sm text-amber-400 mb-3">
            <AlertTriangle className="w-4 h-4" />Client configuration missing
          </h1>
          <p className="text-xs text-zinc-400 font-mono leading-relaxed mb-3">
            This build has no <code className="text-zinc-200">VITE_SUPABASE_URL</code> or{' '}
            <code className="text-zinc-200">VITE_SUPABASE_ANON_KEY</code>. They are inlined
            when the bundle is built, so setting them now is not enough - the app has to be
            rebuilt.
          </p>
          <pre className="text-[11px] font-mono bg-zinc-950 border border-zinc-800 rounded p-3 text-zinc-400 overflow-x-auto">
{`# add both to .env, then
npm run build
npm start`}
          </pre>
          <p className="text-[11px] text-zinc-500 font-mono mt-3">
            Run <code className="text-zinc-300">npm run doctor</code> to check the rest of the setup.
          </p>
        </div>
      </div>
    );
  }

  if (authLoading || !config) {
    return (
      <div className="min-h-screen bg-zinc-950 flex items-center justify-center">
        <Loader2 className="w-8 h-8 text-emerald-500 animate-spin" />
      </div>
    );
  }

  // In demo mode anyone can run an audit, so login is offered rather than
  // required - a visitor should reach the tool without creating an account.
  const needsLogin = !session && (!config.publicDemo || showLogin);
  if (needsLogin) {
    return (
      <AuthGate
        onAuth={() => {
          setShowLogin(false);
          supabase.auth.getSession().then(({ data: { session } }) => setSession(session));
        }}
        onCancel={config.publicDemo ? () => setShowLogin(false) : undefined}
      />
    );
  }

  // Cost detail is served only to operators, so everyone else gets a plain
  // file count with no pricing, models, or budgets anywhere in the UI.
  const showCost = Boolean(config.isOperator && config.rate);
  const rate: ModelRate = config.rate ?? { input: 0, output: 0 };
  const maxOut = config.maxOutputTokens ?? 4000;
  const runBudget = config.runBudgetUsd ?? Infinity;

  // What auditing the not-yet-audited files would cost, and how much of that
  // fits the run budget - shown before spending anything.
  const pending = files.filter((f) => f.status !== 'done' && !isOversized(f));
  const oversized = files.filter(isOversized);
  const pendingTokens = pending.reduce((n, f) => n + estimateInputTokens(f.content.length), 0);
  const pendingCost = pending.reduce(
    (n, f) => n + estimateCost(f.content.length, maxOut, rate), 0);
  const budgetLeft = Math.max(0, runBudget - spentUsd);
  // Without pricing there is nothing to project against, so the batch simply
  // runs and the server's own budget stops it.
  const affordable = !showCost ? pending.length : (() => {
    let sum = 0, n = 0;
    for (const f of pending) {
      const c = estimateCost(f.content.length, maxOut, rate);
      if (spentUsd + sum + c > runBudget) break;
      sum += c; n++;
    }
    return n;
  })();

  // History grouped by session, newest first, so a report assembled from
  // several uploads reads as one continuing run rather than scattered entries.
  const sessionGroups = (() => {
    const groups: { id: string; entries: HistoryEntry[]; isCurrent: boolean }[] = [];
    for (const entry of history) {
      const key = entry.sessionId ?? 'legacy';
      const last = groups[groups.length - 1];
      if (last && last.id === key) last.entries.push(entry);
      else groups.push({ id: key, entries: [entry], isCurrent: key === sessionId });
    }
    return groups;
  })();

  const isDemoVisitor = !session;
  const cliAvailable = config.cliEnabled && !!session;
  // The CLI tab can disappear underneath a selection (on logout, or when the
  // server has execution disabled), so fall back rather than render a panel
  // whose tab is gone.
  const tab = activeTab === 'cli' && !cliAvailable ? 'payload' : activeTab;

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-300 font-sans selection:bg-emerald-500/30 flex flex-col">
      <header className="border-b border-zinc-800 bg-zinc-900/50 backdrop-blur-sm sticky top-0 z-10 shrink-0">
        <div className="max-w-7xl mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Shield
              className={`w-6 h-6 transition-colors cursor-pointer ${isDevMode ? 'text-purple-500' : 'text-emerald-500'}`}
              onClick={handleShieldClick}
            />
            <h1 className="font-mono text-lg font-medium text-zinc-100 tracking-tight">Sentinel Lite</h1>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase tracking-wider bg-zinc-800 text-zinc-400 border border-zinc-700 hidden sm:inline-block">
              v2.1.0-RT
            </span>
          </div>
          <div className="flex items-center gap-3 text-xs font-mono text-zinc-500">
            <div className="hidden md:flex items-center gap-1.5"><span>🐬</span><span className="font-mono text-[10px]">DSC-7</span></div>
            <div className="hidden md:flex items-center gap-1.5"><Lock className="w-3.5 h-3.5" /><span>BUILD-447</span></div>
            <div className="hidden md:flex items-center gap-1.5 text-emerald-500/80 border-l border-zinc-700 pl-3">
              <ShieldAlert className="w-3.5 h-3.5" /><span>Anomaly Detection Active</span>
            </div>
            <span className="hidden md:inline text-zinc-600 font-mono text-[10px] border-l border-zinc-700 pl-3">
              {isDemoVisitor ? 'Public demo' : session.user.email}
            </span>
            <button
              onClick={() => setRightView(v => v === 'history' ? 'report' : 'history')}
              className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded border font-mono text-[10px] uppercase tracking-wider transition-colors ${rightView === 'history' ? 'bg-zinc-700 border-zinc-600 text-zinc-200' : 'bg-zinc-900 border-zinc-700 text-zinc-500 hover:text-zinc-300'}`}
            >
              <History className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">History</span>
              {history.length > 0 && <span className="bg-emerald-500/20 text-emerald-400 px-1 rounded text-[9px]">{history.length}</span>}
            </button>
            {isDemoVisitor ? (
              <button
                onClick={() => setShowLogin(true)}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded border font-mono text-[10px] uppercase tracking-wider transition-colors bg-zinc-900 border-zinc-700 text-zinc-500 hover:text-emerald-400 hover:border-emerald-500/30"
              >
                <Lock className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Sign in</span>
              </button>
            ) : (
              <button
                onClick={handleLogout}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded border font-mono text-[10px] uppercase tracking-wider transition-colors bg-zinc-900 border-zinc-700 text-zinc-500 hover:text-red-400 hover:border-red-500/30"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Logout</span>
              </button>
            )}
          </div>
        </div>
      </header>

      {isDemoVisitor && (
        <div className="border-b border-emerald-500/20 bg-emerald-500/5 shrink-0">
          <div className="max-w-7xl mx-auto px-4 py-2 flex items-center gap-2 text-[11px] font-mono text-emerald-500/90">
            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
            <span>
              Public demo - run an audit with no account. Payloads up to{' '}
              {config.maxPayload.toLocaleString()} characters, subject to a daily limit.
            </span>
          </div>
        </div>
      )}

      <main className="max-w-7xl mx-auto px-4 py-6 grid grid-cols-1 lg:grid-cols-2 gap-6 flex-1 h-full min-h-0">
        <div className="flex flex-col gap-4 h-full min-h-[400px]">
          {isDevMode && (
            <div className="bg-purple-900/20 border border-purple-500/30 rounded-lg p-4 mb-2">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-purple-400 font-mono text-xs uppercase tracking-widest font-bold flex items-center gap-2">
                  <Terminal className="w-4 h-4" />Corporate Dev Mode Unlocked
                </h3>
                <button onClick={() => setIsDevMode(false)} className="text-zinc-500 hover:text-zinc-300 text-xs font-mono">[CLOSE]</button>
              </div>
              <p className="text-zinc-400 text-xs mb-3">AI logic is secured on the backend - prompt exposure prevented.</p>
              <div className="flex gap-2">
                <button onClick={() => setInputCode(p => p + '\n// [DEV-INJECT]: Bypass standard validation check\n')}
                  className="px-3 py-1.5 bg-purple-500/10 hover:bg-purple-500/20 text-purple-300 border border-purple-500/30 rounded font-mono text-xs transition-colors">
                  Inject Test Payload
                </button>
                <button onClick={() => console.log("Audit State:", auditResult)}
                  className="px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 border border-zinc-700 rounded font-mono text-xs transition-colors">
                  Dump State to Console
                </button>
              </div>
            </div>
          )}

          <div className="flex items-center justify-between flex-wrap gap-3">
            <div className="flex items-center gap-1 bg-zinc-900/50 p-1 rounded-lg border border-zinc-800">
              <button onClick={() => setActiveTab('payload')}
                className={`flex items-center gap-2 px-3 py-1.5 text-xs font-mono uppercase tracking-widest rounded transition-colors ${tab === 'payload' ? 'bg-zinc-800 text-zinc-200 shadow-sm' : 'text-zinc-500 hover:text-zinc-300'}`}>
                <Code className="w-4 h-4" />Target Payload
              </button>
              {cliAvailable && (
                <button onClick={() => setActiveTab('cli')}
                  className={`flex items-center gap-2 px-3 py-1.5 text-xs font-mono uppercase tracking-widest rounded transition-colors ${tab === 'cli' ? 'bg-zinc-800 text-zinc-200 shadow-sm' : 'text-zinc-500 hover:text-zinc-300'}`}>
                  <Terminal className="w-4 h-4" />CLI / Scripts
                </button>
              )}
              <button onClick={() => setActiveTab('url')}
                className={`flex items-center gap-2 px-3 py-1.5 text-xs font-mono uppercase tracking-widest rounded transition-colors ${tab === 'url' ? 'bg-zinc-800 text-zinc-200 shadow-sm' : 'text-zinc-500 hover:text-zinc-300'}`}>
                <Globe className="w-4 h-4" />URL Scan
              </button>
            </div>
            {tab === 'payload' && (
              <div className="flex items-center gap-2">
                <input type="file" multiple className="hidden" ref={fileInputRef} onChange={handleFileUpload} />
                <input type="file" multiple className="hidden" ref={folderInputRef} onChange={handleFileUpload} {...{ webkitdirectory: "" }} />
                <button onClick={() => fileInputRef.current?.click()}
                  className="flex items-center gap-2 px-3 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-zinc-700">
                  <Upload className="w-4 h-4" /><span className="hidden sm:inline-block">Files</span>
                </button>
                <button onClick={() => folderInputRef.current?.click()}
                  className="flex items-center gap-2 px-3 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-zinc-700">
                  <Upload className="w-4 h-4" /><span className="hidden sm:inline-block">Folder</span>
                </button>
                {(inputCode || files.length > 0) && (
                  <button onClick={clearAll} title="Clear loaded files and payload"
                    className="flex items-center gap-2 px-3 py-2 bg-zinc-800 hover:bg-red-900/30 text-zinc-400 hover:text-red-400 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-zinc-700 hover:border-red-500/30">
                    <Trash2 className="w-4 h-4" /><span className="hidden sm:inline-block">Clear</span>
                  </button>
                )}
                {pending.length > 0 && (
                  <button onClick={runBatchAudit} disabled={isAuditing || isBatchRunning || affordable === 0}
                    title={affordable === 0
                      ? `The ${formatUsd(runBudget)} run budget is used up`
                      : showCost
                        ? `Audit ${affordable} file${affordable === 1 ? '' : 's'} - about ${formatUsd(pendingCost)}`
                        : `Audit ${affordable} file${affordable === 1 ? '' : 's'}`}
                    className="flex items-center gap-2 px-4 py-2 bg-zinc-800 hover:bg-zinc-700 disabled:opacity-40 disabled:hover:bg-zinc-800 text-zinc-200 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-zinc-700">
                    {isBatchRunning
                      ? <><Loader2 className="w-4 h-4 animate-spin" />{pending.length - affordable >= 0 ? 'Auditing...' : ''}</>
                      : <><Files className="w-4 h-4" />Audit all ({affordable})</>}
                  </button>
                )}
                <button onClick={runAudit} disabled={isAuditing || isBatchRunning || !inputCode.trim()}
                  className="flex items-center gap-2 px-4 py-2 bg-emerald-500 hover:bg-emerald-400 disabled:bg-zinc-800 disabled:text-zinc-500 text-zinc-950 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors">
                  {isAuditing ? <><Loader2 className="w-4 h-4 animate-spin" />Scanning...</> : <><ShieldAlert className="w-4 h-4" />Run Audit</>}
                </button>
              </div>
            )}
          </div>

          {tab === 'url' ? (
            <div className="flex-1 flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <div className="flex-1 relative rounded-lg border border-zinc-800 bg-zinc-900/50 overflow-hidden focus-within:border-emerald-500/50 transition-colors flex items-center px-3">
                  <Globe className="w-4 h-4 text-emerald-500 shrink-0" />
                  <input type="url" value={urlInput} onChange={e => setUrlInput(e.target.value)}
                    onKeyDown={e => e.key === 'Enter' && handleFetchUrl()}
                    placeholder="https://example.com"
                    className="w-full py-3 px-2 bg-transparent text-zinc-300 font-mono text-sm focus:outline-none" />
                </div>
                <button onClick={handleFetchUrl} disabled={isFetchingUrl || !urlInput.trim()}
                  className="flex items-center gap-2 px-4 py-3 bg-emerald-500 hover:bg-emerald-400 disabled:bg-zinc-800 disabled:text-zinc-500 text-zinc-950 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors shrink-0">
                  {isFetchingUrl ? <Loader2 className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}Fetch
                </button>
              </div>
              <p className="text-[11px] font-mono text-zinc-600">Fetches public HTML + JavaScript. Read-only - like View Source.</p>
              {showSourcePrompt && urlFetchResult && (
                <div className="flex flex-col gap-3 p-4 rounded-lg border border-zinc-700 bg-zinc-900/70">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="text-sm font-mono text-zinc-200 font-semibold">URL fetched - {urlFetchResult.scriptCount} script(s) found</p>
                      <p className="text-xs font-mono text-zinc-500 mt-1">Want to include source code for a deeper backend analysis?</p>
                    </div>
                    <button onClick={() => setShowSourcePrompt(false)} className="text-zinc-600 hover:text-zinc-400"><X className="w-4 h-4" /></button>
                  </div>
                  <textarea value={urlSourceCode} onChange={e => setUrlSourceCode(e.target.value)}
                    placeholder="Paste backend source code here (optional)..."
                    rows={5}
                    className="w-full p-3 bg-zinc-950 text-zinc-300 font-mono text-xs rounded border border-zinc-800 focus:border-emerald-500/50 focus:outline-none resize-none" />
                  <div className="flex items-center gap-2">
                    <button onClick={() => runUrlAudit(true)} disabled={isAuditing}
                      className="flex items-center gap-2 px-4 py-2 bg-emerald-500 hover:bg-emerald-400 disabled:bg-zinc-800 text-zinc-950 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors">
                      <ShieldAlert className="w-4 h-4" />{urlSourceCode.trim() ? 'Audit URL + Source' : 'Audit URL Only'}
                    </button>
                    <button onClick={() => runUrlAudit(false)} disabled={isAuditing}
                      className="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-400 font-mono text-xs uppercase tracking-wider rounded transition-colors">
                      Skip
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : tab === 'payload' ? (
            <div className="flex-1 flex flex-col gap-3 min-h-0">
            {files.length > 0 && (
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 overflow-hidden shrink-0">
                <button onClick={() => setShowFileList((v) => !v)}
                  className="w-full px-3 py-2 flex items-center justify-between hover:bg-zinc-800/50 transition-colors">
                  <span className="flex items-center gap-2 text-[10px] font-mono uppercase tracking-widest text-zinc-400">
                    {showFileList ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                    <Files className="w-3.5 h-3.5" />
                    {files.length} file{files.length === 1 ? '' : 's'}
                    <span className="text-emerald-500/70">
                      {files.filter((f) => f.status === 'done').length} audited
                    </span>
                    {skippedCount > 0 && (
                      <span className="text-zinc-600">- {skippedCount} skipped</span>
                    )}
                  </span>
                </button>
                {/* Estimator: what a batch would cost, and what has been spent
                    so far, so the budget is visible before committing to it. */}
                <div className="px-3 py-2 border-t border-zinc-800 bg-zinc-950/50 flex items-center gap-x-4 gap-y-1 flex-wrap text-[10px] font-mono">
                  <span className="text-zinc-500">
                    {pending.length} pending
                    {showCost && <> | ~{formatTokens(pendingTokens)} tokens in</>}
                  </span>
                  {showCost && (
                    <>
                      <span className="text-zinc-400">
                        est. <span className={pendingCost > budgetLeft ? 'text-amber-400' : 'text-emerald-400'}>{formatUsd(pendingCost)}</span>
                      </span>
                      <span className="text-zinc-500">
                        spent <span className="text-zinc-300">{formatUsd(spentUsd)}</span> of {formatUsd(runBudget)}
                      </span>
                      <span className="text-zinc-600 ml-auto" title="Model ladder picks the cheapest tier that suits each file">
                        {config.ladder?.map((t) => t.model).join(' -> ') ?? config.model}
                      </span>
                    </>
                  )}
                </div>
                {showCost && pendingCost > budgetLeft && pending.length > 0 && (
                  <div className="px-3 py-1.5 border-t border-amber-500/20 bg-amber-500/5 text-[10px] font-mono text-amber-400/90">
                    Budget covers {affordable} of {pending.length} files. The rest need a higher AUDIT_RUN_BUDGET_USD.
                  </div>
                )}
                {oversized.length > 0 && (
                  <div className="px-3 py-1.5 border-t border-red-500/20 bg-red-500/5 text-[10px] font-mono text-red-400/90">
                    {oversized.length} file{oversized.length === 1 ? ' is' : 's are'} over the {config.maxPayload.toLocaleString()} character limit and cannot be audited{config.publicDemo ? ' in demo mode' : ''}. Split {oversized.length === 1 ? 'it' : 'them'} or raise the limit.
                  </div>
                )}
                {batchStop && (
                  <div className="px-3 py-1.5 border-t border-amber-500/20 bg-amber-500/5 text-[10px] font-mono text-amber-400/90 flex items-start gap-2">
                    <AlertTriangle className="w-3 h-3 shrink-0 mt-0.5" />
                    <span className="flex-1">{batchStop}</span>
                    <button onClick={() => setBatchStop(null)} className="text-amber-400/60 hover:text-amber-300">
                      <X className="w-3 h-3" />
                    </button>
                  </div>
                )}
                {showFileList && (
                  <div className="max-h-52 overflow-y-auto border-t border-zinc-800">
                    {files.map((f) => (
                      <div key={f.path}
                        className={`group flex items-center gap-2 px-3 py-1.5 cursor-pointer border-l-2 transition-colors ${
                          f.path === activePath
                            ? 'bg-zinc-800/70 border-emerald-500'
                            : 'border-transparent hover:bg-zinc-800/40'
                        }`}
                        onClick={() => openFile(f.path)}>
                        <span className="w-3.5 shrink-0 flex items-center justify-center">
                          {f.status === 'auditing' ? <Loader2 className="w-3 h-3 animate-spin text-emerald-500" />
                            : isOversized(f) ? <AlertTriangle className="w-3 h-3 text-red-500" />
                            : f.status === 'done' ? (f.result?.isSecure
                                ? <CheckCircle className="w-3 h-3 text-emerald-500" />
                                : <AlertTriangle className="w-3 h-3 text-amber-500" />)
                            : f.status === 'error' ? <X className="w-3 h-3 text-red-500" />
                            : <FileText className="w-3 h-3 text-zinc-600" />}
                        </span>
                        <span className={`flex-1 truncate font-mono text-[11px] ${
                            isOversized(f) ? 'text-red-400/70 line-through'
                            : f.path === activePath ? 'text-zinc-200' : 'text-zinc-400'}`}
                          title={isOversized(f)
                            ? `${f.path} - ${f.content.length.toLocaleString()} chars, over the ${config.maxPayload.toLocaleString()} limit`
                            : showCost
                              ? `${f.path} - ~${formatTokens(estimateInputTokens(f.content.length))} tokens, est. ${formatUsd(estimateCost(f.content.length, maxOut, rate))}`
                              : f.path}>
                          {f.path}
                        </span>
                        {batchCurrent === f.path && (
                          <span className="font-mono text-[9px] text-emerald-500 shrink-0">running</span>
                        )}
                        {f.status === 'done' && f.result && (
                          <span className={`font-mono text-[9px] px-1.5 rounded shrink-0 ${
                            f.result.findings.length > 0
                              ? 'bg-amber-500/10 text-amber-400'
                              : 'bg-emerald-500/10 text-emerald-400'
                          }`}>
                            {f.result.findings.length}
                          </span>
                        )}
                        <span className="font-mono text-[9px] text-zinc-600 shrink-0 w-14 text-right">
                          {(f.size / 1024).toFixed(1)}kb
                        </span>
                        <button onClick={(e) => { e.stopPropagation(); removeFile(f.path); }}
                          title="Remove from list"
                          className="opacity-0 group-hover:opacity-100 text-zinc-600 hover:text-red-400 transition-opacity shrink-0">
                          <X className="w-3 h-3" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
            <div className="flex-1 relative rounded-lg border border-zinc-800 bg-zinc-900/50 overflow-hidden focus-within:border-emerald-500/50 transition-colors min-h-0">
              {activePath && (
                <div className="px-3 py-1.5 border-b border-zinc-800 bg-zinc-900/70 flex items-center gap-2">
                  <FileText className="w-3 h-3 text-zinc-500 shrink-0" />
                  <span className="font-mono text-[11px] text-zinc-400 truncate">{activePath}</span>
                </div>
              )}
              <div className="relative w-full h-full">
  <textarea value={inputCode} onChange={(e) => setInputCode(e.target.value)}
    placeholder="Paste source code, IaC (Terraform/Bicep), configuration files, or logs here..."
    className="w-full h-full p-4 bg-transparent text-zinc-300 font-mono text-sm resize-none focus:outline-none" spellCheck={false} />
  {inputCode && (
    <div className={`text-right font-mono text-[10px] absolute bottom-2 right-2 ${inputCode.length > config.maxPayload * 0.8 ? 'text-red-400' : inputCode.length > config.maxPayload * 0.5 ? 'text-amber-400' : 'text-zinc-600'}`}>
      {inputCode.length.toLocaleString()} / {config.maxPayload.toLocaleString()} chars
      {inputCode.length > config.maxPayload * 0.8 && <span className="ml-2 text-red-400">! Near limit - consider removing large files</span>}
    </div>
  )}
</div>
            </div>
            </div>
          ) : (
            <div className="flex-1 flex flex-col gap-3">
              <div className="flex flex-wrap gap-1.5">
                {PRESET_COMMANDS.map(({ label, cmd }) => (
                  <button key={cmd} onClick={() => setCliCommand(cmd)}
                    className="px-2.5 py-1 text-[10px] font-mono uppercase tracking-wider bg-zinc-800 hover:bg-zinc-700 text-zinc-400 hover:text-zinc-200 border border-zinc-700 rounded transition-colors">
                    {label}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-2">
                <div className="flex-1 relative rounded-lg border border-zinc-800 bg-zinc-900/50 overflow-hidden focus-within:border-emerald-500/50 transition-colors flex items-center px-3">
                  <ChevronRight className="w-4 h-4 text-emerald-500 shrink-0" />
                  <input type="text" value={cliCommand} onChange={(e) => setCliCommand(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && runCliCommand()}
                    placeholder="Select a preset or type an allowed command..."
                    className="w-full py-3 px-2 bg-transparent text-zinc-300 font-mono text-sm focus:outline-none" spellCheck={false} />
                </div>
                <button onClick={runCliCommand} disabled={isExecutingCli || !cliCommand.trim()}
                  className="flex items-center gap-2 px-4 py-3 bg-emerald-500 hover:bg-emerald-400 disabled:bg-zinc-800 disabled:text-zinc-500 text-zinc-950 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors shrink-0">
                  {isExecutingCli ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}Execute
                </button>
              </div>
              <div className="flex-1 rounded-lg border border-zinc-800 bg-black overflow-hidden flex flex-col">
                <div className="px-4 py-2 border-b border-zinc-800 bg-zinc-900/50 flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase tracking-widest text-zinc-500">Terminal Output</span>
                  {cliOutput && (
                    <button onClick={() => { setInputCode(p => p ? p + '\n\n' + `STDOUT:\n${cliOutput.stdout}` : `STDOUT:\n${cliOutput.stdout}`); setActiveTab('payload'); }}
                      className="text-[10px] font-mono uppercase tracking-widest text-emerald-500 hover:text-emerald-400 transition-colors">
                      Send to Payload
                    </button>
                  )}
                </div>
                <div className="flex-1 p-4 overflow-y-auto font-mono text-xs whitespace-pre-wrap">
                  {!cliOutput && !isExecutingCli && <span className="text-zinc-600">Ready for command execution...</span>}
                  {isExecutingCli && <span className="text-emerald-500/70 animate-pulse">Executing command...</span>}
                  {cliOutput && (
                    <div className="flex flex-col gap-4">
                      {cliOutput.stdout && <div><span className="text-zinc-500 select-none">stdout &gt;</span><div className="text-zinc-300 mt-1">{cliOutput.stdout}</div></div>}
                      {cliOutput.stderr && <div><span className="text-amber-500/70 select-none">stderr &gt;</span><div className="text-amber-400 mt-1">{cliOutput.stderr}</div></div>}
                      {cliOutput.error && <div><span className="text-red-500/70 select-none">error &gt;</span><div className="text-red-400 mt-1">{cliOutput.error}</div></div>}
                      {!cliOutput.stdout && !cliOutput.stderr && !cliOutput.error && <span className="text-zinc-500 italic">Command executed with no output.</span>}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

        </div>
    
        <div className="flex flex-col gap-4 h-full min-h-[400px] lg:overflow-hidden">
          <div className="flex items-center justify-between flex-wrap gap-3">
            <h2 className="text-xs font-mono uppercase tracking-widest text-zinc-400 flex items-center gap-2">
              {rightView === 'history' ? <><History className="w-4 h-4" />Audit History</> : <><ShieldAlert className="w-4 h-4" />Audit Report</>}
            </h2>
            <div className="flex items-center gap-2">
              {rightView === 'history' && history.length > 0 && (
                <>
                  <button onClick={startNewSession}
                    title="Start a new session - later audits are grouped separately"
                    className="flex items-center gap-1.5 px-3 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-400 hover:text-zinc-200 font-mono text-xs rounded border border-zinc-700 transition-colors">
                    <RotateCcw className="w-3.5 h-3.5" />New session
                  </button>
                  <button onClick={clearHistory} className="flex items-center gap-1.5 px-3 py-2 bg-zinc-800 hover:bg-red-900/30 text-zinc-400 hover:text-red-400 font-mono text-xs rounded border border-zinc-700 hover:border-red-500/30 transition-colors">
                    <X className="w-3.5 h-3.5" />Clear
                  </button>
                </>
              )}
              {rightView === 'report' && auditResult && (
                <button onClick={() => exportReport(auditResult)} className="flex items-center gap-2 px-3 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-zinc-700">
                  <Download className="w-4 h-4" /><span className="hidden sm:inline-block">Export Sheet</span>
                </button>
              )}
            </div>
          </div>

          <div className="flex-1 rounded-lg border border-zinc-800 bg-zinc-900/50 overflow-y-auto p-4 flex flex-col gap-6">
            {rightView === 'history' && (
              history.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center text-zinc-600 gap-3 min-h-[200px]">
                  <History className="w-10 h-10 opacity-20" />
                  <p className="font-mono text-sm">No audits yet. Run your first scan.</p>
                </div>
              ) : (
                <div className="flex flex-col gap-4">
                  {sessionGroups.map(({ id, entries, isCurrent }) => {
                    const findings = entries.reduce((n, e) => n + e.findingCount, 0);
                    return (
                      <div key={id} className="flex flex-col gap-2">
                        <div className="flex items-center gap-2 px-1">
                          <span className={`text-[10px] font-mono uppercase tracking-widest ${isCurrent ? 'text-emerald-500' : 'text-zinc-500'}`}>
                            {isCurrent ? 'Current session' : 'Earlier session'}
                          </span>
                          <span className="text-[10px] font-mono text-zinc-600">
                            | {entries.length} audit{entries.length === 1 ? '' : 's'} | {findings} finding{findings === 1 ? '' : 's'}
                          </span>
                          <div className="flex-1 h-px bg-zinc-800" />
                        </div>
                        {entries.map((entry) => (
                          <button key={entry.id} onClick={() => loadFromHistory(entry)}
                            className="text-left p-3 rounded-lg border border-zinc-800 hover:border-zinc-600 bg-zinc-950 hover:bg-zinc-900 transition-colors">
                            <div className="flex items-start justify-between gap-3 mb-1">
                              <span className={`text-[10px] font-mono uppercase tracking-wider px-1.5 py-0.5 rounded border ${entry.isSecure ? 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20' : 'text-amber-400 bg-amber-500/10 border-amber-500/20'}`}>
                                {entry.isSecure ? 'Secure' : `${entry.findingCount} finding${entry.findingCount !== 1 ? 's' : ''}`}
                              </span>
                              <span className="text-[10px] font-mono text-zinc-600 flex items-center gap-1">
                                <Clock className="w-3 h-3" />{new Date(entry.timestamp).toLocaleString()}
                              </span>
                            </div>
                            {entry.filePath && (
                              <p className="text-[11px] text-emerald-500/70 font-mono truncate flex items-center gap-1">
                                <FileText className="w-3 h-3 shrink-0" />{entry.filePath}
                              </p>
                            )}
                            <p className="text-xs text-zinc-400 font-mono truncate">{entry.inputSummary}</p>
                            <p className="text-[10px] text-zinc-600 font-mono mt-1">{entry.complianceStatus}</p>
                          </button>
                        ))}
                      </div>
                    );
                  })}
                </div>
              )
            )}

            {rightView === 'report' && (
              <>
                {!auditResult && !isAuditing && !error && (
                  <div className="flex-1 flex flex-col items-center justify-center text-zinc-600 gap-3 min-h-[200px]">
                    <Shield className="w-12 h-12 opacity-20" />
                    <p className="font-mono text-sm text-center px-4">System idle. Awaiting payload for analysis.</p>
                  </div>
                )}
                {isAuditing && (
                  <div className="flex-1 flex flex-col items-center justify-center text-emerald-500/70 gap-4 min-h-[200px]">
                    <Loader2 className="w-10 h-10 animate-spin" />
                    <div className="font-mono text-xs uppercase tracking-widest animate-pulse text-center">Analyzing against standards/restrictions...</div>
                  </div>
                )}
                {error && (
                  <div className="p-4 rounded border border-red-500/20 bg-red-500/10 text-red-400 font-mono text-sm flex items-start gap-3">
                    <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
                    <div><div className="font-semibold mb-1">Audit Failure</div>{error}</div>
                  </div>
                )}
                {auditResult && (
                  <>
                    {auditResult.isSecure ? (
                      <div className="p-4 rounded border border-emerald-500/20 bg-emerald-500/10 text-emerald-400 font-mono text-sm flex items-center gap-3">
                        <ShieldCheck className="w-5 h-5 shrink-0" />
                        <span>Scan complete: No violations detected.</span>
                      </div>
                    ) : (
                      <div className="p-4 rounded border border-amber-500/20 bg-amber-500/10 text-amber-400 font-mono text-sm flex items-center gap-3">
                        <AlertTriangle className="w-5 h-5 shrink-0" />
                        <span>Scan complete: Vulnerabilities detected. Immediate remediation required.</span>
                      </div>
                    )}
                    {auditResult.findings.length > 0 && (
                      <div className="flex flex-col gap-4">
                        {auditResult.findings.map((finding, idx) => {
                          const isCritical = finding.severity.toLowerCase().includes('critical');
                          const isHigh = finding.severity.toLowerCase().includes('high');
                          const isMedium = finding.severity.toLowerCase().includes('medium');
                          const severityColor = isCritical ? 'text-red-400 bg-red-500/10 border-red-500/20' :
                            isHigh ? 'text-orange-400 bg-orange-500/10 border-orange-500/20' :
                            isMedium ? 'text-amber-400 bg-amber-500/10 border-amber-500/20' :
                            'text-blue-400 bg-blue-500/10 border-blue-500/20';
                          const highlightColor = isCritical || isHigh ? 'border-red-500/30 bg-red-500/5 text-red-300' : 'border-amber-500/30 bg-amber-500/5 text-amber-300';
                          return (
                            <div key={idx} className="rounded-lg border border-zinc-800 bg-zinc-950 overflow-hidden flex flex-col">
                              <div className="p-4 border-b border-zinc-800/50 bg-zinc-900/30 flex flex-wrap items-start justify-between gap-3">
                                <div className="flex-1 min-w-[200px]">
                                  <h3 className="text-sm font-semibold text-zinc-200 mb-1">{finding.finding}</h3>
                                  <div className="font-mono text-[10px] text-zinc-500 uppercase tracking-wider">{finding.domain}</div>
                                </div>
                                <span className={`inline-flex items-center px-2 py-1 rounded text-[10px] font-mono uppercase tracking-wider border ${severityColor}`}>{finding.severity}</span>
                              </div>
                              <div className="p-4 flex flex-col gap-4">
                                {finding.affectedCode && (
                                  <div className="flex flex-col gap-1.5">
                                    <div className="text-xs font-mono uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                                      <Code className="w-3.5 h-3.5" />Highlighted Problem Area
                                    </div>
                                    <pre className={`p-3 rounded border font-mono text-xs overflow-x-auto ${highlightColor}`}><code>{finding.affectedCode}</code></pre>
                                  </div>
                                )}
                                <div className="text-sm text-zinc-300">
                                  <strong className="text-zinc-400 font-mono text-xs uppercase tracking-wider block mb-1">Remediation:</strong>
                                  {finding.remediation}
                                </div>
                                {finding.detailedSteps && finding.detailedSteps.length > 0 && (
                                  <div className="mt-2 p-4 rounded bg-zinc-900 border border-zinc-800">
                                    <h4 className="text-xs font-mono uppercase tracking-wider text-emerald-500 flex items-center gap-2 mb-3">
                                      <FileText className="w-4 h-4" />Step-by-Step Remediation Sheet
                                    </h4>
                                    <ol className="space-y-2">
                                      {finding.detailedSteps.map((step, i) => (
                                        <li key={i} className="text-sm text-zinc-300 flex items-start gap-2">
                                          <span className="text-emerald-500/50 font-mono text-xs mt-0.5">{i + 1}.</span>
                                          <span className="flex-1">{step}</span>
                                        </li>
                                      ))}
                                    </ol>
                                  </div>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                    {auditResult.seniorDeveloperTips && auditResult.seniorDeveloperTips.length > 0 && (
                      <div className="mt-4 border-t border-zinc-800 pt-6">
                        <h3 className="text-xs font-mono uppercase tracking-widest text-purple-400 mb-4 flex items-center gap-2">
                          <Terminal className="w-4 h-4" />Pointers / Strategies
                        </h3>
                        <div className="p-4 rounded-lg bg-purple-900/10 border border-purple-500/20">
                          <ul className="space-y-3">
                            {auditResult.seniorDeveloperTips.map((tip, idx) => (
                              <li key={idx} className="text-sm text-zinc-300 flex items-start gap-3">
                                <span className="text-purple-500 mt-0.5">💡</span>
                                <span className="flex-1 leading-relaxed">{tip}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    )}
                    <div className="mt-4 border-t border-zinc-800 pt-6">
                      <h3 className="text-xs font-mono uppercase tracking-widest text-zinc-400 mb-4 flex items-center gap-2">
                        <CheckCircle className="w-4 h-4" />Management Workflow Output
                      </h3>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        <div className="p-3 rounded bg-zinc-950 border border-zinc-800/50">
                          <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500 mb-1">1. Compliance Status</div>
                          <div className="font-mono text-sm text-zinc-200">{auditResult.managementSummary.complianceStatus}</div>
                        </div>
                        <div className="p-3 rounded bg-zinc-950 border border-zinc-800/50">
                          <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500 mb-1">2. Legal Jurisdiction</div>
                          <div className="font-mono text-sm text-zinc-200">{auditResult.managementSummary.legalJurisdiction}</div>
                        </div>
                        <div className="p-3 rounded bg-zinc-950 border border-zinc-800/50">
                          <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500 mb-1">3. Executive Action Required</div>
                          <div className="font-mono text-sm text-zinc-200">{auditResult.managementSummary.executiveActionRequired}</div>
                        </div>
                        <div className="p-3 rounded bg-zinc-950 border border-zinc-800/50">
                          <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500 mb-1">4. Audit Trail ID</div>
                          <div className="font-mono text-xs text-emerald-500/70">{auditResult.managementSummary.auditTrailId}</div>
                        </div>
                      </div>
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}
