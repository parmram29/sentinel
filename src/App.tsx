/**
 * ===========================================================================
 *  SENTINEL - the front end, assembled
 * ===========================================================================
 *
 *  This file used to be 1,146 lines. It is now composition only: call the
 *  hooks, decide which screen applies, and lay out the panels. If you are
 *  looking for logic, it is not here - it is in src/client/, numbered so the
 *  directory listing is the table of contents.
 *
 *      C1  config      what the server says this caller may do
 *      C2  session     who is signed in
 *      C3  files       the uploaded folder, and what gets filtered out
 *      C4  audit       editor state, running audits, cost preview
 *      C5  history     past reports, grouped into sessions
 *      C6  tools       URL scan and CLI runner
 *      C7  screens     full-page states that replace the app
 *      C8  components  the panels
 *
 *  START HERE:  src/client/README.md  maps "I want to change X" to the file
 *  that owns X.
 *
 *  THE THREE GATES BELOW ARE ORDERED, AND THE ORDER MATTERS
 *    1. no client config  ->  explain (this one is unrecoverable at runtime)
 *    2. still loading     ->  spinner
 *    3. login required    ->  AuthGate
 *  Each depends on the previous having passed, so none may be reordered.
 */
import { useCallback, useEffect, useState } from "react";
import { History, ShieldAlert, ShieldCheck, Download } from "lucide-react";

import { exportReport } from "./utils/exportUtils";
import type { HistoryEntry } from "./types";
import AuthGate from "./components/AuthGate";

import { useRuntimeConfig } from "./client/01-config/runtime";
import { useAuthSession } from "./client/02-session/useAuthSession";
import { useCaptcha } from "./client/02-session/useCaptcha";
import { useFileWorkspace } from "./client/03-files/useFileWorkspace";
import { useEditor } from "./client/04-audit/useEditor";
import { useAuditRunner } from "./client/04-audit/useAuditRunner";
import { useCostPreview } from "./client/04-audit/useCostPreview";
import { useAuditHistory } from "./client/05-history/useAuditHistory";
import { useUrlScan } from "./client/06-tools/useUrlScan";
import { useCliRunner } from "./client/06-tools/useCliRunner";

import { LoadingScreen } from "./client/07-screens/GateScreens";
import Privacy from "./client/07-screens/Privacy";
import NotFound from "./client/07-screens/NotFound";
import { navigate, routeFor, type Route } from "./client/01-config/route";
import AppHeader from "./client/08-components/AppHeader";
import PayloadToolbar from "./client/08-components/PayloadToolbar";
import PayloadEditor from "./client/08-components/PayloadEditor";
import FileExplorer from "./client/08-components/FileExplorer";
import UrlScanPanel from "./client/08-components/UrlScanPanel";
import CliPanel from "./client/08-components/CliPanel";
import ReportPanel from "./client/08-components/ReportPanel";
import HistoryPanel, { HistoryActions } from "./client/08-components/HistoryPanel";
import DevModePanel from "./client/08-components/DevModePanel";

export default function App() {
  // WHICH SCREEN, DECIDED BEFORE ANYTHING EXPENSIVE RUNS.
  //
  //   The privacy page and the 404 need no session, no runtime config and no
  //   workspace, and mounting those for a mistyped URL would fetch and
  //   allocate for a screen that shows none of it. React requires hooks to
  //   run unconditionally, so the hooks below still execute - what this
  //   controls is what renders, and the early returns sit directly after the
  //   hook list for that reason.
  const [route, setRoute] = useState<Route>(() => routeFor(window.location.pathname));

  // The back button has to work, or pushState has made the address bar lie.
  useEffect(() => {
    const onPop = () => setRoute(routeFor(window.location.pathname));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const goHome = () => {
    navigate("/");
    setRoute("app");
  };

  const auth = useAuthSession();
  const config = useRuntimeConfig(auth.session);

  const editor = useEditor();
  const history = useAuditHistory();

  const [rightView, setRightView] = useState<"report" | "history">("report");
  const [activeTab, setActiveTab] = useState<"payload" | "cli" | "url">("payload");
  const [showFileList, setShowFileList] = useState(true);
  const [isDevMode, setIsDevMode] = useState(false);

  // maxPayload is 0 until the server answers; nothing renders until then.
  const workspace = useFileWorkspace(editor, config?.maxPayload ?? 0);

  // Pricing is served only to operators (server 7.5). Null means "no numbers",
  // and every cost display is conditional on it.
  const pricing =
    config?.isOperator && config.rate && config.runBudgetUsd != null
      ? {
          rate: config.rate,
          maxOutputTokens: config.maxOutputTokens ?? 4000,
          runBudgetUsd: config.runBudgetUsd,
        }
      : null;

  // THE CHALLENGE, AND WHO IS ASKED FOR ONE.
  //
  //   The server challenges anonymous demo traffic only (3.16), so an
  //   operator is never asked. The site key is withheld from them here as
  //   well as ignored there, which means the widget's script is not even
  //   fetched on the machine of somebody who has already signed in.
  const captcha = useCaptcha(config?.isOperator ? null : config?.captcha?.siteKey);

  // A fresh token per request. Failing to obtain one must not silently send
  // the request without it - the server would refuse, with a message far less
  // useful than the one the challenge itself produced.
  const getCaptchaToken = useCallback(() => captcha.execute(), [captcha]);

  const runner = useAuditRunner({
    editor,
    files: workspace.files,
    activePath: workspace.activePath,
    setActivePath: workspace.setActivePath,
    patchFile: workspace.patchFile,
    isOversized: workspace.isOversized,
    saveToHistory: history.saveToHistory,
    pricing,
    getCaptchaToken,
  });

  const cost = useCostPreview(
    workspace.files,
    workspace.isOversized,
    runner.spentUsd,
    pricing,
  );

  const urlScan = useUrlScan(
    (message) => editor.setError(message || null),
    getCaptchaToken,
  );
  const cli = useCliRunner();

  // -------------------------------------------------------------------------
  // Gate 0: a different page entirely. Neither of these needs to know who is
  // signed in, so they answer before the loading gate rather than after it -
  // a privacy policy that makes you wait for a session check is a privacy
  // policy somebody closes.
  // -------------------------------------------------------------------------
  if (route === "privacy") return <Privacy onBack={goHome} />;
  if (route === "unknown")
    return <NotFound path={window.location.pathname} onBack={goHome} />;

  // -------------------------------------------------------------------------
  // Gate 1: no client config. See C7.1 - this used to be a blank white page.
  // -------------------------------------------------------------------------

  // -------------------------------------------------------------------------
  // Gate 2: still finding out who we are and what we may do.
  // -------------------------------------------------------------------------
  if (auth.authLoading || !config) return <LoadingScreen />;

  // -------------------------------------------------------------------------
  // Gate 3: login. In demo mode it is OFFERED, not required - a visitor should
  // reach the tool without creating an account.
  // -------------------------------------------------------------------------
  if (!auth.session && (!config.publicDemo || auth.showLogin))
    return (
      <AuthGate
        onAuth={() => {
          auth.setShowLogin(false);
          auth.refresh();
        }}
        onCancel={config.publicDemo ? () => auth.setShowLogin(false) : undefined}
      />
    );

  const isDemoVisitor = !auth.session;
  const cliAvailable = config.cliEnabled && !!auth.session;
  // The CLI tab can disappear underneath a selection (on logout, or when the
  // server has execution disabled), so fall back rather than render a panel
  // whose tab is gone.
  const tab = activeTab === "cli" && !cliAvailable ? "payload" : activeTab;

  const clearAll = () => {
    editor.setInputCode("");
    editor.setAuditResult(null);
    editor.setError(null);
    workspace.clearFiles();
    runner.resetSpend();
  };

  const loadFromHistory = (entry: HistoryEntry) => {
    editor.setAuditResult(entry.result);
    editor.setError(null);
    setRightView("report");
  };

  const runUrlAudit = async (includeSource: boolean) => {
    const payload = urlScan.buildPayload(includeSource);
    if (!payload) return;
    urlScan.setShowSourcePrompt(false);
    editor.setInputCode(payload);
    setActiveTab("payload");
    await runner.runAudit(payload);
  };

  return (
    <div className="min-h-screen bg-ground text-ash font-sans selection:bg-eyeshine/30 flex flex-col">
      <AppHeader
        isDevMode={isDevMode}
        onToggleDevMode={() => setIsDevMode((d) => !d)}
        isDemoVisitor={isDemoVisitor}
        userEmail={auth.session?.email}
        onPrivacy={() => {
          navigate("/privacy");
          setRoute("privacy");
        }}
        historyCount={history.history.length}
        rightView={rightView}
        onToggleHistory={() =>
          setRightView((v) => (v === "history" ? "report" : "history"))
        }
        onSignIn={() => auth.setShowLogin(true)}
        onLogout={auth.logout}
      />

      {isDemoVisitor && (
        <div className="border-b border-eyeshine-dim bg-eyeshine/5 shrink-0">
          <div className="max-w-7xl mx-auto px-4 py-2 flex items-center gap-2 text-[11px] font-mono text-eyeshine/90">
            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
            <span>
              Public demo - run an audit with no account. Payloads up to{" "}
              {config.maxPayload.toLocaleString()} characters, subject to a daily limit.
            </span>
          </div>
        </div>
      )}

      <main className="max-w-7xl mx-auto px-4 py-6 grid grid-cols-1 lg:grid-cols-2 gap-6 flex-1 h-full min-h-0">
        {/* ---------------- left: input ---------------- */}
        <div className="flex flex-col gap-4 h-full min-h-[400px]">
          {isDevMode && (
            <DevModePanel
              onClose={() => setIsDevMode(false)}
              onInjectPayload={() =>
                editor.setInputCode(
                  (p) => p + "\n// [DEV-INJECT]: Bypass standard validation check\n",
                )
              }
              auditResult={editor.auditResult}
            />
          )}

          <PayloadToolbar
            tab={tab}
            setActiveTab={setActiveTab}
            cliAvailable={cliAvailable}
            fileInputRef={workspace.fileInputRef}
            folderInputRef={workspace.folderInputRef}
            onFileUpload={workspace.handleFileUpload}
            hasContent={Boolean(editor.inputCode || workspace.files.length > 0)}
            onClear={clearAll}
            pendingCount={cost.pending.length}
            affordable={cost.affordable}
            showCost={cost.showCost}
            pendingCost={cost.pendingCost}
            runBudget={cost.runBudget}
            isAuditing={runner.isAuditing}
            isBatchRunning={runner.isBatchRunning}
            canRunSingle={Boolean(editor.inputCode.trim())}
            onRunAudit={() => runner.runAudit()}
            onRunBatch={runner.runBatchAudit}
          />

          {tab === "url" ? (
            <UrlScanPanel
              urlInput={urlScan.urlInput}
              setUrlInput={urlScan.setUrlInput}
              isFetchingUrl={urlScan.isFetchingUrl}
              onFetch={urlScan.fetchUrl}
              urlFetchResult={urlScan.urlFetchResult}
              showSourcePrompt={urlScan.showSourcePrompt}
              onDismissPrompt={() => urlScan.setShowSourcePrompt(false)}
              urlSourceCode={urlScan.urlSourceCode}
              setUrlSourceCode={urlScan.setUrlSourceCode}
              onAudit={runUrlAudit}
              isAuditing={runner.isAuditing}
            />
          ) : tab === "payload" ? (
            <div className="flex-1 flex flex-col gap-3 min-h-0">
              <FileExplorer
                workspace={{
                  files: workspace.files,
                  activePath: workspace.activePath,
                  skippedCount: workspace.skippedCount,
                  isOversized: workspace.isOversized,
                  onOpen: workspace.openFile,
                  onRemove: workspace.removeFile,
                }}
                run={{
                  current: runner.batchCurrent,
                  stopReason: runner.batchStop,
                  onDismissStop: () => runner.setBatchStop(null),
                }}
                cost={
                  cost.showCost
                    ? {
                        rate: cost.rate,
                        maxOut: cost.maxOut,
                        pending: cost.pending,
                        oversized: cost.oversized,
                        pendingTokens: cost.pendingTokens,
                        pendingCost: cost.pendingCost,
                        budgetLeft: cost.budgetLeft,
                        affordable: cost.affordable,
                        spentUsd: runner.spentUsd,
                        runBudget: cost.runBudget,
                        ladderLabel:
                          config.ladder?.map((t) => t.model).join(" -> ") ?? config.model,
                      }
                    : null
                }
                limits={{ maxPayload: config.maxPayload, publicDemo: config.publicDemo }}
                expanded={showFileList}
                onToggleExpanded={() => setShowFileList((v) => !v)}
              />
              <PayloadEditor
                inputCode={editor.inputCode}
                setInputCode={editor.setInputCode}
                activePath={workspace.activePath}
                maxPayload={config.maxPayload}
              />
            </div>
          ) : (
            <CliPanel
              cliCommand={cli.cliCommand}
              setCliCommand={cli.setCliCommand}
              isExecutingCli={cli.isExecutingCli}
              cliOutput={cli.cliOutput}
              onRun={cli.runCliCommand}
              onSendToPayload={(stdout) => {
                editor.setInputCode((p) =>
                  p ? `${p}\n\nSTDOUT:\n${stdout}` : `STDOUT:\n${stdout}`,
                );
                setActiveTab("payload");
              }}
            />
          )}
        </div>

        {/* ---------------- right: output ---------------- */}
        <div className="flex flex-col gap-4 h-full min-h-[400px] lg:overflow-hidden">
          <div className="flex items-center justify-between flex-wrap gap-3">
            <h2 className="text-xs font-mono uppercase tracking-widest text-ash flex items-center gap-2">
              {rightView === "history" ? (
                <>
                  <History className="w-4 h-4" />
                  Audit History
                </>
              ) : (
                <>
                  <ShieldAlert className="w-4 h-4" />
                  Audit Report
                </>
              )}
            </h2>
            <div className="flex items-center gap-2">
              {rightView === "history" && history.history.length > 0 && (
                <HistoryActions
                  onNewSession={history.startNewSession}
                  onClear={history.clearHistory}
                />
              )}
              {rightView === "report" && editor.auditResult && (
                <button
                  onClick={() => exportReport(editor.auditResult)}
                  className="flex items-center gap-2 px-3 py-2 bg-raised hover:bg-raised text-ash font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-line"
                >
                  <Download className="w-4 h-4" />
                  <span className="hidden sm:inline-block">Export Sheet</span>
                </button>
              )}
            </div>
          </div>

          <div className="flex-1 rounded-lg border border-line bg-surface overflow-y-auto p-4 flex flex-col gap-6">
            {rightView === "history" ? (
              <HistoryPanel
                sessionGroups={history.sessionGroups}
                onLoad={loadFromHistory}
              />
            ) : (
              <ReportPanel
                auditResult={editor.auditResult}
                isAuditing={runner.isAuditing}
                error={editor.error}
              />
            )}
          </div>
        </div>
      </main>

      {/*
        The challenge needs somewhere to draw, even though it usually draws
        nothing: configured interaction-only, a visitor Cloudflare already
        trusts is never shown a puzzle. It sits at the end of the document so
        that when a puzzle IS shown it appears over the work rather than
        pushing the layout around mid-audit.
      */}
      {captcha.required && (
        <div ref={captcha.containerRef} className="fixed bottom-4 right-4 z-50" />
      )}
    </div>
  );
}
