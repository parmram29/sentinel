
import { useCallback, useEffect, useState } from "react";
import { History, ShieldAlert, ShieldCheck, Download } from "lucide-react";

import { exportReport } from "./utils/exportUtils";
import type { HistoryEntry } from "./types";
import AuthGate from "./components/AuthGate";
import WelcomeReveal from "./client/08-components/WelcomeReveal";

import { useRuntimeConfig } from "./client/01-config/runtime";
import { useAuthSession } from "./client/02-session/useAuthSession";
import { useTenantSession } from "./client/02-session/useTenantSession";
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
import AdminDashboard from "./client/07-screens/AdminDashboard";
import TenantAccount from "./client/07-screens/TenantAccount";
import { navigate, routeFor, type Route } from "./client/01-config/route";
import AppHeader from "./client/08-components/AppHeader";
import PayloadToolbar from "./client/08-components/PayloadToolbar";
import Telemetry from "./client/08-components/Telemetry";
import ConsoleStrip from "./client/08-components/ConsoleStrip";
import PayloadEditor from "./client/08-components/PayloadEditor";
import FileExplorer from "./client/08-components/FileExplorer";
import UrlScanPanel from "./client/08-components/UrlScanPanel";
import DevicePanel from "./client/08-components/DevicePanel";
import GitHubPanel from "./client/08-components/GitHubPanel";
import ReportPanel from "./client/08-components/ReportPanel";
import HistoryPanel, { HistoryActions } from "./client/08-components/HistoryPanel";
import TerminalOverlay from "./client/08-components/TerminalOverlay";

export default function App() {
  
  
  
  
  
  
  
  
  const [route, setRoute] = useState<Route>(() => routeFor(window.location.pathname));

  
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
  const tenantSession = useTenantSession();
  const config = useRuntimeConfig(auth.session);

  const editor = useEditor();
  const history = useAuditHistory();

  const [justAuthed, setJustAuthed] = useState(false);
  const [rightView, setRightView] = useState<"report" | "history">("report");
  const [activeTab, setActiveTab] = useState<"payload" | "url" | "device" | "github">("payload");
  const [showFileList, setShowFileList] = useState(true);
  const [terminalOpen, setTerminalOpen] = useState(false);

  
  const workspace = useFileWorkspace(editor, config?.maxPayload ?? 0);

  
  
  const pricing =
    config?.isOperator && config.rate && config.runBudgetUsd != null
      ? {
          rate: config.rate,
          maxOutputTokens: config.maxOutputTokens ?? 4000,
          runBudgetUsd: config.runBudgetUsd,
        }
      : null;

  
  
  
  
  
  
  const captcha = useCaptcha(config?.isOperator ? null : config?.captcha?.siteKey);

  
  
  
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

  
  
  
  
  
  
  if (route === "privacy") return <Privacy onBack={goHome} />;
  if (route === "unknown")
    return <NotFound path={window.location.pathname} onBack={goHome} />;

  
  
  

  
  
  
  if (auth.authLoading || !config) return <LoadingScreen />;




  // Reachable regardless of operator auth state - a tenant and an
  // operator are unrelated sessions (see tenant-session.ts), so this
  // never waits on, or requires, the operator sign-in gate below.
  if (route === "account") {
    if (tenantSession.tenantLoading) return <LoadingScreen />;
    return (
      <TenantAccount
        tenant={tenantSession.tenant}
        tenantAuthEnabled={config.tenantAuthEnabled}
        onBack={goHome}
        onSignOut={() => void tenantSession.signOut()}
      />
    );
  }





  if (!auth.session && (!config.publicDemo || auth.showLogin))
    return (
      <AuthGate
        onAuth={() => {
          auth.setShowLogin(false);
          auth.refresh();
          setJustAuthed(true);
        }}
        onCancel={config.publicDemo ? () => auth.setShowLogin(false) : undefined}
      />
    );

  if (justAuthed) {
    return <WelcomeReveal onDone={() => setJustAuthed(false)} />;
  }

  if (route === "admin") {
    if (!config.isOperator) return <NotFound path="/admin" onBack={goHome} />;
    return <AdminDashboard onBack={goHome} />;
  }

  const isDemoVisitor = !auth.session;
  const cliAvailable = config.cliEnabled && !!auth.session;
  
  
  
  const tab = activeTab;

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
    <div className="h-screen flex flex-col overflow-hidden bg-ground text-bone font-sans selection:bg-eyeshine/30">
      <AppHeader
        terminalOpen={terminalOpen}
        onToggleTerminal={() => setTerminalOpen((o) => !o)}
        isDemoVisitor={isDemoVisitor}
        userEmail={auth.session?.email}
        onPrivacy={() => {
          navigate("/privacy");
          setRoute("privacy");
        }}
        isOperator={config.isOperator}
        onAdmin={() => {
          navigate("/admin");
          setRoute("admin");
        }}
        historyCount={history.history.length}
        rightView={rightView}
        onToggleHistory={() =>
          setRightView((v) => (v === "history" ? "report" : "history"))
        }
        onSignIn={() => auth.setShowLogin(true)}
        onLogout={auth.logout}
        tenantGithubLogin={tenantSession.tenant?.githubLogin ?? null}
        showAccountEntry={config.tenantAuthEnabled || Boolean(tenantSession.tenant)}
        onAccount={() => {
          navigate("/account");
          setRoute("account");
        }}
      />

      {isDemoVisitor && (
        <div className="border-b border-eyeshine-dim bg-eyeshine/5 shrink-0">
          <div className="w-full px-4 py-2 flex items-center gap-2 text-[11px] font-mono text-eyeshine/90">
            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
            <span>
              Public demo - run an audit with no account. Payloads up to{" "}
              {config.maxPayload.toLocaleString()} characters, subject to a daily limit.
            </span>
          </div>
        </div>
      )}

      {}
      <div className="shrink-0 bg-surface border-b border-line px-3 py-2">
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
      </div>

      <Telemetry
        files={workspace.files.length}
        audited={workspace.files.filter((f) => f.status === "done").length}
        skipped={workspace.skippedCount}
        pending={cost.pending.length}
        tokens={cost.showCost ? cost.pendingTokens : undefined}
        costUsd={cost.showCost ? cost.pendingCost : null}
        engine={config.model}
        isAuditing={runner.isAuditing}
      />

      {}
      <main
        className={`relative flex-1 min-h-0 overflow-y-auto lg:overflow-hidden grid grid-cols-1 ${
          tab === "payload"
            ? "lg:grid-cols-[264px_minmax(360px,1fr)_360px]"
            : "lg:grid-cols-[minmax(360px,1fr)_360px]"
        }`}
      >
        {}
        {runner.isAuditing && (
          <span
            aria-hidden="true"
            className="pointer-events-none absolute left-0 right-0 h-0.5 z-10 bg-gradient-to-r from-transparent via-eyeshine to-transparent"
            style={{ top: 0, animation: "ksweep 0.55s ease-in-out" }}
          />
        )}

        {}
        {tab === "payload" && (
          <section className="flex flex-col min-h-[45vh] lg:min-h-0 border-b lg:border-b-0 lg:border-r border-line bg-surface">
            <div className="h-[34px] shrink-0 px-3 flex items-center bg-raised border-b border-line font-display text-[10.5px] font-bold uppercase tracking-[0.22em] text-ash">
              Target Tree
            </div>
            <div className="flex-1 overflow-auto p-3">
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
            </div>
          </section>
        )}

        {}
        <section className="flex flex-col min-h-[45vh] lg:min-h-0 border-b lg:border-b-0 lg:border-r border-line bg-surface">
          <div className="h-[34px] shrink-0 px-3 flex items-center gap-2 bg-raised border-b border-line">
            <span className="font-mono text-[11px] text-ash truncate">
              {workspace.activePath ??
                (tab === "url"
                  ? "url scan"
                  : tab === "device"
                    ? "device / flipper"
                    : tab === "github"
                      ? "github"
                      : "payload")}
            </span>
          </div>
          <div className="flex-1 overflow-auto p-3">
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
            ) : tab === "device" ? (
              <DevicePanel
                available={Boolean(auth.session)}
                onSendToAudit={(text) => {

                  editor.setInputCode(text);
                  setActiveTab("payload");
                }}
              />
            ) : tab === "github" ? (
              <GitHubPanel
                available={Boolean(auth.session)}
                githubAppSlug={config?.githubAppSlug}
              />
            ) : (
              <PayloadEditor
                inputCode={editor.inputCode}
                setInputCode={editor.setInputCode}
                activePath={workspace.activePath}
                maxPayload={config.maxPayload}
              />
            )}
          </div>
        </section>

        {}
        <section className="flex flex-col min-h-[45vh] lg:min-h-0 bg-surface">
          <div className="h-[34px] shrink-0 px-3 flex items-center justify-between gap-2 bg-raised border-b border-line font-display text-[10.5px] font-bold uppercase tracking-[0.22em] text-ash">
            <span className="flex items-center gap-2">
              {rightView === "history" ? (
                <>
                  <History className="w-3.5 h-3.5" />
                  History
                </>
              ) : (
                <>
                  <ShieldAlert className="w-3.5 h-3.5" />
                  Findings
                </>
              )}
            </span>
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
                  className="flex items-center gap-1.5 px-2 py-1 bg-raised hover:bg-line-soft text-ash hover:text-bone font-mono text-[10px] uppercase tracking-wider font-semibold rounded-[2px] transition-colors border border-line"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline-block">Export</span>
                </button>
              )}
            </div>
          </div>
          <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-6">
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
        </section>
      </main>

      <ConsoleStrip
        engine={config.model}
        isAuditing={runner.isAuditing}
        findingCount={editor.auditResult?.findings?.length ?? 0}
        pending={cost.pending.length}
        spentUsd={cost.showCost ? runner.spentUsd : null}
        target={
          workspace.activePath ?? (tab === "url" ? "url" : tab === "device" ? "device" : "payload")
        }
      />

      <TerminalOverlay
        open={terminalOpen}
        onClose={() => setTerminalOpen(false)}
        
        
        available={cliAvailable || (Boolean(auth.session) && Boolean(config.operatorShell))}
        passphrase={config.terminalPassphrase}
        operatorShell={Boolean(config.operatorShell)}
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
          setTerminalOpen(false);
        }}
      />

      {}
      {captcha.required && (
        <div ref={captcha.containerRef} className="fixed bottom-4 right-4 z-50" />
      )}
    </div>
  );
}
