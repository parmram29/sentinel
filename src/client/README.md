# The front end, by section

`src/App.tsx` is composition only: call the hooks, pick a screen, lay out the
panels. Everything else lives here, numbered so a directory listing is the table
of contents and the number tells you where a file sits in the dependency order.

**Layer N may import from layers 1..N. It must never import from N+1.**

Sections are prefixed `C` (client) so a cross-reference like `C4.2` is never
confused with the server's `4.2`.

---

## Find the file by what you want to change

| I want to... | Open |
| --- | --- |
| Change what the server tells the UI | `01-config/runtime.ts` (and server `07-routes/runtime.ts`) |
| Change login behaviour | `02-session/useAuthSession.ts` |
| Change which files an upload accepts | `../lib/upload-filters.ts` |
| Change what happens on upload | `03-files/useFileWorkspace.ts` |
| Change how an audit runs | `04-audit/useAuditRunner.ts` |
| Change the cost estimate shown | `04-audit/useCostPreview.ts` |
| Change history or session grouping | `05-history/useAuditHistory.ts` |
| Change the URL scan flow | `06-tools/useUrlScan.ts` |
| Add a CLI preset | `06-tools/useCliRunner.ts` |
| Change the blank-page / loading screens | `07-screens/GateScreens.tsx` |
| Change the top bar | `08-components/AppHeader.tsx` |
| Change the file list or estimator strip | `08-components/FileExplorer.tsx` |
| Change how findings are drawn | `08-components/ReportPanel.tsx` |
| Change the buttons above the editor | `08-components/PayloadToolbar.tsx` |
| Change the overall layout | `src/App.tsx` |

---

## The sections

### C1 - config
| File | Owns |
| --- | --- |
| `runtime.ts` | `RuntimeConfig`, and the hook that fetches it. **The server decides what the UI may show** - it does not guess |

### C2 - session
| File | Owns |
| --- | --- |
| `useAuthSession.ts` | The Supabase session, and the guard that prevents the blank-page bug |

### C3 - files
| File | Owns |
| --- | --- |
| `useFileWorkspace.ts` | The file list, which one is open, upload/open/remove/clear |

> The skip-list itself lives in `src/lib/upload-filters.ts`, not here. It is
> the code that stops your `.env` being uploaded to a third-party model, and
> that deserved to be testable on its own rather than buried in a component
> even before the server's GitHub repo-scan route needed the same list too -
> one filter both paths share, not two that can quietly drift apart.

### C4 - audit
| File | Owns |
| --- | --- |
| `useEditor.ts` | The three values C3 and C4 both write to. Exists to break a circular dependency - see its header |
| `useAuditRunner.ts` | Running one audit, or the whole folder, with the run budget |
| `useCostPreview.ts` | Derived cost numbers. Nothing here is stored, so nothing can go stale |

### C5 - history
| File | Owns |
| --- | --- |
| `useAuditHistory.ts` | Past reports in `localStorage`, grouped into sessions |

### C6 - tools
| File | Owns |
| --- | --- |
| `useUrlScan.ts` | Fetch a URL, then decide what to audit |
| `useCliRunner.ts` | Run an allowlisted scanner, and the preset list |

### C7 - screens
Full-page states that REPLACE the app rather than appearing inside it.

| File | Owns |
| --- | --- |
| `GateScreens.tsx` | `ConfigMissingScreen`, `LoadingScreen` |

### C8 - components
Presentational. They receive props and draw; they do not fetch or decide.

| File | Draws |
| --- | --- |
| `AppHeader.tsx` | Top bar: the shield (terminal), and an overflow menu |
| `PayloadToolbar.tsx` | Tabs, upload, Clear, Audit all, Run Audit |
| `PayloadEditor.tsx` | The textarea and its character counter |
| `FileExplorer.tsx` | File list, estimator strip, warnings |
| `UrlScanPanel.tsx` | URL input and the source prompt |
| `CliPanel.tsx` | Presets, command box, terminal |
| `TerminalOverlay.tsx` | Passphrase-gated overlay that holds `CliPanel` |
| `DevicePanel.tsx` | The Flipper: connect, monitor, files, screen mirror, audit |
| `Telemetry.tsx` | The stat strip under the command bar |
| `ConsoleStrip.tsx` | The bottom status band |
| `ReportPanel.tsx` | Findings, tips, management summary |
| `HistoryPanel.tsx` | Session groups, and the toolbar actions |

---

## Two rules worth keeping

**Cost detail is operator-only.** Everything priced is guarded by `showCost` /
`pricing`. A non-operator sees a plain file count, because a public demo should
not publish what it costs its owner to run. If you add a cost display, guard it.

**The UI never enforces security.** It hides what the server would refuse, so a
visitor sees a coherent app instead of buttons that error. Every real decision is
server-side. Anything checked in a browser is public - this codebase already
shipped one bug of that shape (`VITE_DEV_PASSPHRASE`, inlined into the public
bundle).
