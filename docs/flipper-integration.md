# Flipper Zero / Momentum Integration - Sentinel Design Document

**Status:** Design / phase V1 (web).
**Author:** Sentinel engineering.
**Companion to:** `Sentinel-Complete-Record.pdf`.
**Device target:** Flipper Zero, hardware model `FZ.1`, running Momentum firmware `mntm-dev [03-06-2026] 8ed809fb` (a development build, confirmed on the actual device).

## Confirmed hardware (as of this revision)

The design is now pinned to the real kit, not a placeholder:

| Piece | What it actually is |
|---|---|
| Flipper | model `FZ.1`, hardware/region string `12.F7B9C6 R02:US ARMICHOX` (region US), firmware `mntm-dev [03-06-2026] 8ed809fb`. A DEV build, not the `mntm-012` release the first draft assumed - so the `.proto` messages and BLE UUIDs must be confirmed against THIS build, which is exactly what the `RESUME(...)` markers in sec 14 and sec 15 are for. |
| Operator laptop | x86_64. RAM confirmed by SMBIOS (`dmidecode`): **16 GB DDR4**, one SODIMM slot, **32 GB maximum**, 2400 MT/s. The browser side (Web Serial / Web Bluetooth) runs here and this machine is comfortably fine for it. CPU model and storage type are NOT yet confirmed on this machine - the earlier "Celeron N4120 / eMMC / no AVX2" figure came from a model-number guess that the 16 GB SODIMM contradicts, so it is retracted pending `lscpu` and `lsblk`. That reopens the local-model question - see `docs/HERMES.md`. |
| Testbed | Kali Linux, kali-rolling, kernel `6.18.12+kali-amd64` (`6.18.12-1kali1`, 2026-02-25), x86_64, as a VM/target on the laptop. |

---

## 0. Scope and intent

Turn a Flipper Zero running Momentum into a first-class Sensor + Actor inside Sentinel:

1. **A capture/detection source** - NFC, RFID (125 kHz), Sub-GHz, iButton, and IR captures become findings that flow through Sentinel's existing scored-ranking pipeline.
2. **An active test tool** - emulation/replay and approved BadUSB payload execution, used against testbed targets alongside the existing Kali/host scanning.
3. **A monitored asset** - device status, session lifecycle, and every action logged as a `guard_event`.
4. **A model-orchestrated partner** - Kanaima reads Flipper data *and* Kali/host state together and decides the next step, with automatic escalation warnings when it wants to do something bigger.
5. **Backwards compatible and transport-swappable** - web first; the same backend API is later reused by a mobile/desktop app. Existing detectors and pages are untouched.

Phase 2 adds Flipper-as-2FA, operator-keyed capture encryption, and remote-device support. It is deliberately excluded here so it cannot confuse the V1 architecture.

---

## 1. The governing rules (learned from Sentinel's own history)

These are not optional. Each one exists because Sentinel already made the mistake once:

| Rule | Why (capstone section) |
|---|---|
| **No raw CLI text to the device, ever.** Commands are typed protobuf messages chosen from a finite command manifest. The CLI is a read-only human debug view. | sec 04, 17 - exec-string injection; prefix allowlists get bypassed. |
| **The set of commands is finite and printable.** A function in the code prints every command this feature can send to the device. "We validate input carefully" is not a claim. | sec 17. |
| **`guard_event` before action, always.** Every device action is logged before it runs. A disconnect, crash, or timeout still leaves the record. | sec 20 - log before, not after. |
| **Fail closed.** If the device drops, the model errors, the budget is exceeded, or an approval is missing - nothing runs. No silent fallback to "allow". | sec 18. |
| **The model cannot invent commands.** It may only *select* from the manifest. Unknown profiles/params are rejected and logged as invalid. | sec 17, 20 - nmap is a scripting host; six locks. |
| **Dangerous features are off by default.** The Flipper feature is behind an env switch until explicitly enabled. | sec 20. |
| **An unmeasured detector is a discounted detector.** The flipper detector starts at the same Wilson lower bound as dependency/scanner/host (0.207) until it has a labelled corpus. | sec 11, 12, 28. |

---

## 2. Architecture

```
            OPERATOR'S BROWSER                      SENTINEL SERVER (VPS / Docker)
+--------------------------------------+      +----------------------------------------+
|  Flipper Zero (FZ.1, mntm-dev build)  |      |  Express - PostgreSQL - existing code  |
|  +------------------------------+    |      |                                        |
|  | Device Gateway (browser)     |    |      |  Device Session API (transport-        |
|  |  - Web Bluetooth (primary)   |    |      |  agnostic REST contract)               |
|  |  - Web Serial / USB (fallback)|   |      |  +------------------------------------+|
|  +--------------+---------------+    |      |  | Flipper Detector (5th source)      ||
|                 | protobuf frames    |      |  |  - capture -> finding              ||
|  Browser layer: | over serial/BLE    |      |  |  - scored by expected loss         ||
|  - framing      |                    |      |  +---------------+--------------------+|
|  - session      |  HTTPS / TLS       |      |  +---------------v--------------------+|
|  - event push   +--------------------+      |  | Guard events - budget (atomic      ||
|                                              |  | ledger) - KEV - scoring            ||
|                                              |  +---------------+--------------------+|
|                                              |  +---------------v--------------------+|
|              UI panes                        |  | Kanaima Orchestrator               ||
|  Device - Captures - Payloads -              |  |  - reads Flipper + Kali/host state ||
|  Timeline (mission view)                     |  |  - selects from finite manifest    ||
|                                              |  |  - escalates for more tier/budget  ||
|                                              |  +------------------------------------+|
+--------------------------------------+      +----------------------------------------+
```

Key boundary: **the server never holds the device connection.** The operator's browser is the transport; the server is the source of truth, the scorer, and the brain. A device command round-trip is:

1. Gateway reads a capture -> pushes event to server (authenticated operator session).
2. Server stores event + writes `guard_event` + optionally enqueues an orchestration task.
3. Kanaima returns structured steps -> validator checks them against the manifest -> server stores `ApprovalRequired` if escalation needed.
4. Gateway polls `/api/flipper/session/{id}/commands`, receives allowed commands, sends them to the device as protobuf.
5. Device result streams back as new events. Repeat.

Repository mapping (confirm exact paths against the repo):
- Server entry: `server.ts`
- App modules: `src/`
- Migrations: `db/`
- Rules: `rules/`
- Scripts / tooling: `scripts/`
- Deployment: `deploy/`, plus root `compose.yaml` and `Dockerfile`
- Docs: `docs/`, `design/`
- Evaluation / labelled corpora: `eval/`
- Data snapshots (KEV catalogue, etc.): `data/`

---

## 3. Transport layer (web, V1)

The Device Gateway is the only browser-specific code. It exposes one interface so USB/BLE and, later, an app are interchangeable:

```ts
interface FlipperGateway {
  connect(kind: 'ble' | 'usb'): Promise<FlipperSession>;
}

interface FlipperSession {
  send(msg: PbMessage): Promise<void>;   // typed protobuf only, never strings
  onEvent(cb: (e: FlipperEvent) => void): void;
  status(): SessionStatus;               // battery, momentum build, protocol version
  close(): Promise<void>;
}
```

- **Bluetooth (primary):** Web Bluetooth, GATT connection to a serial-like service (write + notify characteristics). Requires secure context, user gesture, and a device chooser.
- **USB (fallback):** Web Serial over the Flipper's USB CDC port (default 115200 8N1). Requires secure context and a serial-port chooser.
- **Framing:** the Flipper protocol is length-prefixed protobuf frames on a byte stream. One framing module parses frames regardless of how the bytes arrive (serial or BLE), and is tested in Node with chunked / byte-at-a-time streams. Protocol messages are generated from `.proto` definitions - see sec 15, RESUME markers.
- **CLI:** read-only. A "debug terminal" view shows what the device CLI reports, for diagnostics. It never accepts text input.

Browser reachability (stated plainly, because it is a real limit): live device connection works in **Chromium browsers (Chrome/Edge/Opera) on desktop and Android**. Firefox and Safari can view all panes but cannot connect a device. HTTPS (or `localhost`) is mandatory.

---

## 4. The finite command manifest

Every command is a **capability profile** - a name, typed bounded parameters, a duration cap, a tier, and an output schema. The model and the human both choose from this same printable list. No other command can be expressed.

### Tier 1 - Passive read (session consent is enough)

| Profile | Params (typed, bounded) | Output |
|---|---|---|
| `nfc.read` | `duration_s: 5-120` | UID, card type, parsed records |
| `rfid.read` | `duration_s: 5-120` | UID, protocol |
| `subghz.read` | `duration_s: 5-600`, optional `freq_mhz` | raw signal, frequency, RSSI |
| `ibutton.read` | `duration_s: 5-60` | key data |
| `ir.read` | `duration_s: 5-60` | IR waveform |
| `system.info` | none | firmware, momentum build, battery, storage free |

### Tier 2 - Active, local, transient (auto-approved once per session when session consent is expanded, always logged)

| Profile | Params | Output |
|---|---|---|
| `nfc.emulate` | `card_ref`, `duration_s` | status |
| `rfid.emulate` | `card_ref`, `proto`, `duration_s` | status |
| `subghz.replay` | `signal_ref`, `count_max: 1-10` | status |
| `ibutton.emulate` | `key_ref`, `duration_s` | status |
| `ir.send` | `signal_ref` | status |
| `badusb.run` | `payload_ref` (must be approved + hash-pinned), optional `target_ref` (testbed only) | execution log |

### Tier 3 - Boundary / destructive / persistent (per-action approval, never session-auto)

| Profile | Why Tier 3 |
|---|---|
| `rfid.write` / `nfc.write_tag` | writes to a physical card - permanent, physical-world effect |
| Any replay/emulate aimed at a **real** authentication system outside the testbed | active boundary crossing |
| Any `badusb.run` with a target outside the testbed, or a payload not yet approved | scripting-host risk |
| Any action whose model call would exceed the remaining budget | cost boundary |

### Escalation ("warning if it needs more")

When Kanaima proposes anything above its current authorized envelope, the system does **not** fail silently and does **not** auto-run. It returns a structured object and pauses:

```json
{
  "type": "ApprovalRequired",
  "action": "rfid.write",
  "profile": { "proto": "EM4100" },
  "tier": 3,
  "rationale": "Model: rewrite badge to clone for auth test - short justification",
  "cost_estimate_cents": 0.4,
  "guard_event_id": "pending"
}
```

The operator approves or denies in the UI; either outcome is a recorded branch (a denial is *not* a failure - it is data the model learns from).

---

## 5. Backend data model

New tables, migrations numbered by **dependency depth, not chronology** (Sentinel's rule). Suggested sequence and deletion semantics:

| Table | Depends on | Delete rule | Why |
|---|---|---|---|
| `device` | - | RESTRICT | record of the hardware asset |
| `device_session` | device, analyst | analyst SET NULL | keep history if account is deleted |
| `payload` | analyst | analyst SET NULL; referenced-by-action SET NULL + hash retained | audit trail survives the file |
| `capture` | device_session | CASCADE on session | a capture without a session is meaningless |
| `device_action` | device_session, payload, guard_event | SET NULL on deletes | history is not erased |
| `orchestration` | analyst, device_session | SET NULL | ledger of what the model decided |

Plus a view **`capture_digest`** that withholds the raw capture blob - exactly like `weakness_digest` withholds vulnerable source (sec 08). Code that only counts/ranks reads the view; the raw blob is structurally unreachable from it.

Raw capture blobs are **encrypted at rest** with a server-side key (env secret, not baked into the container image). Trade-off stated honestly: server-side encryption means the server *can* decrypt raw dumps if compromised; operator-keyed encryption (server cannot decrypt without your passphrase) is Phase 2, because it would cost the "seamless" cross-session analysis V1 needs.

---

## 6. Flipper as the 5th detector

- Findings carry `detector = 'flipper'`, per existing `weakness` schema, with a foreign key to a `capture` row.
- **`certain`** - mechanically verifiable from capture metadata (a UID matching a known access-card pattern, a Sub-GHz signal at a monitored frequency, a parsed NFC record containing a known token prefix). **`probable`** - model judgement about captured data.
- Scoring reuses expected-loss unchanged: `risk = P(real|flipper) x impact(severity) x exposure`. Severity mapped per capture kind; exposure stays within the existing factor-of-two band.
- **Honest measurement:** the flipper detector has no labelled corpus yet, so it enters at the same Wilson lower bound as dependency/scanner/host (0.207). It cannot be raised by deciding it deserves more - only by a corpus. This is written into the ranking module's comments when the detector is registered.
- KEV enrichment applies exactly as today (a capture tied to a known-exploited component gets the capped x2 exposure, never more).
- A model finding from the flipper source is **never allowed to fail a build** - same rule as every other model output (sec 03, 10).

---

## 7. Kanaima orchestration (model-driven, self-learning)

Direction confirmed: **model-driven, not rule-driven.** Rules only do the stateless, boring parts that must be deterministic (framing, manifest validation, guard-event writing, budget gating). Everything that *decides* is Kanaima.

- **Context is assembled deterministically, without a model:** recent `capture` digests, `guard_event`s, host/Kali scanner findings, device status, budget state, operator role, and the ruleset (the existing "20 cited rules" + the Flipper capability manifest + tier definitions). Rules selected by deterministic selection, as today.
- **Strict output format.** Kanaima returns JSON: ordered steps (`{profile, params, rationale}`), or an escalation (`request_more`), or `ask_human`, or `report`.
- **Validator is the second lock.** Every returned step is checked against the printable manifest. A step referencing an unknown profile or an out-of-range parameter is rejected, a `guard_event` "invalid orchestration step" is written, and **nothing is sent to the device**. The model cannot invent commands - it can only choose them.
- **The model ladder / budget pattern is reused.** Each orchestration model call goes through the existing atomic ledger (the one-statement `UPDATE ... WHERE spent + cost <= ceiling` fix from sec 09). Over budget -> fail closed, nothing runs, the operator gets the warning.
- **"Needs more" is a first-class outcome.** When the model wants a larger budget, a higher tier, or a payload it hasn't seen approved, it returns `request_more` with a rationale. The system surfaces the `ApprovalRequired` object. This is the "invoke a warning if it needs more" behavior - it is the escape hatch that keeps the model powerful without letting it silently exceed its envelope.
- **Self-learning loop.** Every orchestration run is stored (`orchestration` rows: model used, prompt rules version, decision, guard events, actual outcomes, human approvals/denials). Over time this becomes the eval + fine-tuning corpus for the future local model. The capstone's honesty rules apply here too: don't claim the loop works until there is a labelled outcome set to measure it against.
- **Transferable to a local model.** The orchestrator is an interface (`Orchestrator.decide(context) -> Steps`). Kanaima (cloud, paid) is the current implementation; a local model slots in behind the same interface without touching the manifest, the validator, the guard events, or the UI. The capability manifest is the portability guarantee. Note (capstone sec 26): size the future local model for the actual hardware before committing - the arithmetic must be done the way the project rejected the 4 GB machine.

---

## 8. UI panes

All new panes are additive; existing pages are unchanged.

| Pane | Contents |
|---|---|
| **Device** | Connect via Bluetooth (preferred) or USB (fallback); status card (momentum build, battery, protocol version); connection log; fail-closed reconnect flow. |
| **Captures** | Raw capture list (metadata + digest only by default), tags, "analyze" -> produces a finding, links to findings; raw blob behind a permission check. |
| **Payloads** | Library of BadUSB scripts and saved signals; author/edit with placeholder params; versioned; approve/review workflow; a payload's approval is invalidated when its hash changes. |
| **Timeline (mission view)** | Fused chronological stream: flipper captures + Kali/host findings + guard events + model decisions + approvals/denials. This is the "seamless knowledge of what went on" deliverable. |
| **Settings** | Transport preference, tier defaults, budget references, feature switch status. |

Payloads are kept **separate** in their own pane, and can be **intertwined** with orchestration runs - that is, an approved `payload_ref` can be passed as an argument to `badusb.run` or linked into a mission timeline - but a payload is never executed except through a manifest profile.

---

## 9. Security and privacy model

- **Consent pre-flight.** Before any Web Serial/Bluetooth chooser, show a plain-language screen: what will be read (NFC/RFID/Sub-GHz/IR captures), what is sent to the server, retention, and who can view it. The user must click consent. This directly answers the "privacy and security complaints" concern.
- **HTTPS/TLS required** for live connections; nothing degrades to HTTP.
- **Captures protected by the `capture_digest` view** - the raw blob is not reachable from counting/ranking code, and is additionally encrypted at rest.
- **Payload approval is hash-pinned.** Any edit to an approved payload changes its hash -> re-approval is required before it can run again.
- **Guard events before every action** - tied to the operator session, fail-closed on connection drop.
- **Six locks re-applied on the device_action endpoint** (mirroring sec 20): (1) reject service tokens, (2) require an operator, (3) feature switch off by default, (4) profile must exist in the manifest or refusal + logged event, (5) target validation - testbed scope only, cloud-metadata style addresses can never be opted in, (6) fixed argument list - no caller-supplied flags, params substituted as typed values only.
- Per-route repetition of the locks, not a shared helper, per sec 20.

---

## 10. Backward compatibility and API contract (web -> app)

- All new migrations are additive; the existing four detectors, scoring, ledger, and views are untouched.
- The Flipper feature is a new source (`detector = 'flipper'`), so nothing downstream changes shape.
- The backend exposes a transport-agnostic REST contract - `POST /api/flipper/events`, `GET /api/flipper/session/{id}/commands`, `POST /api/flipper/session/{id}/approval` - that does not know whether the bytes came from a browser, a phone, or a desktop app.
- When the app arrives, it replaces only the Device Gateway (browser APIs) with its own transport; the backend, scoring, orchestration, and guard events remain identical.

---

## 11. Testing strategy

Per capstone sec 22: a test must state its own premise; real servers, not stubs; documentation that cannot drift.

| Kind | What it checks | Cost |
|---|---|---|
| Type checking | Gateway/session/manifest types consistent before anything runs | seconds |
| Unit | Framing parses length-prefixed protobuf regardless of byte chunking; manifest validation; escalation object shape | milliseconds |
| Integration | Real HTTP over a real socket + real PostgreSQL: session lifecycle, event push, guard-event-before-action ordering, budget fail-closed | seconds |
| Evaluation | Labelled capture corpus for the flipper detector; later, orchestration outcome corpus | paid model, budgeted |

Fix-pinned tests that must exist:
- **Guard-event-before-action:** for every capability profile, assert a `guard_event` row exists with timestamp <= the `device_action` start. Fails if the ordering rule breaks.
- **Fail-closed on drop:** simulate the device disconnecting mid-action -> assert state becomes `aborted`, a guard event records it, nothing retries blindly.
- **Escalation:** orchestrator returns a Tier-3 step -> assert `ApprovalRequired`, no command was sent, no state mutated until approval. On deny, assert the denial is recorded as a branch, not an error.
- **Budget:** fire many orchestration tasks at once against real PostgreSQL -> assert the ledger never exceeds the cap (reuses the sec 09 pattern).
- **Payload re-approval:** edit a payload -> hash changes -> `badusb.run` is refused until re-approved.
- **Manifest scan:** assert the printable command set is finite (a unit test iterates the manifest, and a doc test asserts the doc's command tables match the code - drift becomes a red build).
- **Fake Flipper harness:** a small process speaking the real protobuf wire format over a loopback socket, so the adapter layer is tested against a real byte stream, not a stub. Protocol code is kept isomorphic so Node tests can drive it; browser Web Serial/BLE wrappers are thin and confirmed on real device hardware.

---

## 12. Deployment (VPS / Docker / Kali context)

- Runs inside the existing `compose.yaml` / Dockerfile stack on the VPS; the Flipper connection is client-side, so the container needs no USB/BLE access and no root.
- New env switches (all default off except where noted):
  - `FLIPPER_FEATURE=off|on` (default `off`, like every dangerous feature)
  - `FLIPPER_DEFAULT_TIER=1|2`
  - `DEVICE_SESSION_TTL_MINUTES` (default e.g. 30)
  - `FLIPPER_CAPTURE_ENCRYPT_KEY` (or pointer to your secret store - never in the image)
  - `FLIPPER_TESTBED_CIDR` - the only network scope active actions may target; empty string = Tier 2/3 disabled except testbed
- TLS at the reverse proxy; live device features refuse to run on plain HTTP.
- The Kali VM on the HP laptop stays a **target/testbed** for now; Sentinel on the VPS audits it via the existing scanner profiles. When Kali is formalized later, the host detector + orchestrator context already consume its output the same way.

---

## 13. Roadmap

| Phase | Deliverable |
|---|---|
| **V0.5 (spike)** | Prove transport in the browser: Web Bluetooth + Web Serial connect, protobuf framing, `system.info` read, on your HP laptop + Flipper. Kill the design early if either API is unusable there. |
| **V1** | Device + Captures panes; guard-events; captures -> findings through scoring; USB + BT; Kanaima orchestration (T1/T2) with escalation + budget; consent flow. |
| **V1.1** | Payloads pane + `badusb.run`; Timeline mission view; first labelled flipper detector corpus -> first honest precision number. |
| **Phase 2** | Flipper-as-2FA; operator-keyed capture encryption; remote Flipper via bridge agent (topology B). |
| **Later** | App transport reusing the same API; local model behind the Orchestrator interface (sized by real hardware arithmetic, sec 26). |

---

## 14. Honest limits and open questions

Written down now so they are not discovered later:

1. **The flipper detector is unmeasured.** It enters ranking at Wilson lower bound 0.207 until a labelled corpus exists. This is the correct, honest starting point, not an insult to the hardware.
2. **Browser-only connectivity.** Live sessions require the operator's Chromium browser with the device physically nearby. Safari/Firefox can view but not connect. A remote field Flipper is not solved in V1 - that is topology B (bridge agent), Phase 2.
3. **Web Bluetooth reliability varies by OS/browser.** USB/Web Serial is the dependable path; Bluetooth is the convenient one. Test both on the actual laptop before finalizing the default.
4. **Raw captures are sensitive by nature** (they can be credentials). The design protects them with a view boundary + encryption, but the honest limit is that server-side encryption still lets the server decrypt. Operator-keyed encryption is Phase 2.
5. **BadUSB payload execution is running a scripting host.** The manifest + hash-pinning + Tier-2/3 approval is the boundary, but a reviewed payload can still do what a script can do. Document each payload's blast radius in the Payloads pane.
6. **Exact protocol details need verification against your build.** The BLE service/characteristic UUIDs and the exact `.proto` messages in this `mntm-dev [03-06-2026]` build may differ from the public protocol spec - the code marks these with `RESUME(...)` markers until confirmed from the shipped definitions.
7. **Transferability is an interface promise, not a free lunch.** The future local model must still be sized against the real hardware it will run on (sec 26 arithmetic applies - do not repeat the 4 GB mistake on a new machine).
8. **Orchestration quality is unmeasured at first.** The self-learning loop only becomes trustworthy once an outcome corpus exists and is evaluated like every other detector.

---

## 15. What I need from you next

1. **Source access** - the actual file layout under `src/`, `db/`, `rules/` (the detector registration, scoring module, migrations list, and the rules directory) so the doc's path references can be pinned to real names.
2. **`.proto` definitions** from your Momentum build (or confirmation to use the public flipperzero-protobuf protocol as the base and generate from there).
3. **A small labelled capture set** - even 5-10 real captures with ground truth ("this is a HID prox card; this is a garage opener at 433.92 MHz") to start the flipper detector corpus and its first honest measurement.
4. **Confirmation of the API pattern** - I defaulted to REST + polling (`GET /commands`) for V1 rather than WebSockets, so the server stays stateless between polls and the mobile/app transport can reuse it. Say the word if you'd rather have a streaming channel now.
5. **Testbed definition** - the exact CIDR / hostname list that counts as "testbed" so Tier 2/3 target validation can be enforced from day one.

---

## 16. Glossary

| Term | Meaning |
|---|---|
| **Flipper Zero** | A portable multi-tool for RFID/NFC/Sub-GHz/iButton/IR/BadUSB, with no native Wi-Fi. |
| **Momentum** | The custom firmware on your device (build `mntm-dev [03-06-2026] 8ed809fb`, a dev build); the integration targets it specifically. |
| **Web Serial / Web Bluetooth** | Browser APIs that let a page talk to a local device after an explicit user-permission chooser; Chromium-only in practice. |
| **Protobuf** | Platform-neutral structured message encoding; commands travel as typed messages, never text. |
| **Finite command manifest** | The printable, exhaustive set of capability profiles the system may send to the device. |
| **Tier** | Authorization envelope: T1 passive, T2 active-local, T3 boundary/destructive. |
| **`guard_event`** | The security log row written *before* an action runs. |
| **`capture_digest`** | View that withholds raw capture blobs from code that only counts/ranks. |
| **Wilson lower bound** | The honest reliability estimate for an unmeasured/young detector. |
| **Expected loss** | `P(real) x impact x exposure` - the existing ranking function. |
| **KEV** | CISA's known-exploited-vulnerabilities catalogue, already in the repo. |
| **`RESUME(...)` marker** | Sentinel's in-source marker for unfinished work; the doc uses them where definitions must be confirmed from the real firmware. |

---

*End of design document. Figures and claims follow the capstone's rule: everything asserted here is either from the public capstone record, from the pasted repository tree, or explicitly marked as to-be-confirmed with a RESUME marker.*
