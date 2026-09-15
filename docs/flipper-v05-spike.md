# V0.5 Spike - "Browser talks to Flipper" - First Sitting Task List

**Goal:** prove the transport on your actual hardware (HP laptop, Chromium, Flipper Zero FZ.1, Momentum `mntm-dev [03-06-2026] 8ed809fb`) before committing any production work.
**Timebox:** one focused sitting (half a day to a day).
**Exit:** a kill/keep verdict written to `docs/v05-verdict.md` with evidence.

---

## Task 1 - Preflight (15 min)

- [ ] Confirm the laptop's browser: Chrome or Edge (Web Serial / Web Bluetooth are Chromium-only).
- [ ] Serve the spike page from `https://localhost` (secure context is mandatory) or tunnel behind TLS.
- [ ] Prove both device links at firmware level:
  - USB: connect via qFlipper / `flipper cli` at 115200 8N1.
  - BLE: pair via the companion app, confirm RFCOMM serial works.
- [ ] Get the `.proto` files. They are NOT on the Flipper's SD card - they are a build-time artifact of the firmware SOURCE. Two ways:
  - From the Momentum firmware source: the `flipperzero-protobuf` protobuf submodule (upstream `flipperdevices/flipperzero-protobuf`), checked out at the commit your `mntm-dev [03-06-2026] 8ed809fb` build was cut from. Files: `flipper.proto`, `system.proto`, `storage.proto`, `gui.proto`, `application.proto`, etc.
  - Or, to start today without the exact build: clone the PUBLIC `flipperdevices/flipperzero-protobuf` and use it as a placeholder. The RPC envelope and `system.info` have been stable for a long time, so the spike (system.info + one capture) will almost certainly work against it. Mark `RESUME(flipper-proto-version)` and reconcile against the exact build before any production code.
  - Copy whichever you use into `data/flipper-proto/`.

**Done when:** both links open at the OS/browser level and you have a `.proto` set in `data/flipper-proto/` (exact-build or public placeholder - either unblocks the spike).

---

## Task 2 - Framing module proof (in Node, testable under vitest)

- [ ] Implement length-prefix framing: read a byte stream, emit complete frames.
- [ ] Test it with chunked / byte-at-a-time input (a test must state its own premise - feed real byte patterns, not a stub).
- [ ] Generate protobuf code from the `.proto` files (protobufjs or ts-proto). If the definitions are missing, mark `RESUME(...)` and use the public flipperzero-protobuf schema as a placeholder.

**Done when:** framing parses a captured real frame from the device, verified in a test.

---

## Task 3 - Browser glue (the actual spike page)

- [ ] Feature-detect `navigator.serial` and `navigator.bluetooth`; show which paths exist.
- [ ] USB path: `requestPort()` chooser -> open 115200 -> wire the framing reader to `port.readable`.
- [ ] BLE path: `requestDevice()` chooser -> connect -> locate service/characteristics (UUIDs from your firmware, `RESUME(...)` if unverified).
- [ ] No silent reconnects: if the user denies, stop and show why (fail-closed behavior from day one).

**Done when:** the page connects over at least one transport with a real permission chooser.

---

## Task 4 - End-to-end proof

- [ ] Send `system.info` via protobuf over USB; display the JSON (battery, build, storage).
- [ ] Repeat over BLE.
- [ ] Run one real capture - `nfc.read(10s)` - and show raw capture bytes in the page.

**Done when:** system.info + one capture works over at least one transport from the actual laptop browser.

---

## Task 5 - Guard-rail check

- [ ] Confirm the page refuses to run on plain HTTP.
- [ ] Before sending any command, write a local `guard_event`-shaped row (even in memory) - the ordering discipline starts here.
- [ ] Confirm every command shown to the user is a manifest profile (no raw CLI strings).

**Done when:** all three hold, with the check visible in the page log.

---

## Task 6 - Decision gate

| State | Meaning | Action |
|---|---|---|
| **Keep** | system.info + one capture over USB or BLE works | proceed to V1 build-out |
| **Kill/redesign** | neither transport works in the laptop browser | stop, investigate (driver, OS, browser version), or reconsider topology B (bridge agent) |

- [ ] Write `docs/v05-verdict.md`: what worked, what didn't, measured latencies (connect: MS, first frame: MS), browser/OS versions, and any `RESUME(...)` items.
- [ ] Commit behind the feature switch; **no production route touched by the spike**.

---

## Artifacts produced by this sitting

| Artifact | Where |
|---|---|
| `.proto` copies from Momentum build | `data/flipper-proto/` |
| Framing module + tests | `src/` (new module, behind switch) |
| Spike page | `public/` or `scripts/` (dev only) |
| Verdict + evidence | `docs/v05-verdict.md` |
| Open questions / `RESUME(...)` backlog | appended to the verdict |

---

*Rule of the spike: measure, write down why, and let the evidence make the keep/kill call - the same way Sentinel rejects features on arithmetic, not enthusiasm.*
