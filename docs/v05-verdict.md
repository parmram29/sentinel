# V0.5 Spike Verdict - Browser talks to Flipper

**Date:** 2026-09-17
**Decision:** KEEP - proceed to V1 build-out.

The transport works. A Chromium browser opened the Flipper over Web Serial and
completed a `system.info` RPC returning 31 device properties. That is the whole
question the spike existed to answer, and the answer is yes.

---

## Setup under test

| Piece | Value |
| --- | --- |
| Host | MacBook Air (macOS), not the HP laptop - the spike is host-portable |
| Browser | Google Chrome (Web Serial available; Web Bluetooth also detected) |
| Device | Flipper Zero FZ.1 |
| Firmware | Momentum `mntm-dev [03-06-2026] 8ed809fb` |
| Transport proven | USB (Web Serial) at 115200 8N1 |
| Protobuf schema | public `flipperdevices/flipperzero-protobuf`, placeholder for the exact build |
| RPC protobuf version reported by device | 0.25 |
| Page | `scripts/flipper-spike.html`, served from `http://localhost:8000` (a secure context) |

---

## What worked

- **Secure context + capability detection.** `serial=true bluetooth=true`; the
  page refuses to run off a secure context, confirmed.
- **Port open and handshake.** Port opened at 115200; `start_rpc_session` sent;
  `flipper.proto` loaded and `PB.Main` resolved from the operator's own
  `data/flipper-proto/` set.
- **`system.info` round-trip.** Returned **31 properties** (including
  `protobuf_version_major/minor`, `system_log_level`, ...) in **~3 ms** once the
  RPC stream was synced.

## Measured latencies

| Event | Time |
| --- | --- |
| Port open (dominated by the human picking the device in the chooser) | ~21 s wall, not a transport figure |
| Schema load after port open | ~260 ms |
| `system.info` request to full response, synced | ~3 ms |

The port-open figure is chooser interaction, not the link; the meaningful number
is the 3 ms RPC round-trip.

## What was noisy, and why it is not a failure

The log showed a burst of `decode error` lines before the first good response,
and the first two `system.info` calls returned 0 properties before the third
returned all 31. Cause: when the serial port opens, the Flipper is still in **CLI
mode** and emits ASCII - the echoed `start_rpc_session`, the prompt banner -
before it switches to binary RPC. Those bytes reach the length-prefix framer,
whose varint reader interprets ASCII as frame lengths and produces garbage
"frames" that fail to decode. Once the CLI text drains and the binary stream
begins, framing and decoding are clean.

This is a startup-sync artifact, not a transport defect. It is the first thing V1
fixes.

---

## RESUME backlog for V1

- **RPC drain - DONE and CONFIRMED ON DEVICE (2026-09-18).**
  `SyncingFrameReader` (src/flipper/framing.ts, mirrored in the spike page)
  discards bytes until the first slice that decodes as a `PB.Main`, so the CLI
  banner never reaches the consumer; it then trusts the length prefix until a
  frame fails to validate, which re-hunts. On the real Flipper the log now reads
  "RPC stream synced - CLI banner discarded" with NO decode-error burst, and
  `system.info` returns the full 60 properties. Covered by unit tests (banner
  skip, byte-at-a-time sync, desync recovery, bounded buffer on pure garbage).
- **Reply correlation - DONE.** The device confirmation showed the FIRST
  `system.info` still reading 0 properties: the `start_rpc_session` ack sat in
  the inbox and the first request consumed it. Fixed by matching replies to
  their request on `command_id` (the ack carries a different id and is skipped),
  so the first call now returns the full dump.
- **`RESUME(flipper-proto-version)`** - reconcile `data/flipper-proto/` against
  the exact Momentum `mntm-dev [03-06-2026] 8ed809fb` build. The public schema
  worked for `system.info`; a production build must pin the matching `.proto`.
- **`RESUME(flipper-real-frame)`** - capture a real device frame into a fixture
  and assert the generated decode in `src/flipper/__tests__/framing.test.ts`.
- **BLE not yet exercised.** Web Bluetooth was detected but the spike proved USB
  only. BLE (service/characteristic UUIDs from the firmware) is a V1 follow-up,
  not required for the keep decision - one working transport is the bar.
- **One real capture** (`nfc.read`) was deferred. `system.info` +
  `storage.list` prove request/response both ways; a capture is a V1 profile.

---

## Guard rails observed (Task 5)

- The page refuses to run outside a secure context.
- A denied chooser fails closed with a logged reason, no silent reconnect.
- Every command shown to the device is a named profile object
  (`system.info`, `storage.list`), never a raw CLI string typed by the user.

---

*Rule of the spike held: the evidence made the call. One transport, one RPC, a
measured round-trip - keep.*
