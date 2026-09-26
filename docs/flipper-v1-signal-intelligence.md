# Flipper V1 - signal intelligence layer (proposal, not yet built)

This documents the next layer proposed on top of the V0.5 spike
(`docs/flipper-v05-spike.md`, verdict KEEP in `docs/v05-verdict.md`): emitter
fingerprinting (SEI), relay-attack detection via NFC round-trip timing, and a
passive protocol-surface mapper for RFID/NFC readers.

**Status: the software layer is built and tested. Remote D-pad control is
now CONFIRMED on real hardware (2026-09-25) - see "Confirmed on real
hardware" below. The firmware layer is still a proposal only - it has not
been compiled, flashed, or run against a real device, and must not be
treated as working until it has.** That split, and why it exists, is the
point of this document.

---

## Confirmed on real hardware: remote D-pad control (2026-09-25)

`RpcSession.tap()` (PR #52) was tested against a real Flipper Zero over USB,
tunneled through Kali (`docs/TWO-MACHINES.md`). The operator connected,
opened an on-device app, and drove it entirely from the browser's D-pad
buttons while watching the live screen mirror - responsive, playable, no
perceptible desync between a button press and the on-device reaction.

This confirms `gui_send_input_event_request` with the `PB_Gui.InputKey`/
`InputType` values pulled from the compiled schema is correct and the
transport (USB -> RPC -> real firmware) round-trips cleanly for input, not
just for reads (`system.info`, `storage.*`) as the V0.5 spike proved.

**Caveat observed in the same session, and a real bug found because of it:**
the USB connection dropped once ("port closed"), and reconnecting then
failed with "port is already open". Root cause, found in `webserial.ts`:
`FlipperUsb`'s read loop only released the browser's `SerialPort` handle
(`port.close()`) on an explicit `disconnect()` call - an unexpected drop
(device unplugged, OS dropped the port) ended the same loop without ever
calling teardown, so the OS-level handle stayed open and the next connect
attempt, picking the same device, failed. Fixed by moving teardown into the
loop's `finally` block so it runs on every path that ends it, not only the
explicit one. Covered by `src/flipper/__tests__/webserial.test.ts`, which
simulates an unexpected drop and asserts `port.close()` is called.

Separately, responsiveness after reconnecting was noticeably slower than the
first test. The most likely cause is the Flipper's own battery level (it was
plugged into USB at the time, which should charge it, but this was not
independently confirmed against the device's own battery percentage) rather
than anything in the RPC/transport code, which was unchanged between the
fast and slow observations. Treat "D-pad control works" and "an unexpected
USB drop no longer strands the port" as confirmed; treat "it is always this
fast" as not yet confirmed.

**What this unblocks:** the live-capture flow proposed in Gap 2 below no
longer depends on discovering the exact button sequence blind - the
control path itself is proven.

---

## Macro recorder (built, replaces manual sequence transcription)

Describing a button sequence in words to get it transcribed into code turned
out to be unreliable in practice ("about that process, not exact") - close
enough to navigate by eye, not close enough to safely hardcode as a
one-click action on a device. So instead of guessing from a description, the
app now records the operator's own real presses and replays them exactly:

- `src/flipper/macro.ts` - `runMacro()` replays a step list with a real
  delay between presses (the device needs to render each menu transition
  before the next press means what the operator saw); `loadMacros()`/
  `saveMacros()` persist named macros in the browser's `localStorage`
  (menu-navigation button sequences only - never sensitive, never something
  Sentinel needs to read back server-side).
- `DevicePanel.tsx` - a "Record macro" toggle captures every D-pad press
  made through the panel while active; "Save" names and stores it; saved
  macros appear as one-click "Run" buttons, generic to any app or menu, not
  NFC-specific.

Unlike the firmware/proto gaps above, this needed no protocol knowledge and
no device-specific guessing - it works because `RpcSession.tap()` was
already confirmed working on real hardware. Recording a macro (with the
device in hand) is now the answer to "how do I turn a navigation path into a
one-click button": record it once, save it, done - for NFC -> Read or any
other menu path.

---

## Correction: input events need explicit ownership (found 2026-09-25)

Further real-hardware testing (after PR #52/#54) found `tap()`/`sendInput()`
is accepted by the device with no error, but has **no effect on the physical
screen** - the hardware D-pad still owns input by default. Isolated with two
tests: `Read system.info` (a full RPC round trip) still worked, but a D-pad
press logged as sent while the real Flipper screen did not move, even though
the browser's mirrored feed kept updating - meaning reads work, writes reach
the device, but this specific write is being accepted and silently ignored.

**Likely cause and unverified fix (PR #55):** `PB_Gui.StartVirtualDisplayRequest`
has a `send_input: boolean` field - the only lever in the compiled schema
for handing input ownership to an RPC session. `RpcSession.takeInputOwnership()`
sends this with `send_input: true` and no `first_frame`, on the theory that
omitting the frame buffer leaves the real on-device app rendering rather
than being replaced by an RPC-pushed image. **This is a guess based on the
schema's field names, not confirmed against firmware.** The request also
accepts an optional `first_frame` (a screen buffer); if the firmware
actually requires one, sending none could blank the physical screen instead
of fixing input. That is exactly why this shipped as an explicit "Take
input (experimental)" toggle in the panel - never automatic - with a
"Release" button that sends `StopVirtualDisplayRequest` to hand control back
to hardware.

**Needs real-hardware confirmation:** does toggling this on make D-pad
presses actually move the physical screen? Does the real screen blank when
it's toggled on? Both outcomes are useful data either way.

---

## What's built and tested today (no hardware dependency)

| Module | What it does | Tests |
| --- | --- | --- |
| `src/flipper/sei.ts` | Emitter fingerprinting from RSSI/LQI/frequency-offset via Mahalanobis distance on an online (Welford) mean/covariance estimate | `src/flipper/__tests__/sei.test.ts` |
| `src/flipper/timing.ts` | MAD-based relay-timing anomaly detection (`TimingBaseline`) and reader timing-oracle detection (`detectTimingOracle`) | `src/flipper/__tests__/timing.test.ts` |
| `src/flipper/protocol-surface.ts` | Passive protocol-surface mapper: `LockoutTracker` infers lockout behavior from the gap after a run of denials, `knownVulnerabilitiesFor()` looks up a small starter table (Mifare Classic crypto1 so far), `assessReader()` combines these with `detectTimingOracle()` into a `ReaderAssessment` and a documented, inspectable `attackSurfaceScore` | `src/flipper/__tests__/protocol-surface.test.ts` |

All three take plain numbers/booleans in (`RfObservation`, a round-trip
microsecond figure, an accept/deny stream) and are exercised with
synthetic-but-realistic data, not stubs. None can do anything useful yet
because nothing feeds them real numbers from a device - that's the
firmware/proto gap below. `RESUME(flipper-vuln-corpus)` marks the known-vuln
table as a one-entry starter, not a real assessment corpus yet.

---

## Gap 1: RF observations (RSSI/LQI/freqOffset) for SEI

`EmitterIdentifier.observe()` needs a stream of `{ rssi, lqi, freqOffset }`
per received packet. The CC1101 exposes these, but only through the SubGHz
app's own RPC extension. `src/flipper/proto/` currently has:

```
application.proto  desktop.proto  flipper.proto  gpio.proto
gui.proto  property.proto  storage.proto  system.proto
```

No `subghz.proto`. That's the core RPC surface the V0.5 spike proved
(`system.info`, storage, gui screen stream, app start) - not the per-app
extensions. To close this gap:

1. Get `subghz.proto` from the exact Momentum firmware source
   (`mntm-dev [03-06-2026] 8ed809fb`, per the verdict doc) - it is a
   build-time artifact of the firmware, not something on the SD card.
2. Regenerate the compiled schema (`src/flipper/flipper-proto.js`) to include
   it, the same way the current one was built for the V0.5 spike.
3. Add an `RpcSession` method (`rpc.ts`, following the existing
   `startScreenStream`/`stopScreenStream` pattern) that subscribes to raw RF
   observations and calls `EmitterIdentifier.observe()` per packet.

## Gap 2: NFC/RFID/other capture types generally

The same shape of gap applies to every app-specific capture type mentioned -
NFC, RFID (125 kHz), iButton, Sub-GHz, BadUSB. The current schema has enough
for the file-based flow that already ships (capture on-device with the
Flipper's own app, browse/read the saved file via `storage.read`, send it to
audit) - see `DevicePanel.tsx`. It has nothing for triggering a *live* remote
capture (`nfc.proto`, `rfid.proto`, etc. are all missing the same way
`subghz.proto` is). Closing this for any one of them means the same three
steps as above, with that capture type's `.proto` file.

**Do this one capture type at a time**, starting with whichever one you can
most easily test against real hardware and a real card/tag, not all of them
at once - the risk is silently getting a field name wrong and either failing
loudly (fine) or getting a wrong answer back (not fine, and hard to notice).

## Gap 3: on-device timing for relay detection

USB transport jitter is 2-8ms; relay detection at a useful ~5m resolution
needs roughly 50us precision - two orders of magnitude tighter. The round
trip has to be measured ON the Flipper, in the NFC IRQ handler, using the
free-running cycle counter, with only the computed result sent over USB.

**Proposed firmware patch (C, unverified - written for the ST25R3916 IRQ
model as documented, never compiled or flashed):**

```c
/* In the NFC IRQ handler. Requires: DWT->CYCCNT enabled (it is not, by
 * default - needs DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk at init, and
 * CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk before that). */
void nfc_irq_handler(void* context) {
    uint32_t timestamp = DWT->CYCCNT;  /* 64MHz free-running counter */

    if (irq_flags & ST25R3916_IRQ_RXE) {
        uint32_t delta = timestamp - last_tx_time;
        uint32_t delta_us = delta / 64;  /* 64 cycles per microsecond at 64MHz */
        timing_result.last_round_trip_us = delta_us;
        timing_result.sample_count++;
    }

    if (irq_flags & ST25R3916_IRQ_TXE) {
        last_tx_time = timestamp;
    }
}
```

This result then needs to be exposed over RPC (a new field on an existing
response, or a small new request/response pair) so `TimingBaseline.assess()`
on the TypeScript side gets a real `roundTripUs` instead of nothing.

**Before touching any of this:**
1. Confirm `DWT->CYCCNT` is actually available and counting on your specific
   STM32WB55 build (some low-power configurations disable the trace clock).
2. Confirm where `last_tx_time` / `timing_result` actually need to live in
   the real Momentum NFC worker source - the snippet above names the IRQ
   shape from the ST25R3916 datasheet, not the exact variable/struct layout
   of your firmware fork, which only your build's source tree has.
3. Build and flash on real hardware. Measure. Write the result down the same
   way `docs/v05-verdict.md` did for the transport spike - keep or kill on
   evidence, not on the code compiling.

---

## Build order if you want to proceed

1. Pick ONE capture type (NFC is the obvious first choice, matching the
   original relay-attack motivation) and get its `.proto` file from your
   firmware source.
2. Wire a live capture RPC method for that one type, test it against a real
   tag.
3. Only then attempt the timing firmware patch above - it is the highest-risk,
   highest-payoff piece, and it is worth having one working live-capture path
   before adding a firmware change on top of it.
4. SEI (`subghz.proto`) is independent of both and can happen in parallel
   whenever you're ready to pull that proto file.

Every step here ends the same way the V0.5 spike did: a verdict document with
a measured number in it, not a claim that code compiled.
