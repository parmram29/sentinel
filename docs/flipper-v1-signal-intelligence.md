# Flipper V1 - signal intelligence layer (proposal, not yet built)

This documents the next layer proposed on top of the V0.5 spike
(`docs/flipper-v05-spike.md`, verdict KEEP in `docs/v05-verdict.md`): emitter
fingerprinting (SEI), relay-attack detection via NFC round-trip timing, and a
passive protocol-surface mapper for RFID/NFC readers.

**Status: the software layer is built and tested. The firmware layer is a
proposal only - it has not been compiled, flashed, or run against a real
device from this environment, and must not be treated as working until it
has.** That split, and why it exists, is the point of this document.

---

## What's built and tested today (no hardware dependency)

| Module | What it does | Tests |
| --- | --- | --- |
| `src/flipper/sei.ts` | Emitter fingerprinting from RSSI/LQI/frequency-offset via Mahalanobis distance on an online (Welford) mean/covariance estimate | `src/flipper/__tests__/sei.test.ts` |
| `src/flipper/timing.ts` | MAD-based relay-timing anomaly detection (`TimingBaseline`) and reader timing-oracle detection (`detectTimingOracle`) | `src/flipper/__tests__/timing.test.ts` |

Both take plain numbers in (`RfObservation`, a round-trip microsecond figure)
and are exercised with synthetic-but-realistic data, not stubs. Neither one
can do anything useful yet because nothing feeds them real numbers from a
device - that's the firmware/proto gap below.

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
