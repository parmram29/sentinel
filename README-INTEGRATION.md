# Flipper Zero + Kali + VPS - Integration Index

**Repo:** Sentinel - **Feature:** Flipper Zero (model `FZ.1`, Momentum `mntm-dev [03-06-2026] 8ed809fb`) as Sensor + Actor
**Status:** Design complete -> V0.5 spike pending (hardware in hand, laptop + Flipper)

This README is the entry point for the Flipper/Kali integration. It tells you where everything
lives, the full deployment topology, and what to do first.

---

## Files in this set

| File | What it is |
|---|---|
| `docs/flipper-integration.md` | The full design: transport, command manifest, data model, scoring, Kanaima orchestration, UI, security, testing, deployment, roadmap, limits. |
| `docs/flipper-v05-spike.md` | The first-sitting task list that proves the browser-to-Flipper transport before any production work. |
| `docs/v05-verdict.md` | (Created at the end of the spike.) The kill/keep verdict with measured evidence. |

---

## The whole picture (one diagram)

```
 HP LAPTOP (operator side)                         VPS (Sentinel server)
+-----------------------------+   HTTPS (TLS)    +---------------------------------+
| Chromium browser            | ---------------->| Sentinel  Express + PostgreSQL  |
|  - Sentinel UI              | <----------------|  in Docker (compose.yaml)       |
|  - Flipper Gateway (BLE|USB)|                  |  behind reverse proxy + TLS     |
| +-------------------------+ |                  |                                 |
| | Flipper Zero (FZ.1)     | |   protobuf       |  Scanner / host profiles        |
| | = capture + action tool | |   BLE, fallback  |  (nmap, nikto)                  |
| +-------------------------+ |   USB            |      |                          |
| +-------------------------+ |                  |      v scans over the network   |
| | Kali VM (testbed/target)| | <-- nmap/nikto --+---------------------------------|
| +-------------------------+ |                  |  Target scope = FLIPPER_        |
+-----------------------------+                  |  TESTBED_CIDR (covers Kali)     |
                                                 +---------------------------------+
```

## What connects to what (get this right and everything else is easy)

| A | B | How | Who initiates |
|---|---|---|---|
| Flipper Zero | Browser (laptop) | Bluetooth primary / USB fallback | User clicks connect (consent chooser) |
| Browser | Sentinel UI + API | HTTPS / TLS | Browser - always client-initiated |
| Sentinel (VPS) | Kali VM | Scanner profiles: nmap, nikto, host checks | VPS -> Kali (server-initiated, target scope is Kali's network) |
| Sentinel (VPS) | Flipper Zero | **Nothing direct** - the Flipper has no Wi-Fi. The browser is the relay, and it only talks to the VPS over authenticated API events. | Played through the browser |

**Kali is a target, not the server.** The server lives on the VPS in Docker. The Kali VM on the HP
laptop is the lab/testbed that Sentinel audits and where Flipper Tier 2/3 active actions are allowed
to run. If you later want Sentinel hosted *on* the Kali box itself, the container stack runs the same -
only the TLS and env-switch requirements stay unchanged.

---

## The decisions this integration is built on (canonical record)

1. **Structured protobuf for commands; CLI is read-only.** No raw CLI text ever (Sentinel's own sec 04/17 lesson).
2. **Model-driven orchestration under Kanaima**, with escalation warnings ("needs more") instead of silent failure or auto-run.
3. **Bluetooth primary, USB fallback** in the browser Device Gateway.
4. **Flipper = 5th detector/source** feeding the existing expected-loss scoring; unmeasured until a labelled corpus exists (Wilson lower bound 0.207 until then).
5. **`guard_event` before every action**, fail-closed, off by default (env switch).
6. **Payloads live in a separate pane** and are hash-pinned; they can be intertwined with orchestration runs only through approved `payload_ref`s.
7. **2FA via Flipper is Phase 2**, deliberately deferred.
8. **Web first; transport-swappable API** so a mobile/desktop app can reuse the same backend later.
9. **Future local model** slots in behind the `Orchestrator` interface; size it for real hardware before committing (sec 26 arithmetic).

---

## Quick start checklist

**Before anything**
- [ ] Chrome or Edge (Web Serial / Web Bluetooth is Chromium-only)
- [ ] VPS provisioned: Docker + `compose.yaml`, reverse proxy with TLS
- [ ] Kali VM reachable from the VPS (nmap from the VPS can scan it)
- [ ] `FLIPPER_FEATURE` env switch set to `off` until the spike passes; `FLIPPER_TESTBED_CIDR` set to cover the Kali network
- [ ] Flipper confirmed working at firmware level on both USB and BLE

**V0.5 spike (see `docs/flipper-v05-spike.md`)**
- [ ] `system.info` + one real capture over at least one transport from the actual laptop browser
- [ ] Write `docs/v05-verdict.md` with evidence
- [ ] Keep or kill decision recorded

**V1 (after spike passes)**
- [ ] Device + Captures panes - guard events - captures -> findings
- [ ] Kanaima orchestration T1/T2 with escalation + budget
- [ ] Consent pre-flight + TLS enforcement

**V1.1**
- [ ] Payloads pane + `badusb.run` - Timeline mission view
- [ ] First labelled flipper detector corpus -> first honest precision number

**Phase 2**
- [ ] Flipper-as-2FA - operator-keyed capture encryption - remote Flipper via bridge agent

---

## Current blockers / what to bring to the next session

1. Real `src/`, `db/`, `rules/` layout (pin the doc's path references).
2. `.proto` definitions from the Momentum `mntm-dev [03-06-2026] 8ed809fb` build (BLE UUIDs + RPC messages). It is a DEV build, so confirm against it, not the public spec.
3. A small labelled capture set (5-10) to start the flipper detector corpus.
4. Decision: REST + polling (current default) vs a streaming channel for device commands.
5. Confirmed `FLIPPER_TESTBED_CIDR` scope (must include the Kali VM network).

---

*Rule of this integration, same as the capstone: measure it, write down why, and let the evidence make the call.*
