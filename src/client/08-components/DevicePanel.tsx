/**
 * ===========================================================================
 *  C8.12  DEVICE PANEL - the Flipper, in the app
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Brings the V0.5 spike (scripts/flipper-spike.html, KEEP) into the product:
 *    feature-detect the transports, open a Flipper over Web Serial, run the RPC
 *    handshake, and show the raw stream the device sends back. It is the first
 *    on-screen proof that the browser reaches the hardware.
 *
 *  WHY A RAW MONITOR, NOT system.info YET
 *    Decoding a PB.Main into system.info needs the Momentum .proto set, which is
 *    the operator's FIRMWARE version, not something the repo can pin for them
 *    (RESUME(flipper-proto-version)). The tested framing/sync (F.1) is wired and
 *    ready, but until a .proto set is installed the honest thing to show is the
 *    bytes on the wire - a hex/ascii monitor - not a decoded table we cannot
 *    actually produce. A check that did not run must not look like one that did.
 *    So this panel proves the LINK now; the decoded tier lights up when the
 *    .proto set lands, and this file is where that goes.
 *
 *  WHY OPERATOR ONLY
 *    Talking to a local device is in the same family as command execution: not
 *    for an anonymous demo visitor. The Connect control is gated on a session;
 *    the transport itself also refuses outside a secure Chromium context.
 *
 *  EDIT THIS FILE WHEN
 *    - the .proto set is pinned and the decoded system.info tier is built, or
 *    - the BLE transport lands beside the USB one.
 */
import { useEffect, useRef, useState } from "react";
import { Cable, Cpu, Radio, ShieldCheck, Usb, X } from "lucide-react";
import {
  FlipperUsb,
  webBluetoothAvailable,
  webSerialAvailable,
} from "../../flipper/webserial";
import { RpcSession } from "../../flipper/rpc";
import { buildCodec } from "../../flipper/proto-loader";

interface Props {
  /** False for a public demo visitor; the device path needs a session. */
  available: boolean;
}

/** How many trailing bytes of the stream to keep for the monitor. */
const MONITOR_TAIL = 512;

function hexdump(bytes: Uint8Array): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.subarray(i, i + 16);
    const hex = Array.from(slice)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    const ascii = Array.from(slice)
      .map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : "."))
      .join("");
    const offset = i.toString(16).padStart(4, "0");
    lines.push(`${offset}  ${hex.padEnd(47)}  ${ascii}`);
  }
  return lines.join("\n");
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export default function DevicePanel({ available }: Props) {
  const [hasSerial] = useState(webSerialAvailable);
  const [hasBle] = useState(webBluetoothAvailable);
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState<string[]>([]);
  const [stream, setStream] = useState<Uint8Array>(new Uint8Array(0));
  const [bytesSeen, setBytesSeen] = useState(0);

  // The decoded tier, present only when a .proto set is served (F.4). Null keeps
  // the panel in the honest raw-monitor state.
  const [rpcReady, setRpcReady] = useState(false);
  const [reading, setReading] = useState(false);
  const [deviceInfo, setDeviceInfo] = useState<Record<string, string> | null>(null);

  const usbRef = useRef<FlipperUsb | null>(null);
  const rpcRef = useRef<RpcSession | null>(null);
  const t0Ref = useRef<number>(0);

  const addLog = (msg: string) => {
    const ms = t0Ref.current ? Math.round(performance.now() - t0Ref.current) : 0;
    setLog((prev) => [...prev.slice(-200), `[+${ms}ms] ${msg}`]);
  };

  // Close the port if the panel unmounts mid-session, or a stale port leaks.
  useEffect(() => {
    return () => {
      void usbRef.current?.disconnect();
    };
  }, []);

  async function connect() {
    if (busy || connected) return;
    setBusy(true);
    t0Ref.current = performance.now();
    setLog([]);
    setStream(new Uint8Array(0));
    setBytesSeen(0);
    setDeviceInfo(null);
    setRpcReady(false);
    rpcRef.current = null;

    const usb = new FlipperUsb({
      onLog: addLog,
      onChunk: (bytes) => {
        setBytesSeen((n) => n + bytes.length);
        // Keep only the tail so a chatty device cannot grow memory without bound.
        setStream((prev) => {
          const joined = concat(prev, bytes);
          return joined.length > MONITOR_TAIL
            ? joined.slice(joined.length - MONITOR_TAIL)
            : joined;
        });
        // Feed the decoded tier too, when it is wired. It ignores CLI garbage.
        rpcRef.current?.feed(bytes);
      },
      onClosed: () => {
        setConnected(false);
        addLog("port closed");
      },
    });
    usbRef.current = usb;

    try {
      await usb.connect();
      setConnected(true);
      // Try to build the decoded tier. Absence is normal (no .proto set yet):
      // log why and stay in the raw monitor rather than pretend we can decode.
      try {
        const codec = await buildCodec();
        rpcRef.current = new RpcSession(codec, (frame) => usb.writeFrame(frame));
        setRpcReady(true);
        addLog("proto set loaded - system.info decoding is available");
      } catch (e) {
        addLog(`raw monitor only: ${e instanceof Error ? e.message : String(e)}`);
      }
    } catch (e) {
      addLog(e instanceof Error ? e.message : String(e));
      usbRef.current = null;
    } finally {
      setBusy(false);
    }
  }

  async function readInfo() {
    if (!rpcRef.current || reading) return;
    setReading(true);
    try {
      const props = await rpcRef.current.systemInfo();
      setDeviceInfo(props);
      addLog(`system.info: ${Object.keys(props).length} properties`);
    } catch (e) {
      addLog(`system.info failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setReading(false);
    }
  }

  async function disconnect() {
    setBusy(true);
    try {
      await usbRef.current?.disconnect();
    } finally {
      usbRef.current = null;
      rpcRef.current = null;
      setRpcReady(false);
      setConnected(false);
      setBusy(false);
    }
  }

  if (!available) {
    return (
      <div className="mx-auto mt-14 max-w-md text-center font-mono text-[12px] text-muted">
        <ShieldCheck className="mx-auto mb-3 h-8 w-8 text-eyeshine-dim" />
        <p className="text-ash">Device access needs an operator session.</p>
        <p className="mt-2">
          Sign in to reach a Flipper over USB. The public demo does not talk to
          local hardware.
        </p>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 font-mono text-[12px]">
      {/* capability pills - the honest feature-detect from the spike */}
      <div className="flex flex-wrap gap-2">
        <Pill ok={hasSerial} icon={<Usb className="h-3 w-3" />}>
          Web Serial {hasSerial ? "ready" : "unavailable"}
        </Pill>
        <Pill ok={hasBle} icon={<Radio className="h-3 w-3" />}>
          Web Bluetooth {hasBle ? "ready" : "unavailable"}
        </Pill>
        {connected && (
          <Pill ok icon={<Cable className="h-3 w-3" />}>
            {bytesSeen} bytes in
          </Pill>
        )}
      </div>

      {/* actions */}
      <div className="flex flex-wrap items-center gap-2">
        {!connected ? (
          <button
            onClick={connect}
            disabled={!hasSerial || busy}
            className="flex items-center gap-2 h-9 px-4 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-bold uppercase tracking-[0.1em] text-[11px] transition-colors"
          >
            <Usb className="h-3.5 w-3.5" />
            {busy ? "Opening..." : "Connect over USB"}
          </button>
        ) : (
          <>
            {rpcReady && (
              <button
                onClick={readInfo}
                disabled={reading}
                className="flex items-center gap-2 h-9 px-4 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-bold uppercase tracking-[0.1em] text-[11px] transition-colors"
              >
                <Cpu className="h-3.5 w-3.5" />
                {reading ? "Reading..." : "Read system.info"}
              </button>
            )}
            <button
              onClick={disconnect}
              disabled={busy}
              className="flex items-center gap-2 h-9 px-4 border border-line text-ash hover:border-[var(--color-gravity-0)] hover:text-[var(--color-gravity-0)] uppercase tracking-[0.1em] text-[11px] transition-colors"
            >
              <X className="h-3.5 w-3.5" />
              Disconnect
            </button>
          </>
        )}
        {!hasSerial && (
          <span className="text-muted">
            Chrome or Edge over https or localhost is required for Web Serial.
          </span>
        )}
      </div>

      {/* decoded device info, when a .proto set is present */}
      {deviceInfo && (
        <section>
          <div className="mb-1.5 text-[10px] uppercase tracking-[0.16em] text-muted">
            Device info
          </div>
          <div className="border border-line bg-ground">
            {Object.entries(deviceInfo).map(([k, v]) => (
              <div
                key={k}
                className="flex justify-between gap-4 border-b border-line px-3 py-1.5 last:border-b-0 text-[11px]"
              >
                <span className="text-muted">{k}</span>
                <span className="text-bone tabular-nums">{v}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* the honest note: which tier is active */}
      <div className="border border-line bg-raised/40 px-3 py-2.5 text-[11px] leading-relaxed text-muted">
        {rpcReady ? (
          <>
            <span className="text-ash">Decoding.</span> A .proto set is served, so{" "}
            <span className="text-eyeshine-dim">system.info</span> reads as a table
            above; the wire monitor still shows the raw stream underneath.
          </>
        ) : (
          <>
            <span className="text-ash">Raw monitor.</span> This proves the link and
            the RPC handshake. Decoded{" "}
            <span className="text-eyeshine-dim">system.info</span> needs the Momentum
            .proto set for your firmware served under{" "}
            <span className="text-ash">/flipper-proto/</span>; the tested framing is
            already wired for it.
          </>
        )}
      </div>

      {/* raw byte monitor */}
      <section>
        <div className="mb-1.5 flex items-center justify-between text-[10px] uppercase tracking-[0.16em] text-muted">
          <span>Wire monitor (last {MONITOR_TAIL} bytes)</span>
          {connected && <span className="text-live">live</span>}
        </div>
        <pre className="max-h-56 overflow-auto border border-line bg-ground p-3 text-[11px] leading-[1.45] text-ash whitespace-pre">
          {stream.length ? hexdump(stream) : "(no bytes yet - connect a device)"}
        </pre>
      </section>

      {/* event log */}
      <section>
        <div className="mb-1.5 text-[10px] uppercase tracking-[0.16em] text-muted">
          Event log
        </div>
        <pre className="max-h-40 overflow-auto border border-line bg-ground p-3 text-[11px] leading-[1.5] text-muted whitespace-pre-wrap">
          {log.length ? log.join("\n") : "(idle)"}
        </pre>
      </section>
    </div>
  );
}

function Pill({
  ok,
  icon,
  children,
}: {
  ok: boolean;
  icon: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <span
      className={`flex items-center gap-1.5 px-2.5 h-6 border text-[10.5px] uppercase tracking-[0.1em] ${
        ok
          ? "border-live/40 text-live"
          : "border-line text-muted"
      }`}
    >
      {icon}
      {children}
    </span>
  );
}
