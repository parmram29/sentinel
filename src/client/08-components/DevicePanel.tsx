
import { useEffect, useRef, useState } from "react";
import {
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  Cable,
  ChevronRight,
  CornerUpLeft,
  Cpu,
  File as FileIcon,
  Folder,
  Monitor,
  Play,
  Radio,
  ShieldCheck,
  Square,
  Trash2,
  Usb,
  X,
} from "lucide-react";
import {
  FlipperUsb,
  webBluetoothAvailable,
  webSerialAvailable,
} from "../../flipper/webserial";
import { RpcSession, type InputKeyName, type StorageEntry } from "../../flipper/rpc";
import { buildCodec } from "../../flipper/proto-loader";
import { SCREEN_H, SCREEN_W, frameToRgba } from "../../flipper/screen";
import { appForFile, auditText, summarizeCapture } from "../../flipper/captures";
import { loadMacros, runMacro, saveMacros, type Macro } from "../../flipper/macro";


const PIXEL_ON: [number, number, number] = [227, 165, 61];
const PIXEL_OFF: [number, number, number] = [18, 19, 22];

interface Props {
  
  available: boolean;
  
  onSendToAudit?: (text: string, filename: string) => void;
}


const ROOT_PATH = "/ext";


function asText(bytes: Uint8Array): string | null {
  
  
  const probe = bytes.subarray(0, 1024);
  if (probe.includes(0)) return null;
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}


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

export default function DevicePanel({ available, onSendToAudit }: Props) {
  const [hasSerial] = useState(webSerialAvailable);
  const [hasBle] = useState(webBluetoothAvailable);
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState<string[]>([]);
  const [stream, setStream] = useState<Uint8Array>(new Uint8Array(0));
  const [bytesSeen, setBytesSeen] = useState(0);

  
  
  const [rpcReady, setRpcReady] = useState(false);
  const [reading, setReading] = useState(false);
  const [deviceInfo, setDeviceInfo] = useState<Record<string, string> | null>(null);

  
  const [browsePath, setBrowsePath] = useState(ROOT_PATH);
  const [entries, setEntries] = useState<StorageEntry[] | null>(null);
  const [browsing, setBrowsing] = useState(false);
  const [openFile, setOpenFile] = useState<{ path: string; text: string | null; size: number } | null>(null);


  const [mirroring, setMirroring] = useState(false);

  // Remote control: real button presses over RPC, no guessed navigation
  // sequence baked in. The operator drives the on-device menu by hand while
  // watching the mirrored screen, same as holding the device.
  const [remoteBusy, setRemoteBusy] = useState(false);

  // Real-hardware testing found gui_send_input_event_request is accepted
  // but has no effect - the physical D-pad still owns input by default.
  // This toggle is the untested fix attempt (RpcSession.takeInputOwnership),
  // explicit opt-in only: it may also blank the real screen if the firmware
  // needs a first_frame we are not sending. See docs/flipper-v1-signal-intelligence.md.
  const [inputOwned, setInputOwned] = useState(false);
  const [inputToggleBusy, setInputToggleBusy] = useState(false);

  // Macro recorder: instead of the operator describing a button sequence
  // for someone else to guess at, the app records the EXACT presses as they
  // happen and replays them precisely - works for any menu, any app, not
  // just NFC. Nothing here is specific to a capture type.
  const [macros, setMacros] = useState<Macro[]>(() => loadMacros());
  const [recording, setRecording] = useState(false);
  const [recordedSteps, setRecordedSteps] = useState<InputKeyName[]>([]);
  const [runningMacro, setRunningMacro] = useState<string | null>(null);

  const usbRef = useRef<FlipperUsb | null>(null);
  const rpcRef = useRef<RpcSession | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const t0Ref = useRef<number>(0);
  
  
  const syncedRef = useRef(false);
  const framesRef = useRef(0);

  const drawFrame = (data: Uint8Array) => {
    framesRef.current += 1;
    if (framesRef.current === 1) addLog(`first screen frame (${data.length} bytes)`);
    const ctx = canvasRef.current?.getContext("2d");
    if (!ctx) return;
    const rgba = frameToRgba(data, PIXEL_ON, PIXEL_OFF);
    ctx.putImageData(new ImageData(rgba, SCREEN_W, SCREEN_H), 0, 0);
  };

  async function toggleMirror() {
    const rpc = rpcRef.current;
    if (!rpc) return;
    try {
      if (mirroring) {
        await rpc.stopScreenStream();
        setMirroring(false);
      } else {
        framesRef.current = 0;
        await rpc.startScreenStream(drawFrame);
        setMirroring(true);
        addLog(rpc.isSynced ? "screen mirror started" : "screen mirror started (waiting for RPC to sync)");
      }
    } catch (e) {
      addLog(`screen mirror failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  async function pressRemoteKey(key: InputKeyName) {
    const rpc = rpcRef.current;
    if (!rpc || remoteBusy) return;
    setRemoteBusy(true);
    try {
      await rpc.tap(key);
      addLog(`sent ${key}`);
      if (recording) setRecordedSteps((prev) => [...prev, key]);
    } catch (e) {
      addLog(`${key} failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setRemoteBusy(false);
    }
  }

  async function toggleInputOwnership() {
    const rpc = rpcRef.current;
    if (!rpc || inputToggleBusy) return;
    setInputToggleBusy(true);
    try {
      if (inputOwned) {
        await rpc.releaseInputOwnership();
        setInputOwned(false);
        addLog("input ownership released back to hardware");
      } else {
        await rpc.takeInputOwnership();
        setInputOwned(true);
        addLog("requested input ownership (experimental - watch the physical screen)");
      }
    } catch (e) {
      addLog(`input ownership toggle failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setInputToggleBusy(false);
    }
  }

  function startRecording() {
    setRecordedSteps([]);
    setRecording(true);
    addLog("recording started - every button press below is captured");
  }

  function cancelRecording() {
    setRecording(false);
    setRecordedSteps([]);
    addLog("recording discarded");
  }

  function saveRecording() {
    if (recordedSteps.length === 0) {
      setRecording(false);
      return;
    }
    const name = window.prompt(
      `Name this ${recordedSteps.length}-step sequence (e.g. "NFC menu -> Read"):`,
    );
    setRecording(false);
    if (!name || !name.trim()) {
      setRecordedSteps([]);
      return;
    }
    const next = [...macros, { name: name.trim(), steps: recordedSteps }];
    setMacros(next);
    saveMacros(next);
    addLog(`saved macro "${name.trim()}" (${recordedSteps.length} steps)`);
    setRecordedSteps([]);
  }

  function deleteMacro(name: string) {
    const next = macros.filter((m) => m.name !== name);
    setMacros(next);
    saveMacros(next);
  }

  async function playMacro(macro: Macro) {
    const rpc = rpcRef.current;
    if (!rpc || runningMacro) return;
    setRunningMacro(macro.name);
    addLog(`running macro "${macro.name}" (${macro.steps.length} steps)`);
    try {
      await runMacro(macro.steps, (key) => rpc.tap(key));
      addLog(`macro "${macro.name}" complete`);
    } catch (e) {
      addLog(`macro "${macro.name}" failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setRunningMacro(null);
    }
  }

  async function openApp(name: string) {
    if (!rpcRef.current) return;
    try {
      await rpcRef.current.startApp(name);
      addLog(`opened ${name}`);
    } catch (e) {
      addLog(`open ${name} failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  const addLog = (msg: string) => {
    const ms = t0Ref.current ? Math.round(performance.now() - t0Ref.current) : 0;
    setLog((prev) => [...prev.slice(-200), `[+${ms}ms] ${msg}`]);
  };


  useEffect(() => {
    return () => {
      void usbRef.current?.disconnect();
    };
  }, []);

  // Keepalive: some OS/USB stacks power-suspend a serial device after a
  // period with no traffic, which is why an idle connection has been
  // observed dropping and needing a fresh USB reconnect. A ping every 15s
  // keeps real bytes moving without touching device state.
  const KEEPALIVE_MS = 15_000;
  useEffect(() => {
    if (!rpcReady) return;
    const id = setInterval(() => {
      rpcRef.current?.ping().catch((e) => {
        addLog(`keepalive ping failed: ${e instanceof Error ? e.message : String(e)}`);
      });
    }, KEEPALIVE_MS);
    return () => clearInterval(id);
  }, [rpcReady]);

  async function connect() {
    if (busy || connected) return;
    setBusy(true);
    t0Ref.current = performance.now();
    setLog([]);
    setStream(new Uint8Array(0));
    setBytesSeen(0);
    setDeviceInfo(null);
    setRpcReady(false);
    setMirroring(false);
    syncedRef.current = false;
    framesRef.current = 0;
    rpcRef.current = null;

    const usb = new FlipperUsb({
      onLog: addLog,
      onChunk: (bytes) => {
        setBytesSeen((n) => n + bytes.length);
        
        setStream((prev) => {
          const joined = concat(prev, bytes);
          return joined.length > MONITOR_TAIL
            ? joined.slice(joined.length - MONITOR_TAIL)
            : joined;
        });
        
        rpcRef.current?.feed(bytes);
        
        
        if (rpcRef.current?.isSynced && !syncedRef.current) {
          syncedRef.current = true;
          addLog("RPC stream synced - framing locked on");
        }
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
      
      
      
      try {
        const codec = await buildCodec();
        rpcRef.current = new RpcSession(codec, (bytes) => usb.write(bytes));
        setRpcReady(true);
        addLog("decoder ready - system.info, files, screen and emulate available");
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

  async function browse(path: string) {
    if (!rpcRef.current || browsing) return;
    setBrowsing(true);
    setOpenFile(null);
    try {
      const list = await rpcRef.current.storageList(path);
      
      
      list.sort(
        (a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name),
      );
      setEntries(list);
      setBrowsePath(path);
      addLog(`storage.list ${path}: ${list.length} entries`);
    } catch (e) {
      addLog(`storage.list failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBrowsing(false);
    }
  }

  async function openEntry(entry: StorageEntry) {
    const path = `${browsePath}/${entry.name}`.replace(/\/+/g, "/");
    if (entry.isDir) {
      void browse(path);
      return;
    }
    if (!rpcRef.current || browsing) return;
    setBrowsing(true);
    try {
      const bytes = await rpcRef.current.storageRead(path);
      setOpenFile({ path, text: asText(bytes), size: bytes.length });
      addLog(`storage.read ${path}: ${bytes.length} bytes`);
    } catch (e) {
      addLog(`storage.read failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBrowsing(false);
    }
  }

  async function emulate(path: string, app: string) {
    if (!rpcRef.current) return;
    try {
      await rpcRef.current.startApp(app, path);
      addLog(`opened ${app} on ${path} - trigger the emit on the device`);
    } catch (e) {
      addLog(`emulate failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  function goUp() {
    if (browsePath === ROOT_PATH) return;
    const parent = browsePath.slice(0, browsePath.lastIndexOf("/")) || ROOT_PATH;
    void browse(parent);
  }

  async function disconnect() {
    setBusy(true);
    try {
      await usbRef.current?.disconnect();
    } finally {
      usbRef.current = null;
      rpcRef.current = null;
      setRpcReady(false);
      setMirroring(false);
      setEntries(null);
      setOpenFile(null);
      setBrowsePath(ROOT_PATH);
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
      {}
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

      {}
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
              <>
                <button
                  onClick={readInfo}
                  disabled={reading}
                  className="flex items-center gap-2 h-9 px-4 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-bold uppercase tracking-[0.1em] text-[11px] transition-colors"
                >
                  <Cpu className="h-3.5 w-3.5" />
                  {reading ? "Reading..." : "Read system.info"}
                </button>
                <button
                  onClick={() => browse(ROOT_PATH)}
                  disabled={browsing}
                  className="flex items-center gap-2 h-9 px-4 border border-line text-ash hover:border-eyeshine-dim hover:text-eyeshine disabled:opacity-40 uppercase tracking-[0.1em] text-[11px] transition-colors"
                >
                  <Folder className="h-3.5 w-3.5" />
                  Browse files
                </button>
                <button
                  onClick={toggleMirror}
                  className={`flex items-center gap-2 h-9 px-4 border uppercase tracking-[0.1em] text-[11px] transition-colors ${
                    mirroring
                      ? "border-eyeshine-dim bg-raised text-eyeshine"
                      : "border-line text-ash hover:border-eyeshine-dim hover:text-eyeshine"
                  }`}
                >
                  <Monitor className="h-3.5 w-3.5" />
                  {mirroring ? "Stop mirror" : "Mirror screen"}
                </button>
                <button
                  onClick={() => openApp("NFC")}
                  className="flex items-center gap-2 h-9 px-4 border border-line text-ash hover:border-eyeshine-dim hover:text-eyeshine uppercase tracking-[0.1em] text-[11px] transition-colors"
                >
                  <Radio className="h-3.5 w-3.5" />
                  Open NFC
                </button>
              </>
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

      {}
      {mirroring && (
        <section className="flex flex-wrap items-start gap-4">
          <div className="flex-1 min-w-[220px]">
            <div className="mb-1.5 flex items-center justify-between text-[10px] uppercase tracking-[0.16em] text-muted">
              <span>Screen</span>
              <span className="text-live">live</span>
            </div>
            <canvas
              ref={canvasRef}
              width={SCREEN_W}
              height={SCREEN_H}
              className="w-full max-w-[384px] border border-line bg-ground"
              style={{ imageRendering: "pixelated", aspectRatio: `${SCREEN_W} / ${SCREEN_H}` }}
            />
          </div>

          {rpcReady && (
            <div>
              <div className="mb-1.5 text-[10px] uppercase tracking-[0.16em] text-muted">
                Remote control
              </div>

              {}
              <button
                onClick={toggleInputOwnership}
                disabled={inputToggleBusy}
                className={`mb-2 flex w-[140px] items-center justify-center gap-1.5 h-8 border uppercase tracking-[0.1em] text-[10px] transition-colors disabled:opacity-40 ${
                  inputOwned
                    ? "border-[var(--color-gravity-1)] bg-raised text-[var(--color-gravity-1)]"
                    : "border-line text-ash hover:border-eyeshine-dim hover:text-eyeshine"
                }`}
                title="Experimental: hands D-pad input from the physical hardware to this RPC session. Unverified - may blank the real screen instead of enabling input."
              >
                {inputOwned ? "Release input (hw)" : "Take input (experimental)"}
              </button>
              {!inputOwned && (
                <p className="mb-2 max-w-[140px] text-[10px] leading-relaxed text-[var(--color-gravity-1)]">
                  If D-pad presses below log as sent but do nothing on the
                  physical device, try this first - watch the real screen,
                  not just the mirror, the first time.
                </p>
              )}

              <div className="grid grid-cols-3 gap-1.5 w-[140px]">
                <span />
                <DPadButton onPress={() => pressRemoteKey("UP")} disabled={remoteBusy}>
                  <ArrowUp className="h-3.5 w-3.5" />
                </DPadButton>
                <span />
                <DPadButton onPress={() => pressRemoteKey("LEFT")} disabled={remoteBusy}>
                  <ArrowLeft className="h-3.5 w-3.5" />
                </DPadButton>
                <DPadButton onPress={() => pressRemoteKey("OK")} disabled={remoteBusy}>
                  OK
                </DPadButton>
                <DPadButton onPress={() => pressRemoteKey("RIGHT")} disabled={remoteBusy}>
                  <ArrowRight className="h-3.5 w-3.5" />
                </DPadButton>
                <span />
                <DPadButton onPress={() => pressRemoteKey("DOWN")} disabled={remoteBusy}>
                  <ArrowDown className="h-3.5 w-3.5" />
                </DPadButton>
                <span />
              </div>
              <button
                onClick={() => pressRemoteKey("BACK")}
                disabled={remoteBusy}
                className="mt-1.5 flex w-[140px] items-center justify-center gap-1.5 h-8 border border-line text-ash hover:border-eyeshine-dim hover:text-eyeshine disabled:opacity-40 uppercase tracking-[0.1em] text-[10px] transition-colors"
              >
                <CornerUpLeft className="h-3 w-3" />
                Back
              </button>

              {}
              <div className="mt-3 w-[140px]">
                {!recording ? (
                  <button
                    onClick={startRecording}
                    className="flex w-full items-center justify-center gap-1.5 h-8 border border-eyeshine-dim text-eyeshine hover:bg-raised uppercase tracking-[0.1em] text-[10px] transition-colors"
                  >
                    <Radio className="h-3 w-3" />
                    Record macro
                  </button>
                ) : (
                  <div className="flex flex-col gap-1">
                    <div className="text-[10px] text-live">
                      recording - {recordedSteps.length} step{recordedSteps.length === 1 ? "" : "s"}
                    </div>
                    <button
                      onClick={saveRecording}
                      disabled={recordedSteps.length === 0}
                      className="flex w-full items-center justify-center gap-1.5 h-8 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-bold uppercase tracking-[0.1em] text-[10px] transition-colors"
                    >
                      <Square className="h-3 w-3" />
                      Save
                    </button>
                    <button
                      onClick={cancelRecording}
                      className="flex w-full items-center justify-center gap-1.5 h-7 border border-line text-ash hover:border-[var(--color-gravity-0)] hover:text-[var(--color-gravity-0)] uppercase tracking-[0.1em] text-[10px] transition-colors"
                    >
                      Cancel
                    </button>
                  </div>
                )}
              </div>

              <p className="mt-2 max-w-[140px] text-[10px] leading-relaxed text-muted">
                Drives the device's own D-pad over RPC. Navigate by hand while
                watching the screen - press "Record macro" first to capture
                the exact sequence and save it as a one-click replay for any
                app, any menu.
              </p>
            </div>
          )}
        </section>
      )}

      {}
      {rpcReady && macros.length > 0 && (
        <section>
          <div className="mb-1.5 text-[10px] uppercase tracking-[0.16em] text-muted">
            Saved macros
          </div>
          <div className="border border-line bg-ground">
            {macros.map((m) => (
              <div
                key={m.name}
                className="flex items-center gap-2 border-b border-line px-3 py-1.5 last:border-b-0"
              >
                <span className="flex-1 truncate text-[11px] text-bone">{m.name}</span>
                <span className="text-[10px] text-muted">{m.steps.length} steps</span>
                <button
                  onClick={() => playMacro(m)}
                  disabled={runningMacro !== null}
                  title={`Run: ${m.steps.join(" -> ")}`}
                  className="flex items-center gap-1 h-6 px-2 border border-eyeshine-dim text-eyeshine hover:bg-raised disabled:opacity-40 uppercase tracking-[0.1em] text-[10px] transition-colors"
                >
                  <Play className="h-3 w-3" />
                  {runningMacro === m.name ? "..." : "Run"}
                </button>
                <button
                  onClick={() => deleteMacro(m.name)}
                  disabled={runningMacro !== null}
                  className="flex items-center h-6 w-6 justify-center border border-line text-muted hover:border-[var(--color-gravity-0)] hover:text-[var(--color-gravity-0)] disabled:opacity-40 transition-colors"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {}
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

      {}
      {entries && (
        <section>
          <div className="mb-1.5 flex items-center gap-2 text-[10px] uppercase tracking-[0.16em] text-muted">
            <span>Files</span>
            <span className="normal-case tracking-normal text-ash">{browsePath}</span>
            {browsing && <span className="text-live">...</span>}
          </div>
          <div className="border border-line bg-ground">
            {browsePath !== ROOT_PATH && (
              <button
                onClick={goUp}
                className="flex w-full items-center gap-2 border-b border-line px-3 py-1.5 text-left text-ash hover:bg-raised"
              >
                <ChevronRight className="h-3.5 w-3.5 rotate-180 text-muted" />
                ..
              </button>
            )}
            {entries.length === 0 && (
              <div className="px-3 py-2 text-muted">(empty)</div>
            )}
            {entries.map((e) => (
              <button
                key={e.name}
                onClick={() => openEntry(e)}
                disabled={browsing}
                className="flex w-full items-center gap-2 border-b border-line px-3 py-1.5 text-left last:border-b-0 hover:bg-raised disabled:opacity-50"
              >
                {e.isDir ? (
                  <Folder className="h-3.5 w-3.5 shrink-0 text-eyeshine-dim" />
                ) : (
                  <FileIcon className="h-3.5 w-3.5 shrink-0 text-muted" />
                )}
                <span className="flex-1 truncate text-bone">{e.name}</span>
                {!e.isDir && (
                  <span className="tabular-nums text-muted">{e.size} B</span>
                )}
              </button>
            ))}
          </div>
        </section>
      )}

      {}
      {openFile && (() => {
        const name = openFile.path.split("/").pop() ?? "flipper-file";
        const capture = openFile.text != null ? summarizeCapture(name, openFile.text) : null;
        return (
          <section>
            <div className="mb-1.5 flex items-center justify-between gap-2 text-[10px] uppercase tracking-[0.16em] text-muted">
              <span className="normal-case tracking-normal text-ash truncate">
                {openFile.path}
                {capture && <span className="ml-2 text-eyeshine-dim">{capture.kind}</span>}
              </span>
              <div className="flex items-center gap-1.5">
                {appForFile(name) && (
                  <button
                    onClick={() => emulate(openFile.path, appForFile(name) as string)}
                    title={`Open ${appForFile(name)} on the device with this file`}
                    className="flex items-center gap-1.5 h-7 px-2.5 border border-eyeshine-dim text-eyeshine hover:bg-raised uppercase tracking-[0.1em] text-[10px] transition-colors"
                  >
                    <Radio className="h-3 w-3" />
                    Emulate
                  </button>
                )}
                {openFile.text != null && onSendToAudit && (
                  <button
                    onClick={() => onSendToAudit(auditText(name, openFile.text as string), name)}
                    className="flex items-center gap-1.5 h-7 px-2.5 bg-eyeshine hover:bg-eyeshine-dim text-ground font-bold uppercase tracking-[0.1em] text-[10px] transition-colors"
                  >
                    <Cpu className="h-3 w-3" />
                    Send to audit
                  </button>
                )}
              </div>
            </div>

            {}
            {capture && capture.fields.length > 0 && (
              <div className="mb-2 border border-line bg-ground">
                {capture.fields.map((f) => (
                  <div
                    key={f.label}
                    className="flex justify-between gap-4 border-b border-line px-3 py-1 last:border-b-0 text-[11px]"
                  >
                    <span className="text-muted">{f.label}</span>
                    <span className="text-bone truncate">{f.value}</span>
                  </div>
                ))}
              </div>
            )}

            <pre className="max-h-56 overflow-auto border border-line bg-ground p-3 text-[11px] leading-[1.5] text-ash whitespace-pre-wrap">
              {openFile.text != null
                ? openFile.text
                : `(binary file, ${openFile.size} bytes - not shown as text)`}
            </pre>
          </section>
        );
      })()}

      {}
      <div className="border border-line bg-raised/40 px-3 py-2.5 text-[11px] leading-relaxed text-muted">
        {rpcReady ? (
          <>
            <span className="text-ash">Decoding.</span>{" "}
            <span className="text-eyeshine-dim">system.info</span>, the file
            browser and the <span className="text-eyeshine-dim">screen mirror</span>{" "}
            work. Open a capture (.nfc, .sub, .ir, a BadUSB script) to see its
            fields, then <span className="text-eyeshine-dim">Emulate</span> to open
            it on the device or <span className="text-eyeshine-dim">Send to audit</span>{" "}
            to have the model assess it. The wire monitor still shows the raw stream.
          </>
        ) : (
          <>
            <span className="text-ash">Raw monitor.</span> This proves the link and
            the RPC handshake. The bundled decoder did not initialise on this
            connect - reconnect, or check the event log above.
          </>
        )}
      </div>

      {}
      <section>
        <div className="mb-1.5 flex items-center justify-between text-[10px] uppercase tracking-[0.16em] text-muted">
          <span>Wire monitor (last {MONITOR_TAIL} bytes)</span>
          {connected && <span className="text-live">live</span>}
        </div>
        <pre className="max-h-56 overflow-auto border border-line bg-ground p-3 text-[11px] leading-[1.45] text-ash whitespace-pre">
          {stream.length ? hexdump(stream) : "(no bytes yet - connect a device)"}
        </pre>
      </section>

      {}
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

function DPadButton({
  onPress,
  disabled,
  children,
}: {
  onPress: () => void;
  disabled?: boolean;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onPress}
      disabled={disabled}
      className="flex h-9 items-center justify-center border border-line text-ash hover:border-eyeshine-dim hover:text-eyeshine hover:bg-raised disabled:opacity-40 text-[10px] font-bold uppercase transition-colors"
    >
      {children}
    </button>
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
