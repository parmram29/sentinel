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

/**
 * Minimal Web Serial typings. The DOM lib does not ship these yet, and pulling
 * @types/w3c-web-serial for three methods is more dependency than it earns. Only
 * what this file touches is declared; widen it if the transport grows.
 */
declare global {
  interface Navigator {
    readonly serial?: {
      requestPort(): Promise<SerialPort>;
    };
  }
  interface SerialPort {
    open(options: { baudRate: number }): Promise<void>;
    close(): Promise<void>;
    readonly readable: ReadableStream<Uint8Array> | null;
    readonly writable: WritableStream<Uint8Array> | null;
  }
}


const START_RPC = "start_rpc_session\r";
const BAUD = 115200;

export interface FlipperUsbHandlers {
  
  onChunk?: (bytes: Uint8Array) => void;
  
  onLog?: (message: string) => void;
  
  onClosed?: () => void;
}


export function webSerialAvailable(): boolean {
  return (
    typeof navigator !== "undefined" &&
    !!navigator.serial &&
    typeof window !== "undefined" &&
    window.isSecureContext
  );
}


export function webBluetoothAvailable(): boolean {
  return typeof navigator !== "undefined" && "bluetooth" in navigator;
}

export class FlipperUsb {
  private port: SerialPort | null = null;
  private writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
  private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;

  constructor(private readonly handlers: FlipperUsbHandlers = {}) {}

  get connected(): boolean {
    return this.port !== null;
  }

  private log(message: string): void {
    this.handlers.onLog?.(message);
  }

  
  async connect(): Promise<void> {
    if (!webSerialAvailable())
      throw new Error("Web Serial is unavailable - use Chrome or Edge over https or localhost.");
    if (this.port) throw new Error("Already connected.");

    let port: SerialPort;
    try {
      port = await navigator.serial!.requestPort();
    } catch (e) {
      
      throw new Error(`Device chooser dismissed: ${errText(e)}`);
    }

    try {
      await port.open({ baudRate: BAUD });
      if (!port.writable || !port.readable) throw new Error("port opened without a stream");
      this.port = port;
      this.writer = port.writable.getWriter();
      this.reader = port.readable.getReader();
      this.log(`USB port opened at ${BAUD} 8N1`);

      await this.writer.write(new TextEncoder().encode(START_RPC));
      this.log("sent start_rpc_session");

      void this.readLoop();
    } catch (e) {
      await this.teardown();
      throw new Error(`Connect failed: ${errText(e)}`);
    }
  }

  
  async write(bytes: Uint8Array): Promise<void> {
    if (!this.writer) throw new Error("Not connected.");
    await this.writer.write(bytes);
  }

  private async readLoop(): Promise<void> {
    const reader = this.reader;
    if (!reader) return;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length) {



          try {
            this.handlers.onChunk?.(value);
          } catch (e) {
            this.log(`chunk handler error (continuing): ${errText(e)}`);
          }
        }
      }
    } catch (e) {
      this.log(`read loop ended: ${errText(e)}`);
    } finally {
      // Whatever ended this loop - the device unplugged, the OS dropped the
      // port, or an explicit disconnect() - the browser's SerialPort handle
      // must be released here, not only on the disconnect() path. Skipping
      // this on an unexpected drop leaves the OS-level port open, so the
      // next connect() picks the same device in the chooser and fails with
      // "port is already open" - the port was never actually closed.
      await this.teardown();
      this.handlers.onClosed?.();
    }
  }

  async disconnect(): Promise<void> {
    await this.teardown();
    this.log("disconnected");
  }

  
  private async teardown(): Promise<void> {
    try {
      await this.reader?.cancel();
    } catch {
      
    }
    try {
      this.reader?.releaseLock();
    } catch {
      
    }
    try {
      this.writer?.releaseLock();
    } catch {
      
    }
    try {
      await this.port?.close();
    } catch {
      
    }
    this.port = null;
    this.writer = null;
    this.reader = null;
  }
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
