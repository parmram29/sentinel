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
import { frame, SyncingFrameReader } from "./framing";

// PB_Gui.InputKey / PB_Gui.InputType, from the compiled schema
// (src/flipper/flipper-proto.js) - the same enum a physical button press on
// the device's own D-pad produces. Named here rather than passed as raw
// numbers so a caller cannot send an out-of-range value.
export const InputKey = { UP: 0, DOWN: 1, RIGHT: 2, LEFT: 3, OK: 4, BACK: 5 } as const;
export const InputType = { PRESS: 0, RELEASE: 1, SHORT: 2, LONG: 3, REPEAT: 4 } as const;
export type InputKeyName = keyof typeof InputKey;
export type InputTypeName = keyof typeof InputType;


export interface PbMain {
  command_id: number;
  has_next?: boolean;
  [field: string]: unknown;
}


export interface PbCodec {
  encode(message: Record<string, unknown>): Uint8Array;
  decode(bytes: Uint8Array): PbMain;
  
  validate?(bytes: Uint8Array): boolean;
}


export const DEFAULT_TIMEOUT_MS = 8000;

export class RpcSession {
  private readonly reader: SyncingFrameReader;
  private readonly inbox: PbMain[] = [];
  private readonly waiters: ((m: PbMain) => void)[] = [];
  
  private readonly handlers = new Map<string, (m: PbMain) => void>();
  private nextId = 0;

  
  constructor(
    private readonly codec: PbCodec,
    private readonly write: (frame: Uint8Array) => Promise<void>,
  ) {
    
    
    
    
    this.reader = new SyncingFrameReader((frame) => {
      try {
        if (this.codec.validate) return this.codec.validate(frame);
        this.codec.decode(frame);
        return true;
      } catch {
        return false;
      }
    });
  }

  
  get isSynced(): boolean {
    return this.reader.isSynced;
  }

  
  feed(chunk: Uint8Array): void {
    for (const frame of this.reader.push(chunk)) {
      
      
      const message = this.codec.decode(frame);
      if (!this.dispatch(message)) this.deliver(message);
    }
  }

  
  private dispatch(message: PbMain): boolean {
    for (const [field, handler] of this.handlers) {
      if (message[field] !== undefined) {
        handler(message);
        return true;
      }
    }
    return false;
  }

  
  on(field: string, handler: (m: PbMain) => void): () => void {
    this.handlers.set(field, handler);
    return () => this.handlers.delete(field);
  }

  private deliver(message: PbMain): void {
    const waiter = this.waiters.shift();
    if (waiter) waiter(message);
    else this.inbox.push(message);
  }

  
  private nextMessage(timeoutMs: number): Promise<PbMain> {
    const queued = this.inbox.shift();
    if (queued) return Promise.resolve(queued);
    return new Promise<PbMain>((resolve, reject) => {
      const timer = setTimeout(
        () => {
          
          const i = this.waiters.indexOf(onMessage);
          if (i >= 0) this.waiters.splice(i, 1);
          reject(new Error("timed out waiting for a Flipper reply"));
        },
        timeoutMs,
      );
      const onMessage = (m: PbMain) => {
        clearTimeout(timer);
        resolve(m);
      };
      this.waiters.push(onMessage);
    });
  }

  
  private async exchange(
    build: (commandId: number) => Record<string, unknown>,
    collect: (reply: PbMain) => void,
    timeoutMs: number,
  ): Promise<void> {
    const commandId = ++this.nextId;
    await this.write(frame(this.codec.encode(build(commandId))));
    for (;;) {
      const message = await this.nextMessage(timeoutMs);
      if (message.command_id !== commandId) continue; 
      collect(message);
      if (!message.has_next) break;
    }
  }

  

  
  async systemInfo(timeoutMs = DEFAULT_TIMEOUT_MS): Promise<Record<string, string>> {
    const props: Record<string, string> = {};
    await this.exchange(
      (commandId) => ({ command_id: commandId, system_device_info_request: {} }),
      (reply) => {
        const r = reply.system_device_info_response as
          | { key?: string; value?: string }
          | undefined;
        if (r && typeof r.key === "string") props[r.key] = r.value ?? "";
      },
      timeoutMs,
    );
    return props;
  }

  
  async storageList(
    path: string,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  ): Promise<StorageEntry[]> {
    const entries: StorageEntry[] = [];
    await this.exchange(
      (commandId) => ({ command_id: commandId, storage_list_request: { path } }),
      (reply) => {
        const r = reply.storage_list_response as
          | { file?: Array<{ name?: string; type?: number; size?: number | string }> }
          | undefined;
        if (r && Array.isArray(r.file))
          for (const f of r.file) {
            if (typeof f.name !== "string") continue;
            entries.push({
              name: f.name,
              isDir: Number(f.type) === 1,
              size: Number(f.size ?? 0),
            });
          }
      },
      timeoutMs,
    );
    return entries;
  }

  
  async storageRead(
    path: string,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  ): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    await this.exchange(
      (commandId) => ({ command_id: commandId, storage_read_request: { path } }),
      (reply) => {
        const r = reply.storage_read_response as
          | { file?: { data?: Uint8Array } }
          | undefined;
        const data = r?.file?.data;
        if (data && data.length) parts.push(Uint8Array.from(data));
      },
      timeoutMs,
    );
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of parts) {
      out.set(p, at);
      at += p.length;
    }
    return out;
  }

  
  async startScreenStream(onFrame: (data: Uint8Array) => void): Promise<void> {
    this.on("gui_screen_frame", (m) => {
      const f = m.gui_screen_frame as { data?: Uint8Array } | undefined;
      if (f?.data) onFrame(Uint8Array.from(f.data));
    });
    await this.sendCommand({ gui_start_screen_stream_request: {} });
  }


  async stopScreenStream(): Promise<void> {
    this.handlers.delete("gui_screen_frame");
    await this.sendCommand({ gui_stop_screen_stream_request: {} });
  }

  // Real-hardware testing found gui_send_input_event_request is accepted
  // (no error, no timeout) but has no effect on the physical device: the
  // hardware D-pad still owns input by default. StartVirtualDisplayRequest's
  // send_input field is the only lever in the schema for handing input to
  // the RPC session - sent with no first_frame, so the real on-device screen
  // keeps rendering rather than being replaced by an RPC-pushed buffer. This
  // is unverified against real firmware: it may also require a first_frame,
  // in which case the physical screen could blank instead. Call it only
  // through an explicit, separate opt-in, never automatically.
  async takeInputOwnership(): Promise<void> {
    await this.sendCommand({
      gui_start_virtual_display_request: { send_input: true },
    });
  }

  async releaseInputOwnership(): Promise<void> {
    await this.sendCommand({ gui_stop_virtual_display_request: {} });
  }

  // Some OS/USB stacks power-suspend a serial device after a period with no
  // traffic, which is why an idle connection has been observed dropping and
  // needing a fresh USB reconnect. A periodic ping keeps real bytes moving
  // both directions without touching device state - unlike tap()/sendInput(),
  // this one waits for the matching reply, so a caller can tell idle-drop
  // apart from a genuinely dead link.
  async ping(timeoutMs = DEFAULT_TIMEOUT_MS): Promise<void> {
    await this.command({ system_ping_request: {} }, timeoutMs);
  }

  
  async startApp(
    name: string,
    path?: string,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  ): Promise<void> {
    const reply = await this.command(
      { app_start_request: { name, args: path ?? "" } },
      timeoutMs,
    );
    const status = Number(reply.command_status ?? 0);
    if (status !== 0)
      throw new Error(`device refused to start "${name}" (status ${status})`);
  }

  
  private async command(
    payload: Record<string, unknown>,
    timeoutMs: number,
  ): Promise<PbMain> {
    const commandId = ++this.nextId;
    await this.write(frame(this.codec.encode({ command_id: commandId, ...payload })));
    for (;;) {
      const message = await this.nextMessage(timeoutMs);
      if (message.command_id === commandId) return message;
    }
  }


  private async sendCommand(payload: Record<string, unknown>): Promise<void> {
    await this.write(frame(this.codec.encode({ command_id: ++this.nextId, ...payload })));
  }

  // Remote-control a running app's D-pad the same way a finger on the device
  // would. No response is expected, matching every other GUI input in the
  // real firmware - the effect shows up in the mirrored screen, not a reply.
  async sendInput(key: InputKeyName, type: InputTypeName): Promise<void> {
    await this.sendCommand({
      gui_send_input_event_request: { key: InputKey[key], type: InputType[type] },
    });
  }

  // A tap: down and up in one call, the shape every menu navigation uses.
  async tap(key: InputKeyName): Promise<void> {
    await this.sendInput(key, "SHORT");
  }
}


export interface StorageEntry {
  name: string;
  isDir: boolean;
  size: number;
}
