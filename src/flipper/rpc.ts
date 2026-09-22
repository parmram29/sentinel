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

/**
 * The shape every Flipper RPC message shares: a correlation id and a
 * continuation flag. The content fields (system_device_info_response, ...) are
 * whatever the .proto defines, so they are read through an index signature.
 */
export interface PbMain {
  command_id: number;
  has_next?: boolean;
  [field: string]: unknown;
}

/**
 * The protobuf seam. `encode` turns a plain request object into wire bytes (no
 * length prefix - the session adds that); `decode` turns one frame's bytes into
 * a PB.Main. `decode` MUST throw on bytes that are not a valid PB.Main, because
 * the syncing reader uses that throw to tell a real frame from CLI garbage.
 */
export interface PbCodec {
  encode(message: Record<string, unknown>): Uint8Array;
  decode(bytes: Uint8Array): PbMain;
  /**
   * Optional STRICT check for the frame reader's sync (F.1). decode() is lenient
   * - protobuf is not self-delimiting, so a slice of the CLI banner can decode
   * without throwing and falsely lock the framing. A codec supplies validate to
   * reject a frame that decoded to nothing real (no field actually on the wire),
   * which keeps the reader from syncing on ASCII garbage. When absent, the
   * reader falls back to "decode did not throw".
   */
  validate?(bytes: Uint8Array): boolean;
}

/** How long to wait for a reply before giving up on a request. */
export const DEFAULT_TIMEOUT_MS = 8000;

export class RpcSession {
  private readonly reader: SyncingFrameReader;
  private readonly inbox: PbMain[] = [];
  private readonly waiters: ((m: PbMain) => void)[] = [];
  /** Handlers for UNSOLICITED streamed messages, keyed by content field. */
  private readonly handlers = new Map<string, (m: PbMain) => void>();
  private nextId = 0;

  /**
   * @param codec  the protobuf encode/decode pair (injected, see the header).
   * @param write  sends one already-length-prefixed frame to the device.
   */
  constructor(
    private readonly codec: PbCodec,
    private readonly write: (frame: Uint8Array) => Promise<void>,
  ) {
    // A candidate frame is real iff it validates; the reader discards the CLI
    // banner before the first one. Prefer the codec's STRICT validate (rejects a
    // frame that decoded to nothing real), which stops the reader locking onto
    // ASCII garbage; fall back to "decode did not throw". validate must not throw.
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

  /** True once the CLI banner is past and the stream is framed. */
  get isSynced(): boolean {
    return this.reader.isSynced;
  }

  /**
   * Hand the session whatever the transport read. A message that carries a
   * subscribed field (a screen frame, say) goes to that handler; everything else
   * is queued for the request/response path.
   */
  feed(chunk: Uint8Array): void {
    for (const frame of this.reader.push(chunk)) {
      // The reader already proved this decodes; decoding again here is the one
      // extra parse, and it keeps the reader's validator side-effect free.
      const message = this.codec.decode(frame);
      if (!this.dispatch(message)) this.deliver(message);
    }
  }

  /**
   * Route a message to a streamed-field handler if one is registered. Returns
   * true when it was consumed, so it is not also queued as a reply. Screen
   * frames arrive unsolicited (command_id 0), so the correlation path never
   * wants them.
   */
  private dispatch(message: PbMain): boolean {
    for (const [field, handler] of this.handlers) {
      if (message[field] !== undefined) {
        handler(message);
        return true;
      }
    }
    return false;
  }

  /** Subscribe to an unsolicited streamed field. Returns an unsubscribe fn. */
  on(field: string, handler: (m: PbMain) => void): () => void {
    this.handlers.set(field, handler);
    return () => this.handlers.delete(field);
  }

  private deliver(message: PbMain): void {
    const waiter = this.waiters.shift();
    if (waiter) waiter(message);
    else this.inbox.push(message);
  }

  /** Resolve with the next message, or reject after `timeoutMs`. */
  private nextMessage(timeoutMs: number): Promise<PbMain> {
    const queued = this.inbox.shift();
    if (queued) return Promise.resolve(queued);
    return new Promise<PbMain>((resolve, reject) => {
      const timer = setTimeout(
        () => {
          // Drop the waiter so a late message does not resolve a dead request.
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

  /**
   * Send a request and gather every reply that carries its command_id, running
   * `collect` on each, until a reply of ours has has_next falsey. Replies for a
   * different id (the handshake ack, a slow previous request) are skipped.
   */
  private async exchange(
    build: (commandId: number) => Record<string, unknown>,
    collect: (reply: PbMain) => void,
    timeoutMs: number,
  ): Promise<void> {
    const commandId = ++this.nextId;
    await this.write(frame(this.codec.encode(build(commandId))));
    for (;;) {
      const message = await this.nextMessage(timeoutMs);
      if (message.command_id !== commandId) continue; // not ours - skip the ack
      collect(message);
      if (!message.has_next) break;
    }
  }

  // -- Named command profiles. Never a raw CLI string; always a typed object. --

  /**
   * Read system.info: the transport proof and the first useful command. Returns
   * the device's key/value properties assembled from the reply stream.
   */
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

  /**
   * List a storage path. Returns each entry with enough to browse: whether it is
   * a directory (so the UI can descend) and its size. Flipper's File.type is an
   * enum where 1 is a directory; size arrives as a string under longs:String.
   */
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

  /**
   * Read a file off the device. The response streams the bytes in chunks
   * (has_next until the last), so this concatenates every chunk of ours into one
   * buffer. A Flipper's .nfc/.sub/.ir/BadUSB files are plain text, which is why
   * the panel can hand what this returns straight to the audit pipeline.
   */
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

  /**
   * Start mirroring the device screen. The Flipper answers with an Empty ack and
   * then streams gui_screen_frame messages (command_id 0) until stopped; each
   * carries the 1024-byte page-packed framebuffer. Fire-and-forget on the write:
   * the ack lands in the inbox with our id and a later request skips it by id.
   */
  async startScreenStream(onFrame: (data: Uint8Array) => void): Promise<void> {
    this.on("gui_screen_frame", (m) => {
      const f = m.gui_screen_frame as { data?: Uint8Array } | undefined;
      if (f?.data) onFrame(Uint8Array.from(f.data));
    });
    await this.sendCommand({ gui_start_screen_stream_request: {} });
  }

  /** Stop the screen mirror and drop the frame handler. */
  async stopScreenStream(): Promise<void> {
    this.handlers.delete("gui_screen_frame");
    await this.sendCommand({ gui_stop_screen_stream_request: {} });
  }

  /**
   * Launch an app on the device, opening `path` in it - the emulate/replay path.
   * `name` is the firmware's app id (e.g. "NFC", "Sub-GHz"); `path` is the saved
   * capture. The device answers with a status; a non-zero one (app already open,
   * unknown app) is surfaced rather than swallowed. The actual RF/NFC emission
   * is then the operator's to trigger on the device, as it must be.
   */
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

  /** Send one command with a fresh id and await its correlated reply. */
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

  /** Frame and write one command with a fresh id, without awaiting a reply. */
  private async sendCommand(payload: Record<string, unknown>): Promise<void> {
    await this.write(frame(this.codec.encode({ command_id: ++this.nextId, ...payload })));
  }
}

/** One entry from a storage listing: a file or a directory, with its size. */
export interface StorageEntry {
  name: string;
  isDir: boolean;
  size: number;
}
