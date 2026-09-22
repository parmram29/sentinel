/**
 * ===========================================================================
 *  FLIPPER F.1  FRAMING - turning a byte stream into whole protobuf messages
 * ===========================================================================
 *
 *  WHAT THIS IS, AND WHAT IT IS NOT
 *    This is the ONE piece of the Flipper V0.5 spike that is pure logic and can
 *    be tested without the device: the length-prefix framing that sits under
 *    the RPC. It is deliberately transport-agnostic - USB (Web Serial) and BLE
 *    (Web Bluetooth) both hand it the same thing, a sequence of byte chunks
 *    that do NOT respect message boundaries - and it emits whole messages.
 *
 *    It knows nothing about protobuf CONTENT. Decoding a PB_Main into
 *    system.info is the generated code's job (Task 2, from the .proto files).
 *    This layer only answers "where does one message end and the next begin",
 *    which is the question a stream of bytes cannot answer for itself.
 *
 *  THE WIRE FORMAT
 *    Flipper's serial RPC frames each PB_Main with protobuf's own length-
 *    delimited encoding: a base-128 varint giving the message length, then
 *    exactly that many bytes. It is the same shape as protobuf's
 *    writeDelimitedTo / parseDelimitedFrom, so the generated code and this
 *    framing agree without a custom envelope.
 *
 *  WHY A READER WITH STATE, NOT A PARSE FUNCTION
 *    A chunk can split a message anywhere - mid-varint, mid-body - and two
 *    messages can arrive in one chunk. So the reader HOLDS the leftover bytes
 *    between pushes and emits only complete frames. Byte-at-a-time input must
 *    produce the identical result as one big chunk; the test feeds both.
 *
 *  FAIL CLOSED ON A BAD LENGTH
 *    A corrupt or malicious length prefix could name a message larger than any
 *    real Flipper frame, which would make the reader buffer for ever waiting
 *    for bytes that never come. MAX_FRAME_BYTES caps it: a length past the cap
 *    is a protocol error, not a reason to grow memory without bound. The spike
 *    guard-rail discipline (fail closed) starts here, not at the UI.
 *
 *  EDIT THIS FILE WHEN
 *    - the transport changes the delimiting (it should not; this is protobuf's
 *      own framing), or the frame-size cap needs tuning to a measured maximum.
 */

/**
 * The largest frame we will assemble. Flipper RPC messages are small - a
 * system.info response is well under a kilobyte, a capture a few kilobytes - so
 * 1 MiB is far above anything real and still refuses a runaway length. Chosen
 * high enough to never reject a legitimate frame, low enough to bound memory.
 */
export const MAX_FRAME_BYTES = 1024 * 1024;

/** A decoded varint, or null when the buffer does not yet hold a whole one. */
interface Varint {
  value: number;
  /** How many bytes the varint occupied. */
  length: number;
}

/**
 * Read a base-128 varint from the front of `buf`. Returns null when the varint
 * is incomplete (the continuation bit is set on the last byte available), which
 * is the signal to wait for more bytes rather than to fail.
 */
export function readVarint(buf: Uint8Array): Varint | null {
  let value = 0;
  let shift = 0;
  for (let i = 0; i < buf.length; i++) {
    const byte = buf[i];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: value >>> 0, length: i + 1 };
    shift += 7;
    // A varint longer than 5 bytes cannot be a uint32 length - refuse it rather
    // than shift into nonsense. Real frame lengths fit in five bytes.
    if (shift > 35) throw new Error("varint too long to be a frame length");
  }
  return null; // continuation bit still set: incomplete, wait for more
}

/** Encode a non-negative integer as a base-128 varint. */
export function encodeVarint(value: number): Uint8Array {
  if (value < 0 || !Number.isInteger(value))
    throw new Error("varint value must be a non-negative integer");
  const out: number[] = [];
  let v = value;
  do {
    let byte = v & 0x7f;
    v = Math.floor(v / 128);
    if (v > 0) byte |= 0x80;
    out.push(byte);
  } while (v > 0);
  return Uint8Array.from(out);
}

/** Prefix a message with its varint length, ready to write to the transport. */
export function frame(message: Uint8Array): Uint8Array {
  const prefix = encodeVarint(message.length);
  const out = new Uint8Array(prefix.length + message.length);
  out.set(prefix, 0);
  out.set(message, prefix.length);
  return out;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * Reassembles whole messages from a byte stream that arrives in arbitrary
 * chunks. Hand it whatever the transport read; take back zero or more complete
 * message bodies (the length prefix stripped).
 */
export class FrameReader {
  private buffer = new Uint8Array(0);

  /**
   * Add a chunk and return every complete message it completed. A chunk that
   * finishes no message returns []; a chunk carrying three returns three.
   */
  push(chunk: Uint8Array): Uint8Array[] {
    this.buffer = concat(this.buffer, chunk);
    const frames: Uint8Array[] = [];

    for (;;) {
      const header = readVarint(this.buffer);
      if (!header) break; // not even a full length prefix yet

      if (header.value > MAX_FRAME_BYTES)
        throw new Error(
          `frame length ${header.value} exceeds MAX_FRAME_BYTES (${MAX_FRAME_BYTES})`,
        );

      const total = header.length + header.value;
      if (this.buffer.length < total) break; // body not fully here yet

      frames.push(this.buffer.slice(header.length, total));
      this.buffer = this.buffer.slice(total);
    }

    return frames;
  }

  /** Bytes held back waiting for the rest of a message. Zero between frames. */
  get pending(): number {
    return this.buffer.length;
  }

  /** Drop any buffered partial frame, e.g. after a transport reset. */
  reset(): void {
    this.buffer = new Uint8Array(0);
  }
}

/**
 * How many bytes of not-yet-validated stream to keep while hunting for the
 * first real frame. A Flipper RPC message is well under a kilobyte, so a few KB
 * is a window that never discards the START of a genuine frame yet bounds the
 * memory a flood of garbage can hold. See SyncingFrameReader.
 */
export const RESYNC_WINDOW = 4096;

/**
 * A FrameReader that assumes NOTHING about where the stream begins.
 *
 *  WHY THIS EXISTS - THE CLI-TO-RPC TRANSITION
 *    When the Flipper's serial port opens it is in CLI mode and emits ASCII -
 *    the echoed `start_rpc_session`, a prompt, a banner - before it switches to
 *    binary RPC. Those bytes are not frames, but the plain FrameReader trusts
 *    the first byte as a varint length and mis-parses them, which is exactly the
 *    `decode error` burst the V0.5 spike recorded (docs/v05-verdict.md, the
 *    flipper-rpc-drain item this class closes). One transport, one stream, and
 *    the front of it is garbage.
 *
 *  HOW IT SYNCS
 *    Until it has seen one frame that VALIDATES, it does not trust the length
 *    prefix. It hunts: at each offset it reads a candidate length, slices the
 *    candidate frame, and asks `validate` (in the spike, "does this decode as a
 *    PB_Main?"). The first candidate that validates is real; everything before
 *    it was the CLI banner and is discarded. From then on it is SYNCED and
 *    trusts the length prefix like the plain reader - until a trusted frame
 *    fails to validate, which means the stream desynced (a dropped byte, a
 *    device reset) and it drops back to hunting.
 *
 *    validate must be cheap and total: it is called on candidate slices that are
 *    usually garbage, so it must never throw. The spike wraps the protobuf
 *    decode in a try/catch to satisfy that.
 */
export class SyncingFrameReader {
  private buffer = new Uint8Array(0);
  private synced = false;

  constructor(private readonly validate: (frame: Uint8Array) => boolean) {}

  /** True once a validating frame has been seen and the length prefix is trusted. */
  get isSynced(): boolean {
    return this.synced;
  }

  push(chunk: Uint8Array): Uint8Array[] {
    this.buffer = concat(this.buffer, chunk);
    const out: Uint8Array[] = [];
    for (;;) {
      const frame = this.synced ? this.takeTrusted() : this.hunt();
      if (frame === null) break;
      out.push(frame);
    }
    return out;
  }

  /** Synced path: trust the prefix, but re-validate so a desync is caught. */
  private takeTrusted(): Uint8Array | null {
    let header: Varint | null;
    try {
      header = readVarint(this.buffer);
    } catch {
      // A trusted length that is not even a valid varint (six-plus continuation
      // bytes) means the stream desynced - the framebuffer of a screen frame is
      // arbitrary binary and hits this. readVarint throwing must not kill the
      // read loop; drop back to hunting and re-lock.
      this.synced = false;
      return this.hunt();
    }
    if (!header) return null;

    if (header.value > MAX_FRAME_BYTES) {
      // A trusted length this large means the stream desynced. Hunt instead of
      // throwing - a spike over a noisy link should recover, not die.
      this.synced = false;
      return this.hunt();
    }

    const total = header.length + header.value;
    if (this.buffer.length < total) return null; // body not all here yet

    const frame = this.buffer.slice(header.length, total);
    if (this.validate(frame)) {
      this.buffer = this.buffer.slice(total);
      return frame;
    }

    // Length looked right but the body did not decode: we are no longer synced.
    this.synced = false;
    return this.hunt();
  }

  /**
   * Unsynced path: scan for the first offset whose framed slice validates. That
   * slice is the first real frame; the bytes before it are discarded as the CLI
   * banner. Returns null (and trims old garbage) when no frame validates yet.
   */
  private hunt(): Uint8Array | null {
    const buf = this.buffer;
    for (let start = 0; start < buf.length; start++) {
      let header: Varint | null;
      try {
        header = readVarint(buf.subarray(start));
      } catch {
        // A too-long varint at this offset is not a frame start - the binary of
        // a screen frame is full of high-bit bytes. Skip it and try the next,
        // rather than letting the throw escape and end the read loop.
        continue;
      }
      if (!header) break; // incomplete varint from here on: wait for more bytes
      if (header.value === 0 || header.value > MAX_FRAME_BYTES) continue;

      const total = start + header.length + header.value;
      if (total > buf.length) continue; // this candidate is not fully here yet

      const candidate = buf.slice(start + header.length, total);
      if (this.validate(candidate)) {
        this.buffer = buf.slice(total); // discard the garbage prefix AND the frame
        this.synced = true;
        return candidate;
      }
    }

    // Nothing validated. Keep only the tail, so unbounded garbage cannot grow
    // memory, while never dropping less than a whole real frame's worth.
    if (buf.length > RESYNC_WINDOW) this.buffer = buf.slice(buf.length - RESYNC_WINDOW);
    return null;
  }

  /** Forget everything buffered and drop back to hunting. */
  reset(): void {
    this.buffer = new Uint8Array(0);
    this.synced = false;
  }
}
