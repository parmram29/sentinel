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
