/**
 * Flipper RPC session (F.3).
 *
 * WHY THESE CASES
 *   The session's job is the reply correlation the V0.5 spike got wrong twice
 *   (docs/v05-verdict.md): a system.info answer is a STREAM of key/value
 *   messages, and the start_rpc_session ack carries a different command_id. Each
 *   test drives real length-prefixed wire bytes through feed(), with a fake
 *   codec standing in for protobufjs, so a pass means the assembly logic works,
 *   not that a mock agreed with itself. The codec is JSON here only because JSON
 *   is a decode that throws on garbage - exactly what the syncing reader needs.
 */
import { describe, expect, it, vi } from "vitest";
import { frame } from "../framing.js";
import { InputKey, InputType, RpcSession, type PbCodec, type PbMain } from "../rpc.js";

/**
 * A stand-in codec. JSON encode/decode gives us a decode that throws on
 * non-JSON, which is all the syncing reader asks of it. A real PbCodec wraps
 * protobufjs; the correlation logic under test does not care which.
 */
const jsonCodec: PbCodec = {
  encode: (message) => new TextEncoder().encode(JSON.stringify(message)),
  decode: (bytes) => {
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as PbMain;
    if (typeof parsed.command_id !== "number")
      throw new Error("not a PB.Main: no command_id");
    return parsed;
  },
};

/** Wire bytes for one reply message: the codec's encoding, length-delimited. */
function wire(message: PbMain): Uint8Array {
  return frame(jsonCodec.encode(message as unknown as Record<string, unknown>));
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

/** Decode a captured request frame back to its object, to learn its command_id. */
function readRequest(framed: Uint8Array): PbMain {
  // frame() prefixes a varint length; every id here is small so the prefix is
  // one byte. Strip it and decode the body.
  return jsonCodec.decode(framed.subarray(1));
}

describe("F.3 RpcSession.systemInfo", () => {
  it("assembles a streamed answer and skips the handshake ack", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.systemInfo();
    // The write happens on a microtask; wait for it, then learn our command_id.
    await vi.waitFor(() => expect(written.length).toBe(1));
    const id = readRequest(written[0]).command_id;

    // The ack from start_rpc_session carries a DIFFERENT id: it must be ignored,
    // not read as an empty system.info that returns {}.
    session.feed(wire({ command_id: id + 99, has_next: false }));
    // Then the real stream: three key/value parts, has_next until the last.
    session.feed(wire({ command_id: id, has_next: true, system_device_info_response: { key: "hardware_name", value: "Flipper" } }));
    session.feed(wire({ command_id: id, has_next: true, system_device_info_response: { key: "firmware_version", value: "1.3.4" } }));
    session.feed(wire({ command_id: id, has_next: false, system_device_info_response: { key: "radio_stack", value: "1.20.0" } }));

    expect(await call).toEqual({
      hardware_name: "Flipper",
      firmware_version: "1.3.4",
      radio_stack: "1.20.0",
    });
  });

  it("discards the CLI banner before the first frame and split chunks", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.systemInfo();
    await vi.waitFor(() => expect(written.length).toBe(1));
    const id = readRequest(written[0]).command_id;

    // The port opens in CLI mode: an echoed command and a prompt precede the RPC
    // bytes. The syncing reader must hunt past this ASCII and never mis-frame it.
    const banner = new TextEncoder().encode("start_rpc_session\r\n>: ");
    const reply = wire({ command_id: id, has_next: false, system_device_info_response: { key: "hardware_name", value: "Flipper" } });
    const stream = concat([banner, reply]);

    // Feed one byte at a time: byte-at-a-time input must match one big chunk.
    for (const byte of stream) session.feed(Uint8Array.of(byte));

    expect(await call).toEqual({ hardware_name: "Flipper" });
  });

  it("gives each request a fresh id so a stale reply cannot satisfy it", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const first = session.systemInfo();
    await vi.waitFor(() => expect(written.length).toBe(1));
    const firstId = readRequest(written[0]).command_id;
    session.feed(wire({ command_id: firstId, has_next: false, system_device_info_response: { key: "a", value: "1" } }));
    await first;

    const second = session.systemInfo();
    await vi.waitFor(() => expect(written.length).toBe(2));
    const secondId = readRequest(written[1]).command_id;
    expect(secondId).not.toBe(firstId);

    // A late duplicate of the FIRST request's reply must not complete the second.
    session.feed(wire({ command_id: firstId, has_next: false, system_device_info_response: { key: "stale", value: "x" } }));
    session.feed(wire({ command_id: secondId, has_next: false, system_device_info_response: { key: "b", value: "2" } }));
    expect(await second).toEqual({ b: "2" });
  });

  it("rejects when no reply arrives before the timeout", async () => {
    const session = new RpcSession(jsonCodec, async () => {});
    await expect(session.systemInfo(20)).rejects.toThrow(/timed out/);
  });
});

describe("F.3 RpcSession.storageList", () => {
  it("collects entries across a streamed listing, marking directories", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.storageList("/ext");
    await vi.waitFor(() => expect(written.length).toBe(1));
    const req = readRequest(written[0]);
    expect(req.storage_list_request).toEqual({ path: "/ext" });
    const id = req.command_id;

    // type 1 is a directory, type 0 a file; size arrives as a string.
    session.feed(wire({ command_id: id, has_next: true, storage_list_response: { file: [{ name: "nfc", type: 1, size: 0 }, { name: "subghz", type: 1, size: 0 }] } }));
    session.feed(wire({ command_id: id, has_next: false, storage_list_response: { file: [{ name: "card.nfc", type: 0, size: "482" }] } }));

    expect(await call).toEqual([
      { name: "nfc", isDir: true, size: 0 },
      { name: "subghz", isDir: true, size: 0 },
      { name: "card.nfc", isDir: false, size: 482 },
    ]);
  });
});

describe("F.3 RpcSession strict validate", () => {
  it("uses the codec's validate for sync, rejecting a frame that decodes but is empty", async () => {
    // A codec whose validate rejects the empty-object message, the way the real
    // codec rejects a CLI-banner slice that decoded to no real fields.
    const strict: PbCodec = {
      ...jsonCodec,
      validate: (bytes) => {
        try {
          const o = jsonCodec.decode(bytes);
          // Treat "only command_id, nothing else" as not-a-real-frame here.
          return Object.keys(o).some((k) => k !== "command_id");
        } catch {
          return false;
        }
      },
    };
    const session = new RpcSession(strict, async () => {});
    const call = session.systemInfo(1000);
    await vi.waitFor(() => expect(session.isSynced).toBe(false));

    // An "empty" frame (only command_id) must NOT sync the reader...
    session.feed(wire({ command_id: 1 } as unknown as PbMain));
    expect(session.isSynced).toBe(false);

    // ...but a real content frame does, and completes the request.
    session.feed(wire({ command_id: 1, has_next: false, system_device_info_response: { key: "a", value: "1" } }));
    expect(session.isSynced).toBe(true);
    expect(await call).toEqual({ a: "1" });
  });
});

describe("F.3 RpcSession streamed frames", () => {
  it("routes a subscribed field to its handler, not the reply queue", async () => {
    const session = new RpcSession(jsonCodec, async () => {});
    const frames: number[][] = [];
    session.on("gui_screen_frame", (m) => {
      const f = m.gui_screen_frame as { data?: number[] };
      if (f.data) frames.push(f.data);
    });

    // An unsolicited screen frame (command_id 0) is consumed by the handler.
    session.feed(wire({ command_id: 0, gui_screen_frame: { data: [1, 2, 3] } } as unknown as PbMain));
    expect(frames).toEqual([[1, 2, 3]]);

    // A normal reply is unaffected: systemInfo still assembles it.
    const call = session.systemInfo();
    await vi.waitFor(() => expect(frames.length).toBe(1));
    // The request's id: nothing else was written, so it is 1.
    session.feed(wire({ command_id: 1, has_next: false, system_device_info_response: { key: "a", value: "1" } }));
    expect(await call).toEqual({ a: "1" });
  });
});

describe("F.3 RpcSession.ping", () => {
  it("resolves once a reply with the matching command_id arrives", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.ping();
    await vi.waitFor(() => expect(written.length).toBe(1));
    const req = readRequest(written[0]);
    expect(req.system_ping_request).toEqual({});

    session.feed(wire({ command_id: req.command_id, system_ping_response: {} } as unknown as PbMain));
    await expect(call).resolves.toBeUndefined();
  });

  it("rejects on timeout if the device never replies - distinguishing a dead link from an idle one", async () => {
    const session = new RpcSession(jsonCodec, async () => {});
    await expect(session.ping(20)).rejects.toThrow(/timed out/);
  });
});

describe("F.3 RpcSession.startApp", () => {
  it("sends name and path and resolves on an OK status", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.startApp("NFC", "/ext/nfc/card.nfc");
    await vi.waitFor(() => expect(written.length).toBe(1));
    const req = readRequest(written[0]);
    expect(req.app_start_request).toEqual({ name: "NFC", args: "/ext/nfc/card.nfc" });

    session.feed(wire({ command_id: req.command_id, command_status: 0 } as unknown as PbMain));
    await expect(call).resolves.toBeUndefined();
  });

  it("rejects when the device returns a non-zero status", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.startApp("NFC", "/ext/nfc/card.nfc");
    await vi.waitFor(() => expect(written.length).toBe(1));
    const id = readRequest(written[0]).command_id;
    session.feed(wire({ command_id: id, command_status: 5 } as unknown as PbMain));
    await expect(call).rejects.toThrow(/refused/);
  });
});

describe("F.3 RpcSession.tap", () => {
  it("sends a SHORT input event for the named key, fire-and-forget", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    await session.tap("OK");
    expect(written.length).toBe(1);
    const req = readRequest(written[0]);
    expect(req.gui_send_input_event_request).toEqual({
      key: InputKey.OK,
      type: InputType.SHORT,
    });
  });

  it("gives each key its own numeric value, not a shared placeholder", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    await session.tap("UP");
    await session.tap("DOWN");
    await session.tap("BACK");

    const keys = written.map((f) => (readRequest(f).gui_send_input_event_request as { key: number }).key);
    expect(keys).toEqual([InputKey.UP, InputKey.DOWN, InputKey.BACK]);
    expect(new Set(keys).size).toBe(3);
  });
});

describe("F.3 RpcSession input ownership", () => {
  it("sends send_input: true with no first_frame, to keep the real screen live", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    await session.takeInputOwnership();
    expect(written.length).toBe(1);
    const req = readRequest(written[0]);
    expect(req.gui_start_virtual_display_request).toEqual({ send_input: true });
  });

  it("releases ownership with a bare stop request", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    await session.releaseInputOwnership();
    expect(written.length).toBe(1);
    const req = readRequest(written[0]);
    expect(req.gui_stop_virtual_display_request).toEqual({});
  });
});

describe("F.3 RpcSession.storageRead", () => {
  it("concatenates the streamed file chunks into one buffer", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.storageRead("/ext/nfc/card.nfc");
    await vi.waitFor(() => expect(written.length).toBe(1));
    const req = readRequest(written[0]);
    expect(req.storage_read_request).toEqual({ path: "/ext/nfc/card.nfc" });
    const id = req.command_id;

    // Two chunks; JSON cannot carry raw bytes, so the fake codec passes arrays
    // that the reader turns back into a Uint8Array - the assembly is what matters.
    session.feed(wire({ command_id: id, has_next: true, storage_read_response: { file: { data: [70, 105] } } }));
    session.feed(wire({ command_id: id, has_next: false, storage_read_response: { file: { data: [108, 101] } } }));

    expect(Array.from(await call)).toEqual([70, 105, 108, 101]); // "File"
  });
});
