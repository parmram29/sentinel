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
import { RpcSession, type PbCodec, type PbMain } from "../rpc.js";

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
  it("collects file names across a streamed listing", async () => {
    const written: Uint8Array[] = [];
    const session = new RpcSession(jsonCodec, async (f) => {
      written.push(f);
    });

    const call = session.storageList("/ext");
    await vi.waitFor(() => expect(written.length).toBe(1));
    const req = readRequest(written[0]);
    expect(req.storage_list_request).toEqual({ path: "/ext" });
    const id = req.command_id;

    session.feed(wire({ command_id: id, has_next: true, storage_list_response: { file: [{ name: "nfc" }, { name: "subghz" }] } }));
    session.feed(wire({ command_id: id, has_next: false, storage_list_response: { file: [{ name: "update" }] } }));

    expect(await call).toEqual(["nfc", "subghz", "update"]);
  });
});
