/**
 * ===========================================================================
 *  FLIPPER F.4  PROTO LOADER - build a codec from the operator's .proto set
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    The browser-only glue that turns the operator's Momentum .proto files into
 *    a PbCodec the RPC session (F.3) can use. It loads protobufjs and resolves
 *    PB.Main from flipper.proto. It is the ONE place protobufjs enters the app,
 *    and it enters lazily - the library is a dynamic import (its own chunk) that
 *    is only fetched when the operator opens a device and a proto set is present.
 *
 *  WHY BUNDLED, NOT A CDN (this is a reversal, on purpose)
 *    The first cut loaded protobufjs from a CDN to keep the main bundle lean.
 *    But this is a security tool with a strict Content-Security-Policy, and a
 *    CSP that refuses third-party scripts is doing its job - so the CDN load
 *    was blocked and the decoded tier never came up ("could not load protobufjs
 *    from the CDN" in the device log). Bundling it and code-splitting via a
 *    dynamic import gives the same lean first paint without asking the CSP to
 *    trust a CDN, which it should not. The .proto files are still fetched
 *    same-origin from /flipper-proto/.
 *
 *  WHY IT CAN FAIL, AND SAYS SO
 *    The .proto set is the operator's firmware version and is not committed
 *    (RESUME(flipper-proto-version)). So buildCodec throws a plain, specific
 *    error when the set is absent - a missing check must look missing, so the
 *    panel can stay in the raw-monitor state rather than pretend it can decode.
 *
 *  EDIT THIS FILE WHEN
 *    - the proto path or firmware layout changes.
 */
import type { Root, Type } from "protobufjs";
import type { PbCodec, PbMain } from "./rpc";

/** Where the app serves the operator's proto set from (put files in public/). */
export const PROTO_BASE = "/flipper-proto";

/** protobufjs is CommonJS; the namespace is the module's default under interop. */
type ProtobufLib = { Root: new () => Root };
let libPromise: Promise<ProtobufLib> | null = null;

/** Load protobufjs as a lazy chunk. Cached, so the import happens at most once. */
function loadProtobuf(): Promise<ProtobufLib> {
  if (!libPromise) {
    libPromise = import("protobufjs").then(
      (m) => ((m as { default?: ProtobufLib }).default ?? (m as unknown as ProtobufLib)),
    );
  }
  return libPromise;
}

/** True when a proto set appears to be served (a cheap HEAD, no parse). */
export async function protoSetPresent(base = PROTO_BASE): Promise<boolean> {
  try {
    const res = await fetch(`${base}/flipper.proto`, { method: "HEAD" });
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Build a PbCodec from the served proto set. Throws a specific error when the
 * set is absent so the caller can stay honest about what it cannot do.
 */
export async function buildCodec(base = PROTO_BASE): Promise<PbCodec> {
  const protobuf = await loadProtobuf();
  const root = new protobuf.Root();
  // protobufjs resolves a proto's imports relative to this; keep them all flat
  // under the base so a firmware with split .proto files still resolves.
  root.resolvePath = (_origin: string, target: string) =>
    `${base}/${target.split("/").pop()}`;

  let loaded: Root;
  try {
    loaded = await root.load(`${base}/flipper.proto`, { keepCase: true });
  } catch (e) {
    throw new Error(
      `No Flipper .proto set at ${base}/ - add your firmware's Momentum protos to decode${
        e instanceof Error ? ` (${e.message})` : ""
      }`,
    );
  }

  // flipper.proto is `package PB; message Main`, so the qualified name is
  // PB.Main - not PB_Main, which is the C symbol nanopb generates.
  const Main: Type = loaded.lookupType("PB.Main");

  return {
    encode(message: Record<string, unknown>): Uint8Array {
      const bad = Main.verify(message);
      if (bad) throw new Error(`invalid PB.Main: ${bad}`);
      return Main.encode(Main.create(message)).finish();
    },
    decode(bytes: Uint8Array): PbMain {
      const decoded = Main.decode(bytes);
      return Main.toObject(decoded, { longs: String, defaults: true }) as PbMain;
    },
  };
}
