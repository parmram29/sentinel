/**
 * ===========================================================================
 *  FLIPPER F.4  PROTO LOADER - build a codec from the operator's .proto set
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    The browser-only glue that turns the operator's Momentum .proto files into
 *    a PbCodec the RPC session (F.3) can use. It loads protobufjs at runtime and
 *    resolves PB.Main from flipper.proto. It is the ONE place protobufjs enters
 *    the app, and it enters lazily - nothing is fetched until the operator opens
 *    a device and a proto set is actually present.
 *
 *  WHY RUNTIME, NOT A BUNDLED DEPENDENCY
 *    protobufjs is ~150 KB and only the device path needs it, so bundling it
 *    would tax every page load for a feature almost no visitor uses. Loading it
 *    from a CDN on demand keeps the main bundle lean, and matches how the V0.5
 *    spike ran (scripts/flipper-spike.html). The framing and correlation logic
 *    that has real bugs to get wrong is tested without it (F.1, F.3); this file
 *    is the thin, honest edge that only runs with hardware and a proto set.
 *
 *  WHY IT CAN FAIL, AND SAYS SO
 *    The .proto set is the operator's firmware version and is not committed
 *    (RESUME(flipper-proto-version)). So buildCodec throws a plain, specific
 *    error when the set is absent - a missing check must look missing, so the
 *    panel can stay in the raw-monitor state rather than pretend it can decode.
 *
 *  EDIT THIS FILE WHEN
 *    - the proto path or firmware layout changes, or protobufjs is pinned to a
 *      bundled version after all.
 */
import type { PbCodec, PbMain } from "./rpc";

/** Where the app serves the operator's proto set from (put files in public/). */
export const PROTO_BASE = "/flipper-proto";
const PROTOBUF_CDN = "https://cdn.jsdelivr.net/npm/protobufjs@7.4.0/dist/protobuf.min.js";

/**
 * Minimal typing for the slice of protobufjs this file touches. The library
 * ships full types, but it is loaded from a CDN at runtime, not imported, so
 * there is no package to get them from.
 */
interface ProtobufRoot {
  resolvePath: (origin: string, target: string) => string;
  load(path: string, options: { keepCase: boolean }): Promise<ProtobufRoot>;
  lookupType(name: string): ProtobufType;
}
interface ProtobufType {
  verify(message: Record<string, unknown>): string | null;
  create(message: Record<string, unknown>): unknown;
  encode(message: unknown): { finish(): Uint8Array };
  decode(bytes: Uint8Array): unknown;
  toObject(message: unknown, options?: Record<string, unknown>): Record<string, unknown>;
}
interface ProtobufLib {
  Root: new () => ProtobufRoot;
}

declare global {
  interface Window {
    protobuf?: ProtobufLib;
  }
}

let loading: Promise<ProtobufLib> | null = null;

/** Inject protobufjs once and resolve the global it defines. Idempotent. */
export function loadProtobuf(): Promise<ProtobufLib> {
  if (typeof window !== "undefined" && window.protobuf)
    return Promise.resolve(window.protobuf);
  if (loading) return loading;

  loading = new Promise<ProtobufLib>((resolve, reject) => {
    const script = document.createElement("script");
    script.src = PROTOBUF_CDN;
    script.async = true;
    script.onload = () => {
      if (window.protobuf) resolve(window.protobuf);
      else reject(new Error("protobufjs loaded but defined no global"));
    };
    script.onerror = () => {
      loading = null; // let a later attempt retry
      reject(new Error("could not load protobufjs from the CDN"));
    };
    document.head.appendChild(script);
  });
  return loading;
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
  root.resolvePath = (_origin, target) => `${base}/${target.split("/").pop()}`;

  let loaded: ProtobufRoot;
  try {
    loaded = await root.load(`${base}/flipper.proto`, { keepCase: true });
  } catch (e) {
    throw new Error(
      `No Flipper .proto set at ${base}/ - add your firmware's Momentum protos to decode ${
        e instanceof Error ? `(${e.message})` : ""
      }`,
    );
  }

  // flipper.proto is `package PB; message Main`, so the qualified name is
  // PB.Main - not PB_Main, which is the C symbol nanopb generates.
  const Main = loaded.lookupType("PB.Main");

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
