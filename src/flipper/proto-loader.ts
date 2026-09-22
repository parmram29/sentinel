/**
 * ===========================================================================
 *  FLIPPER F.4  CODEC - a bundled, eval-free protobuf codec
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    Builds the PbCodec the RPC session (F.3) uses, from a PRECOMPILED static
 *    module (flipper-proto.js) generated once from the Flipper schema. It is a
 *    lazy dynamic import, so the schema is its own chunk fetched only when the
 *    Device tab connects.
 *
 *  WHY PRECOMPILED, NOT PARSED AT RUNTIME (this is the CSP story, in full)
 *    First cut loaded protobufjs from a CDN - the CSP blocked the script. Second
 *    cut bundled protobufjs and parsed the operator's .proto at runtime - but
 *    protobufjs builds its encode/decode with new Function(), and a strict CSP
 *    forbids 'unsafe-eval' (rightly, for a security tool), so every encode threw
 *    "Evaluating a string as JavaScript violates ...". protobufjs 8 has no
 *    runtime switch for that.
 *
 *    The fix that actually holds: generate a STATIC module at build time with
 *    `npm run proto:gen`. Its encode/decode are plain functions over
 *    protobufjs/minimal's Reader/Writer - no code generation, no eval - so it
 *    runs under a CSP with neither 'unsafe-eval' nor a CDN allowance. The .proto
 *    sources live in src/flipper/proto/ and the generated module is committed
 *    beside them; nothing is fetched or parsed at runtime.
 *
 *  RESUME(flipper-proto-version) BLOCKED
 *    The vendored schema is the PUBLIC flipperdevices/flipperzero-protobuf set.
 *    The fields this app uses (system.info, storage, gui screen stream, app
 *    start) have been stable for a long time, so it decodes real devices today.
 *    If an operator's Momentum build adds or renumbers a field this app reads,
 *    drop that build's .proto into src/flipper/proto/ and re-run proto:gen.
 *
 *  EDIT THIS FILE WHEN
 *    - the codec's options change (longs, defaults), or the message the app
 *      speaks moves to a different root type than PB.Main.
 */
import type { PbCodec, PbMain } from "./rpc";

/**
 * Build the codec from the bundled static schema. Async and dynamic-imported so
 * the schema is a lazy chunk, not weight on first paint; it does no IO and never
 * evaluates a string, so under a strict CSP it simply works.
 */
export async function buildCodec(): Promise<PbCodec> {
  const { PB } = await import("./flipper-proto.js");
  const Main = PB.Main;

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
    validate(bytes: Uint8Array): boolean {
      // Decode WITHOUT defaults, so only fields actually present on the wire
      // appear. A real Flipper frame sets at least one (command_id on an ack, a
      // response or gui_screen_frame on the rest); a slice of the ASCII CLI
      // banner that happens to decode sets none, so an empty object means "not a
      // real frame - keep hunting" rather than a false sync.
      try {
        const obj = Main.toObject(Main.decode(bytes));
        return Object.keys(obj).length > 0;
      } catch {
        return false;
      }
    },
  };
}
