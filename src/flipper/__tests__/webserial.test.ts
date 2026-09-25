/**
 * Flipper Web Serial transport (F.2).
 *
 * WHY THIS CASE
 *   A device unplugging (or the OS dropping the port) ends the read loop
 *   the same way an error does - but unlike an explicit disconnect(), the
 *   browser's SerialPort.close() was never called on that path, so the OS
 *   kept the handle open. The next connect() picked the same device in the
 *   chooser and failed with "port is already open", even though the app
 *   thought it was disconnected. This proves teardown() runs on every path
 *   that ends the loop, not only the explicit one.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { FlipperUsb } from "../webserial.js";

function makeFakePort() {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const readable = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
  });
  const writable = new WritableStream<Uint8Array>({ write() {} });
  const closeFn = vi.fn(async () => {});

  const port = {
    open: vi.fn(async () => {}),
    close: closeFn,
    readable,
    writable,
  };

  return { port, closeFn, dropUnexpectedly: () => controller.error(new Error("device unplugged")) };
}

describe("F.2 FlipperUsb", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("releases the port when the device drops without an explicit disconnect", async () => {
    const { port, closeFn, dropUnexpectedly } = makeFakePort();
    vi.stubGlobal("window", { isSecureContext: true });
    vi.stubGlobal("navigator", { serial: { requestPort: async () => port } });

    let closedFired = false;
    const usb = new FlipperUsb({ onClosed: () => (closedFired = true) });

    await usb.connect();
    expect(usb.connected).toBe(true);
    expect(closeFn).not.toHaveBeenCalled();

    dropUnexpectedly();
    await vi.waitFor(() => expect(closedFired).toBe(true));

    // The bug this guards against: without teardown() on this path, close()
    // is never called, so the OS-level port handle stays open and the next
    // connect() to the same device fails with "port is already open".
    expect(closeFn).toHaveBeenCalledTimes(1);
    expect(usb.connected).toBe(false);
  });

  it("still releases the port on an explicit disconnect", async () => {
    const { port, closeFn } = makeFakePort();
    vi.stubGlobal("window", { isSecureContext: true });
    vi.stubGlobal("navigator", { serial: { requestPort: async () => port } });

    const usb = new FlipperUsb();
    await usb.connect();
    await usb.disconnect();

    expect(closeFn).toHaveBeenCalled();
    expect(usb.connected).toBe(false);
  });
});
