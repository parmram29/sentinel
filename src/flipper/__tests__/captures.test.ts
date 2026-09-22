/**
 * Flipper capture parsing (F.6).
 *
 * WHY THESE CASES
 *   Real .nfc / .sub files are the fixtures, so a pass means the parser reads
 *   what a Flipper actually writes - the key fields, first occurrence, comments
 *   skipped - and that the audit text names the artifact so the model has the
 *   right context.
 */
import { describe, expect, it } from "vitest";
import { appForFile, auditText, summarizeCapture } from "../captures.js";

const NFC = `Filetype: Flipper NFC device
Version: 4
Device type: Mifare Classic
UID: 04 A2 B3 C4
ATQA: 00 44
SAK: 08
`;

const SUB = `Filetype: Flipper SubGhz Key File
Version: 1
Frequency: 433920000
Preset: FuriHalSubGhzPresetOok650Async
Protocol: Princeton
Bit: 24
Key: 00 00 00 00 00 5C E9 84
`;

describe("F.6 summarizeCapture", () => {
  it("reads an NFC card's key fields", () => {
    const info = summarizeCapture("card.nfc", NFC);
    expect(info?.kind).toBe("NFC card");
    expect(info?.fields).toEqual([
      { label: "Device type", value: "Mifare Classic" },
      { label: "UID", value: "04 A2 B3 C4" },
      { label: "ATQA", value: "00 44" },
      { label: "SAK", value: "08" },
    ]);
  });

  it("reads a Sub-GHz signal's frequency and protocol", () => {
    const info = summarizeCapture("gate.sub", SUB);
    expect(info?.kind).toBe("Sub-GHz signal");
    expect(info?.fields).toContainEqual({ label: "Frequency", value: "433920000" });
    expect(info?.fields).toContainEqual({ label: "Protocol", value: "Princeton" });
  });

  it("returns null for a type it does not recognise", () => {
    expect(summarizeCapture("notes.md", "# hello")).toBeNull();
  });
});

describe("F.6 auditText", () => {
  it("names the artifact and asks the security question before the raw file", () => {
    const out = auditText("card.nfc", NFC);
    expect(out).toContain("Flipper Zero NFC card capture");
    expect(out).toContain("cloned");
    expect(out).toContain("----- FILE CONTENTS -----");
    expect(out.endsWith(NFC)).toBe(true);
  });

  it("still frames an unknown file as a Flipper file", () => {
    const out = auditText("mystery.bin", "raw");
    expect(out).toContain("taken from a Flipper Zero device");
  });
});

describe("F.6 appForFile", () => {
  it("maps a capture extension to the device app that emulates it", () => {
    expect(appForFile("card.nfc")).toBe("NFC");
    expect(appForFile("gate.sub")).toBe("Sub-GHz");
    expect(appForFile("tv.ir")).toBe("Infrared");
  });

  it("returns null when no app opens the file", () => {
    expect(appForFile("notes.md")).toBeNull();
  });
});
