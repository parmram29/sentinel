/**
 * ===========================================================================
 *  FLIPPER F.6  CAPTURES - read a Flipper file as what it actually is
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    A Flipper's saved files are plain-text key/value records: an .nfc holds a
 *    card's UID and type, a .sub a Sub-GHz frequency and protocol, an .ir a
 *    remote's codes. This recognises the format, pulls the fields worth showing,
 *    and builds the text handed to the audit - so the model is told it is looking
 *    at an NFC clone or a replayable RF capture, not just a blob. Pure logic,
 *    unit tested.
 *
 *  WHY THE AUDIT GETS A PREAMBLE, NOT THE RAW FILE
 *    The auditor's instinct on a bare key/value dump is "this is config". Naming
 *    the artifact and asking the security question (cloneable? replayable? a
 *    static identifier?) is the difference between a shrug and a useful finding.
 *
 *  EDIT THIS FILE WHEN
 *    - a new Flipper file type should be recognised, or a type's key fields change.
 */
export interface CaptureField {
  label: string;
  value: string;
}

export interface CaptureInfo {
  /** Human name for the artifact, e.g. "NFC card". */
  kind: string;
  /** The fields worth surfacing, in display order. */
  fields: CaptureField[];
}

/** File extension to a human artifact name. Anything else is not a known capture. */
const KIND_BY_EXT: Record<string, string> = {
  nfc: "NFC card",
  sub: "Sub-GHz signal",
  ir: "infrared remote",
  rfid: "125 kHz RFID tag",
  ibtn: "iButton",
  txt: "BadUSB / text script",
};

/** The key fields to surface per type, in the order they should read. */
const FIELDS_BY_EXT: Record<string, string[]> = {
  nfc: ["Device type", "UID", "ATQA", "SAK"],
  sub: ["Frequency", "Preset", "Protocol", "Bit", "Key"],
  ir: ["name", "type", "protocol", "address", "command"],
  rfid: ["Key type", "Data"],
  ibtn: ["Key type", "Data"],
  txt: ["Filetype"],
};

function extensionOf(filename: string): string {
  const dot = filename.lastIndexOf(".");
  return dot >= 0 ? filename.slice(dot + 1).toLowerCase() : "";
}

/**
 * The device app that opens a capture for emulation/replay, keyed by extension.
 * These are the firmware's registered app ids; they can drift between firmware
 * builds, so a start that the device refuses is reported, not hidden. null means
 * there is no app to open this kind of file with.
 */
const APP_BY_EXT: Record<string, string> = {
  nfc: "NFC",
  sub: "Sub-GHz",
  ir: "Infrared",
  rfid: "125 kHz RFID",
  ibtn: "iButton",
  txt: "Bad USB",
};

/** Which device app emulates this file, or null when none applies. */
export function appForFile(filename: string): string | null {
  return APP_BY_EXT[extensionOf(filename)] ?? null;
}

/** First occurrence of each "Key: value" line, trimmed. Later dupes are ignored. */
function parseKeyValues(text: string): Map<string, string> {
  const kv = new Map<string, string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    if (!kv.has(key)) kv.set(key, value);
  }
  return kv;
}

/**
 * Recognise a Flipper capture and pull its key fields, or null when the file is
 * not a known type (the panel then just shows the text).
 */
export function summarizeCapture(filename: string, text: string): CaptureInfo | null {
  const ext = extensionOf(filename);
  const kind = KIND_BY_EXT[ext];
  if (!kind) return null;

  const kv = parseKeyValues(text);
  const fields = (FIELDS_BY_EXT[ext] ?? [])
    .filter((k) => kv.has(k))
    .map((k) => ({ label: k, value: kv.get(k) as string }));

  return { kind, fields };
}

/**
 * Build the text sent to the audit: name the artifact, ask the security
 * question, then include the raw file. For an unknown type it still frames it
 * as a Flipper file so the model has the right context.
 */
export function auditText(filename: string, text: string): string {
  const info = summarizeCapture(filename, text);
  const head = info
    ? `This is a Flipper Zero ${info.kind} capture, from the file "${filename}".`
    : `This is a file taken from a Flipper Zero device: "${filename}".`;

  return [
    head,
    "Assess it for security relevance: say what it is, whether it can be cloned" +
      " or replayed, whether it carries a static identifier or secret, and what" +
      " risk that represents. Then reference the raw contents below.",
    "",
    "----- FILE CONTENTS -----",
    text,
  ].join("\n");
}
