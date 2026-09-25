
export interface CaptureField {
  label: string;
  value: string;
}

export interface CaptureInfo {
  
  kind: string;
  
  fields: CaptureField[];
}


const KIND_BY_EXT: Record<string, string> = {
  nfc: "NFC card",
  sub: "Sub-GHz signal",
  ir: "infrared remote",
  rfid: "125 kHz RFID tag",
  ibtn: "iButton",
  txt: "BadUSB / text script",
};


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


const APP_BY_EXT: Record<string, string> = {
  nfc: "NFC",
  sub: "Sub-GHz",
  ir: "Infrared",
  rfid: "125 kHz RFID",
  ibtn: "iButton",
  txt: "Bad USB",
};


export function appForFile(filename: string): string | null {
  return APP_BY_EXT[extensionOf(filename)] ?? null;
}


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
