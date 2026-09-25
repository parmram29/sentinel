


export const MAX_FRAME_BYTES = 1024 * 1024;


interface Varint {
  value: number;
  
  length: number;
}


export function readVarint(buf: Uint8Array): Varint | null {
  let value = 0;
  let shift = 0;
  for (let i = 0; i < buf.length; i++) {
    const byte = buf[i];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: value >>> 0, length: i + 1 };
    shift += 7;
    
    
    if (shift > 35) throw new Error("varint too long to be a frame length");
  }
  return null; 
}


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


export class FrameReader {
  private buffer = new Uint8Array(0);

  
  push(chunk: Uint8Array): Uint8Array[] {
    this.buffer = concat(this.buffer, chunk);
    const frames: Uint8Array[] = [];

    for (;;) {
      const header = readVarint(this.buffer);
      if (!header) break; 

      if (header.value > MAX_FRAME_BYTES)
        throw new Error(
          `frame length ${header.value} exceeds MAX_FRAME_BYTES (${MAX_FRAME_BYTES})`,
        );

      const total = header.length + header.value;
      if (this.buffer.length < total) break; 

      frames.push(this.buffer.slice(header.length, total));
      this.buffer = this.buffer.slice(total);
    }

    return frames;
  }

  
  get pending(): number {
    return this.buffer.length;
  }

  
  reset(): void {
    this.buffer = new Uint8Array(0);
  }
}


export const RESYNC_WINDOW = 4096;


export class SyncingFrameReader {
  private buffer = new Uint8Array(0);
  private synced = false;

  constructor(private readonly validate: (frame: Uint8Array) => boolean) {}

  
  get isSynced(): boolean {
    return this.synced;
  }

  push(chunk: Uint8Array): Uint8Array[] {
    this.buffer = concat(this.buffer, chunk);
    const out: Uint8Array[] = [];
    for (;;) {
      const frame = this.synced ? this.takeTrusted() : this.hunt();
      if (frame === null) break;
      out.push(frame);
    }
    return out;
  }

  
  private takeTrusted(): Uint8Array | null {
    let header: Varint | null;
    try {
      header = readVarint(this.buffer);
    } catch {
      
      
      
      
      this.synced = false;
      return this.hunt();
    }
    if (!header) return null;

    if (header.value > MAX_FRAME_BYTES) {
      
      
      this.synced = false;
      return this.hunt();
    }

    const total = header.length + header.value;
    if (this.buffer.length < total) return null; 

    const frame = this.buffer.slice(header.length, total);
    if (this.validate(frame)) {
      this.buffer = this.buffer.slice(total);
      return frame;
    }

    
    this.synced = false;
    return this.hunt();
  }

  
  private hunt(): Uint8Array | null {
    const buf = this.buffer;
    for (let start = 0; start < buf.length; start++) {
      let header: Varint | null;
      try {
        header = readVarint(buf.subarray(start));
      } catch {
        
        
        
        continue;
      }
      if (!header) break; 
      if (header.value === 0 || header.value > MAX_FRAME_BYTES) continue;

      const total = start + header.length + header.value;
      if (total > buf.length) continue; 

      const candidate = buf.slice(start + header.length, total);
      if (this.validate(candidate)) {
        this.buffer = buf.slice(total); 
        this.synced = true;
        return candidate;
      }
    }

    
    
    if (buf.length > RESYNC_WINDOW) this.buffer = buf.slice(buf.length - RESYNC_WINDOW);
    return null;
  }

  
  reset(): void {
    this.buffer = new Uint8Array(0);
    this.synced = false;
  }
}
