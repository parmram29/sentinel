
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";


export type ProbeStatus = "ok" | "absent" | "denied" | "failed";

export interface ProbeResult<T> {
  status: ProbeStatus;
  
  value?: T;
  
  note?: string;
}


const PROBES = {
  packages: ["dpkg-query", "-W", "-f=${Package}\\t${Version}\\n"],
  pip: ["pip3", "list", "--format=json"],
  npmGlobal: ["npm", "ls", "-g", "--depth=0", "--json"],
  sockets: ["ss", "-tulpn"],
  firewall: ["ufw", "status"],
} as const;


const FILES = {
  osRelease: "/etc/os-release",
  sshdConfig: "/etc/ssh/sshd_config",
  passwd: "/etc/passwd",
} as const;


export function everyPostureProbe(): string[] {
  return [
    ...Object.values(PROBES).map((argv) => argv.join(" ")),
    ...Object.values(FILES).map((f) => `read ${f}`),
    "stat /etc/shadow",
    "stat .env",
    "stat ~/.ssh/id_*",
  ];
}


const PROBE_TIMEOUT_MS = 20_000;


function run(argv: readonly string[]): Promise<ProbeResult<string>> {
  return new Promise((resolve) => {
    execFile(
      argv[0],
      argv.slice(1) as string[],
      {
        timeout: PROBE_TIMEOUT_MS,
        maxBuffer: 1024 * 1024 * 8,
        shell: false,
        env: { PATH: process.env.PATH ?? "" },
      },
      (err: any, stdout, stderr) => {
        if (!err) return resolve({ status: "ok", value: stdout });

        if (err.code === "ENOENT")
          return resolve({
            status: "absent",
            note: `${argv[0]} is not installed on this machine.`,
          });

        
        
        const said = `${stderr ?? ""}${err.message ?? ""}`;
        if (/permission denied|must be root|operation not permitted|are you root/i.test(said))
          return resolve({
            status: "denied",
            note: `${argv[0]} needs root to answer, and the server does not run as root.`,
          });

        
        
        if (stdout && stdout.trim().length > 0)
          return resolve({ status: "ok", value: stdout });

        resolve({
          status: "failed",
          note: `${argv[0]} exited without an answer: ${String(said).split("\n")[0].slice(0, 160)}`,
        });
      },
    );
  });
}

function readFile(file: string): ProbeResult<string> {
  try {
    return { status: "ok", value: fs.readFileSync(file, "utf8") };
  } catch (err: any) {
    if (err?.code === "ENOENT")
      return { status: "absent", note: `${file} does not exist on this machine.` };
    if (err?.code === "EACCES")
      return { status: "denied", note: `${file} is not readable by this user.` };
    return { status: "failed", note: `${file}: ${err?.message ?? err}` };
  }
}





export interface HostIdentity {
  
  id: string;
  versionId: string;
  prettyName: string;
  kernel: string;
  arch: string;
  
  container: boolean;
}

function parseOsRelease(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const m = line.match(/^([A-Z_]+)=(.*)$/);
    if (m) out[m[1]] = m[2].trim().replace(/^"|"$/g, "");
  }
  return out;
}

export function hostIdentity(): HostIdentity {
  const release = readFile(FILES.osRelease);
  const fields = release.status === "ok" ? parseOsRelease(release.value!) : {};

  
  
  
  let container = fs.existsSync("/.dockerenv");
  if (!container) {
    try {
      container = /docker|containerd|kubepods|libpod/.test(
        fs.readFileSync("/proc/1/cgroup", "utf8"),
      );
    } catch {
      
    }
  }

  return {
    id: (fields.ID ?? "unknown").toLowerCase(),
    versionId: fields.VERSION_ID ?? "",
    prettyName: fields.PRETTY_NAME ?? `${os.type()} ${os.release()}`,
    kernel: os.release(),
    arch: os.arch(),
    container,
  };
}





export interface Listener {
  protocol: string;
  
  address: string;
  port: number;
  
  process: string | null;
  
  external: boolean;
}


function isWildcard(addr: string): boolean {
  return addr === "0.0.0.0" || addr === "*" || addr === "::" || addr === "[::]";
}

export function parseSockets(text: string): Listener[] {
  const out: Listener[] = [];

  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || /^Netid/i.test(trimmed)) continue;

    const cols = trimmed.split(/\s+/);
    
    
    if (!/^(tcp|udp)$/i.test(cols[0])) continue;
    if (!/LISTEN|UNCONN/i.test(cols[1])) continue;

    const local = cols[4] ?? "";
    
    const cut = local.lastIndexOf(":");
    if (cut === -1) continue;

    const address = local.slice(0, cut);
    const port = Number(local.slice(cut + 1));
    if (!Number.isInteger(port)) continue;

    const users = trimmed.match(/users:\(\("([^"]+)"/);

    out.push({
      protocol: cols[0].toLowerCase(),
      address,
      port,
      process: users?.[1] ?? null,
      external: isWildcard(address) || !/^(127\.|\[?::1\]?$)/.test(address),
    });
  }

  return out;
}





export interface FileMode {
  path: string;
  
  mode: string;
  
  groupOrOtherReadable: boolean;
  ownedByThisUser: boolean;
}

function statMode(file: string): FileMode | null {
  try {
    const s = fs.statSync(file);
    const mode = (s.mode & 0o777).toString(8).padStart(4, "0");
    return {
      path: file,
      mode,
      groupOrOtherReadable: (s.mode & 0o077) !== 0,
      ownedByThisUser: s.uid === (process.getuid?.() ?? -1),
    };
  } catch {
    return null;
  }
}


function sensitiveFiles(): string[] {
  const home = os.homedir();
  const files = [
    "/etc/shadow",
    "/etc/sudoers",
    path.join(process.cwd(), ".env"),
  ];

  
  
  try {
    const sshDir = path.join(home, ".ssh");
    for (const name of fs.readdirSync(sshDir)) {
      if (name.endsWith(".pub") || name === "known_hosts" || name === "config") continue;
      if (/^(id_|.*\.pem$)/.test(name)) files.push(path.join(sshDir, name));
    }
  } catch {
    
  }

  return files;
}





export interface HostFacts {
  identity: HostIdentity;
  sshdConfig: ProbeResult<string>;
  passwd: ProbeResult<string>;
  sockets: ProbeResult<Listener[]>;
  firewall: ProbeResult<string>;
  packages: ProbeResult<string>;
  pip: ProbeResult<string>;
  npmGlobal: ProbeResult<string>;
  fileModes: FileMode[];
  
  unreadableFiles: string[];
}

export async function gatherHostFacts(): Promise<HostFacts> {
  
  
  
  const sockets = await run(PROBES.sockets);
  const firewall = await run(PROBES.firewall);
  const packages = await run(PROBES.packages);
  const pip = await run(PROBES.pip);
  const npmGlobal = await run(PROBES.npmGlobal);

  const fileModes: FileMode[] = [];
  const unreadableFiles: string[] = [];
  for (const file of sensitiveFiles()) {
    const mode = statMode(file);
    if (mode) fileModes.push(mode);
    else unreadableFiles.push(file);
  }

  return {
    identity: hostIdentity(),
    sshdConfig: readFile(FILES.sshdConfig),
    passwd: readFile(FILES.passwd),
    sockets:
      sockets.status === "ok"
        ? { status: "ok", value: parseSockets(sockets.value!) }
        : { status: sockets.status, note: sockets.note },
    firewall,
    packages,
    pip,
    npmGlobal,
    fileModes,
    unreadableFiles,
  };
}
