/**
 * ===========================================================================
 *  3.15  HOST FACTS - reading this machine, and nothing else
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    Sentinel audits source code and, since 3.14, scans other hosts. Neither
 *    of those looks at the machine it is running on, which on a Kali laptop
 *    is the machine most worth looking at: it holds the provider key, the
 *    database password, and whatever ports the last afternoon of experiments
 *    left listening.
 *
 *    This module gathers facts. It makes no judgements at all - that is
 *    posture.ts - because the two failure modes are different and mixing them
 *    hides both. A probe that could not run is a gap in the evidence; a check
 *    that found nothing is a clean result. Conflating them produces a report
 *    that looks green because it was blindfolded.
 *
 *  ===========================================================================
 *  THE SAFETY MODEL: THERE IS NO INPUT
 *  ===========================================================================
 *    3.14 removed caller-supplied flags and kept one substitution, the scan
 *    target. This removes even that. Every probe below is a fixed argument
 *    vector or a fixed absolute path, decided at authoring time. The route
 *    that calls this accepts no parameters, so there is no string anywhere in
 *    this feature that a request can influence.
 *
 *    That is a property worth more than any amount of validation: the set of
 *    commands this feature can run is printed in full by
 *    everyPostureProbe(), and a reader can check it against this file.
 *
 *  EVERYTHING IS READ-ONLY
 *    No probe writes, installs, enables, or changes a setting. The worst a
 *    bug here can do is read a file the operator can already read - this runs
 *    as the server's own user and gains nothing it did not already have.
 *
 *  UNKNOWN IS A RESULT, AND IT IS NOT A PASS
 *    ufw needs root to answer. pip may not be installed. In a container half
 *    of this is meaningless. Each probe therefore reports absent, denied or
 *    failed as a distinct state, and the report shows them - because a
 *    security tool that silently skips a check it could not run is telling
 *    you the machine is fine when it has no idea.
 *
 *  EDIT THIS FILE WHEN
 *    - a probe is added (add it here AND to everyPostureProbe's output)
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** Why a probe produced no data. Never collapsed into "no findings". */
export type ProbeStatus = "ok" | "absent" | "denied" | "failed";

export interface ProbeResult<T> {
  status: ProbeStatus;
  /** Present only when status is "ok". */
  value?: T;
  /** One sentence naming what stopped it, for the report. */
  note?: string;
}

/**
 * Every command this feature can run, in full.
 *
 * Fixed vectors, so this list IS the set - not an example of it. The same
 * promise everyPermittedCommand() makes for scanners in 3.14.
 */
const PROBES = {
  packages: ["dpkg-query", "-W", "-f=${Package}\\t${Version}\\n"],
  pip: ["pip3", "list", "--format=json"],
  npmGlobal: ["npm", "ls", "-g", "--depth=0", "--json"],
  sockets: ["ss", "-tulpn"],
  firewall: ["ufw", "status"],
} as const;

/** Files read whole. Absolute, fixed, and all of them world-readable by design. */
const FILES = {
  osRelease: "/etc/os-release",
  sshdConfig: "/etc/ssh/sshd_config",
  passwd: "/etc/passwd",
} as const;

/** For the operator, and for the report. Nothing here is assembled at runtime. */
export function everyPostureProbe(): string[] {
  return [
    ...Object.values(PROBES).map((argv) => argv.join(" ")),
    ...Object.values(FILES).map((f) => `read ${f}`),
    "stat /etc/shadow",
    "stat .env",
    "stat ~/.ssh/id_*",
  ];
}

/** Kill anything that has not answered by now. A probe is not a workload. */
const PROBE_TIMEOUT_MS = 20_000;

/**
 * Run one fixed vector.
 *
 * execFile with an array and shell:false, exactly as 3.6 and 3.14 require.
 * The environment is stripped to PATH: a probe has no business reading
 * DATABASE_URL, and a tool that dumps its environment on a crash should find
 * nothing worth having.
 */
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

        // ufw and some ss fields need root. That is a gap in the evidence,
        // not a failure of the machine, and it is reported as one.
        const said = `${stderr ?? ""}${err.message ?? ""}`;
        if (/permission denied|must be root|operation not permitted|are you root/i.test(said))
          return resolve({
            status: "denied",
            note: `${argv[0]} needs root to answer, and the server does not run as root.`,
          });

        // A non-zero exit with usable output still carries information: ufw
        // prints its status and exits 1 when inactive.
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

// ---------------------------------------------------------------------------
// WHAT THIS MACHINE IS
// ---------------------------------------------------------------------------

export interface HostIdentity {
  /** os-release ID: debian, ubuntu, kali, arch, and so on. */
  id: string;
  versionId: string;
  prettyName: string;
  kernel: string;
  arch: string;
  /**
   * Running inside a container.
   *
   * WORTH DETECTING BECAUSE MOST OF THIS REPORT IS THEN MEANINGLESS. A
   * container's sshd config, firewall and listening sockets belong to an
   * image, not to a machine anybody administers, and reporting on them as
   * though they were the host's would send somebody to fix the wrong thing.
   */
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

  // /.dockerenv is Docker's own marker; the cgroup line catches podman and
  // most of the rest. Neither is authoritative, and together they are right
  // often enough to caveat a report with.
  let container = fs.existsSync("/.dockerenv");
  if (!container) {
    try {
      container = /docker|containerd|kubepods|libpod/.test(
        fs.readFileSync("/proc/1/cgroup", "utf8"),
      );
    } catch {
      // Not Linux, or a kernel without it. Absence proves nothing either way.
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

// ---------------------------------------------------------------------------
// LISTENING SOCKETS
// ---------------------------------------------------------------------------

export interface Listener {
  protocol: string;
  /** The bind address exactly as ss reported it. */
  address: string;
  port: number;
  /** The process, when ss could see it. Needs root for other users' sockets. */
  process: string | null;
  /**
   * Reachable from off this machine.
   *
   * THE ONLY QUESTION THAT MATTERS ABOUT A LISTENING PORT. A service bound to
   * 127.0.0.1 is available to whoever is already on the box; the same service
   * on 0.0.0.0 is available to the coffee shop.
   */
  external: boolean;
}

/** ss writes [::] for the IPv6 wildcard and * on some builds. */
function isWildcard(addr: string): boolean {
  return addr === "0.0.0.0" || addr === "*" || addr === "::" || addr === "[::]";
}

export function parseSockets(text: string): Listener[] {
  const out: Listener[] = [];

  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || /^Netid/i.test(trimmed)) continue;

    const cols = trimmed.split(/\s+/);
    // udp rows report UNCONN rather than LISTEN, and both are bound ports
    // somebody can send traffic to.
    if (!/^(tcp|udp)$/i.test(cols[0])) continue;
    if (!/LISTEN|UNCONN/i.test(cols[1])) continue;

    const local = cols[4] ?? "";
    // Split on the LAST colon: an IPv6 address is full of the others.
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

// ---------------------------------------------------------------------------
// FILE PERMISSIONS
// ---------------------------------------------------------------------------

export interface FileMode {
  path: string;
  /** Octal, "0600" form. */
  mode: string;
  /** True when group or other has any bit set. */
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

/**
 * The files whose permissions are worth an opinion.
 *
 * SENTINEL'S OWN .env IS IN THIS LIST ON PURPOSE. It holds the provider key
 * and the database password, so a mode of 0644 on a shared machine hands both
 * to every other account - and it is the one file in this report whose
 * permissions are entirely Sentinel's own fault.
 */
function sensitiveFiles(): string[] {
  const home = os.homedir();
  const files = [
    "/etc/shadow",
    "/etc/sudoers",
    path.join(process.cwd(), ".env"),
  ];

  // Private keys, by the naming OpenSSH itself uses. The .pub half is meant
  // to be readable, so it is excluded rather than reported as an exposure.
  try {
    const sshDir = path.join(home, ".ssh");
    for (const name of fs.readdirSync(sshDir)) {
      if (name.endsWith(".pub") || name === "known_hosts" || name === "config") continue;
      if (/^(id_|.*\.pem$)/.test(name)) files.push(path.join(sshDir, name));
    }
  } catch {
    // No ~/.ssh is a perfectly ordinary state, and not a finding.
  }

  return files;
}

// ---------------------------------------------------------------------------
// EVERYTHING, GATHERED ONCE
// ---------------------------------------------------------------------------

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
  /** Files that were asked about and could not be stat'd, so absence is visible. */
  unreadableFiles: string[];
}

export async function gatherHostFacts(): Promise<HostFacts> {
  // Sequential, not Promise.all. These are diagnostics on a laptop that may
  // be running an audit at the same time, and five subprocesses at once to
  // save two seconds is a poor trade.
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
