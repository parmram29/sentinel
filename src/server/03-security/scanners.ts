/**
 * ===========================================================================
 *  3.14  SCANNERS - fixed profiles, never caller-supplied flags
 * ===========================================================================
 *
 *  WHY THE COMMAND ALLOWLIST MODEL COULD NOT BE EXTENDED TO NMAP
 *    3.6 permits a command when it matches an allowlisted prefix. That was
 *    already weaker than it looked - `cat package.json` permitted
 *    `cat package.json ../../.env`, an arbitrary file read of the machine
 *    holding the provider key - and 3.6 has since been narrowed to exact
 *    matches because of it.
 *
 *    For nmap the same model is not weak, it is unusable. Its own flags are
 *    the exploit:
 *
 *      -oN /etc/cron.d/x     write attacker-chosen content to any path
 *      --script <anything>   run NSE, which is a Lua engine
 *      --script-args         pass arguments into that engine
 *      -iL /etc/shadow       read a file and treat its lines as targets
 *
 *    No amount of prefix matching survives that, because every one of these
 *    is a legitimate nmap invocation. The tool IS a scripting host.
 *
 *  ===========================================================================
 *  SO THE CALLER NEVER SUPPLIES A FLAG
 *  ===========================================================================
 *    A request names a TOOL and a PROFILE. The server owns the argument
 *    vector completely and builds it from a fixed template with exactly one
 *    substitution: the target, which 3.13 has already validated as a single
 *    host on a permitted network.
 *
 *    The set of commands this machine can run is therefore finite, small, and
 *    listable - it is the cartesian product of the tools and profiles below.
 *    That is a property you can state in a report and a reader can check,
 *    which "we validate the input carefully" is not.
 *
 *  WHAT IS DELIBERATELY ABSENT
 *    No profile writes a file. Output is read from stdout, so a scan cannot
 *    leave anything behind on the host. No profile enables NSE. Nothing here
 *    needs root: -sS and -O are omitted precisely because needing root would
 *    invite somebody to run the whole server as root to make a scan work.
 *
 *  EDIT THIS FILE WHEN
 *    - a profile is added (add the template AND a test for its argv)
 */

export interface ScanProfile {
  id: string;
  /** One sentence, shown in the interface. */
  summary: string;
  /**
   * The argument vector, with "TARGET" replaced by the validated host.
   *
   * A template rather than a function so it can be read, reviewed and printed
   * in full. A function that assembles arguments is a function somebody can
   * make assemble other arguments.
   */
  args: string[];
  /** Seconds. A scan that runs longer than this is killed. */
  timeoutSeconds: number;
}

export interface ScannerTool {
  id: string;
  /** The binary, resolved on PATH by execFile. Never a shell string. */
  binary: string;
  summary: string;
  profiles: ScanProfile[];
}

export const SCANNERS: ScannerTool[] = [
  {
    id: "nmap",
    binary: "nmap",
    summary: "Which ports are open, and what is answering on them.",
    profiles: [
      {
        id: "discover",
        summary: "Is the host up? No ports touched.",
        // -sn is a host discovery sweep with no port scan. The cheapest
        // question, and the right first one.
        args: ["-sn", "-oX", "-", "TARGET"],
        timeoutSeconds: 60,
      },
      {
        id: "quick",
        summary: "The 100 most common ports, with service versions.",
        // -sT is a full TCP connect scan, which needs no privileges. -sS
        // would be faster and needs root, and needing root is how a server
        // ends up running as root.
        args: ["-sT", "-sV", "--top-ports", "100", "-T4", "-oX", "-", "TARGET"],
        timeoutSeconds: 300,
      },
      {
        id: "full",
        summary: "All 65535 TCP ports. Slow, and thorough.",
        args: ["-sT", "-sV", "-p-", "-T4", "-oX", "-", "TARGET"],
        timeoutSeconds: 1800,
      },
    ],
  },
  {
    id: "nikto",
    binary: "nikto",
    summary: "Known problems in a web server's configuration and content.",
    profiles: [
      {
        id: "web",
        summary: "Default web server checks over HTTP.",
        // -ask no stops it trying to phone home about updates, which would
        // otherwise make an offline scan hang.
        args: ["-h", "TARGET", "-Tuning", "123bde", "-nointeractive", "-ask", "no"],
        timeoutSeconds: 900,
      },
    ],
  },
];

export function findProfile(
  toolId: string,
  profileId: string,
): { tool: ScannerTool; profile: ScanProfile } | null {
  const tool = SCANNERS.find((t) => t.id === toolId);
  if (!tool) return null;
  const profile = tool.profiles.find((p) => p.id === profileId);
  if (!profile) return null;
  return { tool, profile };
}

/**
 * The exact argument vector for a scan.
 *
 * THE TARGET IS SUBSTITUTED, NEVER CONCATENATED. It becomes one element of an
 * array handed to execFile, so a target containing a space, a semicolon or a
 * flag-looking string is one argument the tool will reject rather than
 * anything a shell or a parser could act on. 3.13 has already refused it
 * anyway; this is the second lock.
 */
export function argvFor(profile: ScanProfile, target: string): string[] {
  return profile.args.map((a) => (a === "TARGET" ? target : a));
}

/** Every command this machine can run, for the operator to read. */
export function everyPermittedCommand(): string[] {
  return SCANNERS.flatMap((tool) =>
    tool.profiles.map((p) => `${tool.binary} ${argvFor(p, "<target>").join(" ")}`),
  );
}
