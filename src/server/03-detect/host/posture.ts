/**
 * ===========================================================================
 *  3.17  HOST POSTURE - what the facts mean
 * ===========================================================================
 *
 *  THE SPLIT FROM 3.15 IS DELIBERATE
 *    facts.ts reads the machine and forms no opinion. This file holds every
 *    opinion and reads nothing. Keeping them apart means the checks can be
 *    tested against a string somebody wrote down, on any machine, in CI - and
 *    a check tested against the machine it runs on is a check that passes for
 *    reasons nobody chose.
 *
 *  ===========================================================================
 *  A MISCONFIGURATION NOBODY CAN REACH IS NOT THE SAME FINDING
 *  ===========================================================================
 *    PermitRootLogin yes on a box where sshd is not running is a bad line in
 *    a file. The same line with port 22 open is a way in. This lowers the
 *    severity by one step when nothing is listening, and says so in the text.
 *
 *    That is the same reasoning exposureOf already applies to code, and it
 *    matters more here: a tool that reports Critical for a service that is
 *    not running teaches people to ignore it, and then it is ignored on the
 *    day it is right.
 *
 *  EVERY FINDING HERE IS 'certain', AND THAT IS A CLAIM ABOUT THE OBSERVATION
 *    A file mode, a directive in a config file, a socket in the kernel's
 *    listen table. Nothing is judged, inferred, or asked of a model. What is
 *    NOT claimed is that every one of them matters on your machine - that is
 *    severity's job, and the reachability rule above is how it is decided.
 *
 *  WHAT IS NOT CHECKED, AND WHY
 *    No package versions here - that is 3.18, because it needs the network
 *    and an advisory database. No kernel version comparison: there is no
 *    reliable local mapping from a Kali kernel string to patched CVEs, and a
 *    check that guesses would be worse than no check.
 *
 *  EDIT THIS FILE WHEN
 *    - a check is added (add it AND a fixture test for the parsed input)
 */
import type { Finding } from "../../../types.js";
import type { FileMode, HostFacts, Listener, ProbeResult } from "./facts.js";

/** One step down the scale, for a finding nothing can currently reach. */
const LOWER: Record<string, string> = {
  Critical: "High",
  High: "Medium",
  Medium: "Low",
  Low: "Low",
};

/**
 * Ports where "reachable from the network" is a different order of problem.
 *
 * A database on 0.0.0.0 is not one service exposed, it is every row in it.
 * These default to no authentication, weak authentication, or authentication
 * somebody has definitely left at the default while testing.
 */
const DATA_PORTS = new Map<number, string>([
  [5432, "PostgreSQL"],
  [3306, "MySQL or MariaDB"],
  [27017, "MongoDB"],
  [6379, "Redis"],
  [9200, "Elasticsearch"],
  [11211, "memcached"],
  [5984, "CouchDB"],
  [9000, "a development server or SonarQube"],
]);

/** A gap in the evidence: a probe that could not answer. */
export interface PostureGap {
  what: string;
  why: string;
}

export interface PostureResult {
  findings: Finding[];
  /**
   * What could NOT be checked.
   *
   * Reported alongside the findings rather than dropped, because a check that
   * did not run looks exactly like a check that passed - and the report is
   * read by somebody deciding whether their machine is safe.
   */
  gaps: PostureGap[];
  /** Plain facts worth showing even when nothing is wrong with them. */
  summary: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// sshd
// ---------------------------------------------------------------------------

/**
 * Read one directive from sshd_config.
 *
 * LAST MATCH WINS IS WRONG FOR sshd AND THIS IMPLEMENTS THE RIGHT RULE.
 *   OpenSSH takes the FIRST occurrence of a keyword and ignores later ones,
 *   which is the opposite of dotenv and the opposite of most people's
 *   instinct. Reading the last one would report the setting that is being
 *   ignored - the sort of confident wrong answer that is worse than silence.
 *
 * Comments and blank lines are skipped. Match directives are not followed:
 * everything inside a Match block is conditional on a user or address, so
 * treating those lines as global would report a restriction that applies to
 * one account as though it applied to everybody.
 */
export function sshdDirective(config: string, keyword: string): string | null {
  const wanted = keyword.toLowerCase();

  for (const raw of config.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;

    const [key, ...rest] = line.split(/\s+/);
    // Everything after this is conditional, so stop rather than guess.
    if (key.toLowerCase() === "match") return null;
    if (key.toLowerCase() !== wanted) continue;

    return rest.join(" ").trim() || null;
  }

  return null;
}

function sshdFindings(facts: HostFacts, sshListening: boolean): Finding[] {
  if (facts.sshdConfig.status !== "ok") return [];
  const config = facts.sshdConfig.value!;
  const out: Finding[] = [];

  const reach = sshListening
    ? " sshd is listening, so this applies to anybody who can reach this machine."
    : " Nothing is listening on the SSH port at the moment, so this is a latent" +
      " setting rather than an open door - it takes effect the moment sshd starts.";

  const grade = (severity: string) => (sshListening ? severity : LOWER[severity]);

  const rootLogin = sshdDirective(config, "PermitRootLogin");
  // OpenSSH's own default is prohibit-password, so an absent directive is not
  // a finding. Only an explicit "yes" is.
  if (rootLogin?.toLowerCase() === "yes")
    out.push({
      finding:
        `sshd permits direct root login with a password (PermitRootLogin yes).` +
        ` Every attempt against this machine can then target the one account` +
        ` whose name an attacker already knows and whose compromise needs no` +
        ` escalation afterwards.${reach}`,
      domain: "Host Configuration",
      severity: grade("High"),
      cwe: "CWE-250",
      remediation:
        "Set PermitRootLogin prohibit-password (or no) in /etc/ssh/sshd_config, " +
        "then: sudo systemctl reload ssh",
      affectedCode: "/etc/ssh/sshd_config: PermitRootLogin yes",
      detector: "host",
      confidence: "certain",
    });

  const emptyPasswords = sshdDirective(config, "PermitEmptyPasswords");
  if (emptyPasswords?.toLowerCase() === "yes")
    out.push({
      finding:
        `sshd accepts accounts with an empty password (PermitEmptyPasswords yes).` +
        ` Any account on this machine with a blank password is reachable over` +
        ` the network with no credential at all.${reach}`,
      domain: "Host Configuration",
      severity: grade("Critical"),
      cwe: "CWE-258",
      remediation:
        "Set PermitEmptyPasswords no in /etc/ssh/sshd_config, then reload sshd. " +
        "Check for blank passwords too: sudo awk -F: '($2==\"\"){print $1}' /etc/shadow",
      affectedCode: "/etc/ssh/sshd_config: PermitEmptyPasswords yes",
      detector: "host",
      confidence: "certain",
    });

  const passwordAuth = sshdDirective(config, "PasswordAuthentication");
  if (passwordAuth?.toLowerCase() === "yes")
    out.push({
      finding:
        `sshd accepts password authentication. Passwords can be guessed at` +
        ` whatever rate the network allows, and credential lists from other` +
        ` breaches are tried against every host that answers.${reach}`,
      domain: "Host Configuration",
      // Medium rather than High: it is the default on most distributions and
      // it is not a flaw on its own. It becomes one in combination - with a
      // weak password, or with root login above.
      severity: grade("Medium"),
      cwe: "CWE-1391",
      remediation:
        "Install your public key (ssh-copy-id), confirm key login works, THEN set " +
        "PasswordAuthentication no. In that order - the other order locks you out.",
      affectedCode: "/etc/ssh/sshd_config: PasswordAuthentication yes",
      detector: "host",
      confidence: "certain",
    });

  return out;
}

// ---------------------------------------------------------------------------
// listening sockets
// ---------------------------------------------------------------------------

function listenerFindings(listeners: Listener[]): Finding[] {
  const out: Finding[] = [];

  for (const l of listeners.filter((x) => x.external)) {
    const service = DATA_PORTS.get(l.port);
    const who = l.process ? ` (${l.process})` : "";

    if (service) {
      out.push({
        finding:
          `${service} is listening on ${l.address}:${l.port}${who}, which is` +
          ` reachable from the network rather than from this machine only.` +
          ` A data store on a shared network is every row in it, and these` +
          ` services are routinely left with default or absent authentication.`,
        domain: "Exposed Service",
        severity: "High",
        cwe: "CWE-668",
        remediation:
          `Bind it to 127.0.0.1 instead. For PostgreSQL that is listen_addresses ` +
          `in postgresql.conf; for most others a bind or bind_ip setting. If it ` +
          `genuinely must be reachable, put a firewall rule in front of it.`,
        affectedCode: `${l.protocol} ${l.address}:${l.port}`,
        detector: "host",
        confidence: "certain",
      });
      continue;
    }

    // SSH is deliberately not singled out here: a machine you administer
    // remotely is supposed to answer on 22, and reporting that as a problem
    // in itself is how a report earns its way into the bin. Its CONFIGURATION
    // is checked above, which is the part that decides whether it is safe.
    if (l.port === 22) continue;

    out.push({
      finding:
        `A service is listening on ${l.address}:${l.port}${who} and is` +
        ` reachable from the network. On a laptop that joins networks you do` +
        ` not control, every externally bound port is reachable by everybody` +
        ` else on the same wifi.`,
      domain: "Exposed Service",
      severity: "Medium",
      cwe: "CWE-668",
      remediation:
        `Bind it to 127.0.0.1 if it only serves this machine. Sentinel's own ` +
        `HOST setting does exactly this - see docs/TWO-MACHINES.md for reaching ` +
        `it from elsewhere through an SSH tunnel instead.`,
      affectedCode: `${l.protocol} ${l.address}:${l.port}`,
      detector: "host",
      confidence: "certain",
    });
  }

  return out;
}

// ---------------------------------------------------------------------------
// file permissions
// ---------------------------------------------------------------------------

function permissionFindings(modes: FileMode[]): Finding[] {
  const out: Finding[] = [];

  for (const file of modes) {
    if (!file.groupOrOtherReadable) continue;

    const isEnv = file.path.endsWith(".env");
    const isKey = /\/\.ssh\//.test(file.path);
    const isShadow = file.path === "/etc/shadow";

    if (isShadow) {
      // 0640 root:shadow IS THE DEBIAN/UBUNTU DEFAULT, AND CIS ACCEPTS IT.
      //   The measurement corpus (eval/host-corpus.json) caught this over-flag:
      //   the old rule fired on any group-or-other-readable bit, which condemns
      //   the standard, CIS-6.1.6-compliant mode as Critical. The `shadow` group
      //   reading it is by design - passwd/pam tooling uses it, and the group
      //   has no members on a default system. What is a real exposure is WORLD
      //   access (any of the last three bits) or GROUP WRITE. So flag on
      //   `& 0o027`, not on group read. 0640 passes; 0644, 0660, 0604 do not.
      const perm = parseInt(file.mode, 8);
      if ((perm & 0o027) === 0) continue;

      out.push({
        finding:
          `/etc/shadow is mode ${file.mode}, which grants access beyond root and` +
          ` the shadow group. It holds every password hash on this machine, and a` +
          ` hash that can be read can be attacked offline at whatever speed the` +
          ` attacker's hardware allows.`,
        domain: "File Permissions",
        severity: "Critical",
        cwe: "CWE-732",
        remediation: "sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow",
        affectedCode: `${file.path} ${file.mode}`,
        detector: "host",
        confidence: "certain",
      });
      continue;
    }

    if (isEnv) {
      // THE ONE FINDING IN THIS REPORT THAT IS SENTINEL'S OWN FAULT.
      out.push({
        finding:
          `Sentinel's own .env is mode ${file.mode}, readable by other accounts` +
          ` on this machine. It holds the provider API key, the database` +
          ` password and the session secret - so anybody with a shell here can` +
          ` spend your API budget, read every stored finding, and mint a` +
          ` session cookie for any account.`,
        domain: "File Permissions",
        severity: "High",
        cwe: "CWE-732",
        remediation: `chmod 600 ${file.path}`,
        affectedCode: `${file.path} ${file.mode}`,
        detector: "host",
        confidence: "certain",
      });
      continue;
    }

    if (isKey) {
      out.push({
        finding:
          `The private key ${file.path} is mode ${file.mode}. OpenSSH refuses` +
          ` to use a key with permissions this open, so this is both an` +
          ` exposure and a login that will fail with a confusing message.`,
        domain: "File Permissions",
        severity: "High",
        cwe: "CWE-732",
        remediation: `chmod 600 ${file.path}`,
        affectedCode: `${file.path} ${file.mode}`,
        detector: "host",
        confidence: "certain",
      });
      continue;
    }

    out.push({
      finding: `${file.path} is mode ${file.mode}, readable beyond its owner.`,
      domain: "File Permissions",
      severity: "Medium",
      cwe: "CWE-732",
      remediation: `chmod 600 ${file.path}`,
      affectedCode: `${file.path} ${file.mode}`,
      detector: "host",
      confidence: "certain",
    });
  }

  return out;
}

// ---------------------------------------------------------------------------
// accounts
// ---------------------------------------------------------------------------

/**
 * Accounts with uid 0 other than root.
 *
 * A second uid 0 account is root under another name, with its own password
 * and its own authorized_keys, and it does not appear anywhere somebody
 * thinks to look. It is a classic persistence mechanism and it is trivial to
 * check for, which is exactly the combination worth automating.
 */
export function rootEquivalentAccounts(passwd: string): string[] {
  const out: string[] = [];
  for (const line of passwd.split("\n")) {
    const parts = line.split(":");
    if (parts.length < 4) continue;
    if (parts[2] === "0" && parts[0] !== "root") out.push(parts[0]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// everything, judged
// ---------------------------------------------------------------------------

/** Record a probe that could not answer, so the gap is visible in the report. */
function gapFor<T>(what: string, probe: ProbeResult<T>): PostureGap | null {
  if (probe.status === "ok") return null;
  return { what, why: probe.note ?? `probe ${probe.status}` };
}

export function assessHost(facts: HostFacts): PostureResult {
  const findings: Finding[] = [];
  const gaps: PostureGap[] = [];

  const listeners = facts.sockets.status === "ok" ? facts.sockets.value! : [];

  // "Is sshd actually running" decides the severity of every sshd finding, so
  // when the socket probe failed the answer is unknown - and unknown is
  // treated as LISTENING. Assuming the safer-sounding answer would quietly
  // downgrade real findings on the one machine where we could not look.
  const sshListening =
    facts.sockets.status !== "ok" || listeners.some((l) => l.port === 22);

  findings.push(...sshdFindings(facts, sshListening));
  findings.push(...listenerFindings(listeners));
  findings.push(...permissionFindings(facts.fileModes));

  if (facts.passwd.status === "ok") {
    const extras = rootEquivalentAccounts(facts.passwd.value!);
    for (const name of extras)
      findings.push({
        finding:
          `The account "${name}" has uid 0, which makes it root under another` +
          ` name - its own password, its own keys, and nowhere anybody thinks` +
          ` to look. This is a common way to keep access to a machine after` +
          ` the obvious route is closed.`,
        domain: "Accounts",
        severity: "High",
        cwe: "CWE-250",
        remediation:
          `Confirm you created it deliberately. If not, this machine should be ` +
          `treated as compromised rather than repaired. To inspect: getent passwd ${name}`,
        affectedCode: `/etc/passwd: ${name}:x:0:...`,
        detector: "host",
        confidence: "certain",
      });
  }

  // THE FIREWALL IS ONLY A FINDING ALONGSIDE SOMETHING TO PROTECT.
  //   No firewall on a machine with nothing listening externally is not a
  //   problem, it is a machine with nothing listening. Reporting it anyway
  //   would put a finding in every single report, and a finding that is
  //   always there is one nobody reads.
  const externals = listeners.filter((l) => l.external);
  if (facts.firewall.status === "ok" && externals.length > 0) {
    const inactive = /inactive/i.test(facts.firewall.value!);
    if (inactive)
      findings.push({
        finding:
          `The firewall is inactive, and ${externals.length} service(s) are` +
          ` bound to addresses reachable from the network. Nothing stands` +
          ` between those ports and anybody on the same network.`,
        domain: "Host Configuration",
        severity: "Medium",
        cwe: "CWE-668",
        remediation:
          "sudo ufw default deny incoming && sudo ufw allow 22/tcp && sudo ufw enable " +
          "- check the allow rule matches how you reach this machine before enabling it.",
        affectedCode: "ufw status: inactive",
        detector: "host",
        confidence: "certain",
      });
  }

  for (const gap of [
    gapFor("listening sockets", facts.sockets),
    gapFor("sshd configuration", facts.sshdConfig),
    gapFor("local accounts", facts.passwd),
    gapFor("firewall state", facts.firewall),
  ])
    if (gap) gaps.push(gap);

  for (const file of facts.unreadableFiles)
    gaps.push({ what: file, why: "could not be read, so its permissions are unknown" });

  // A CONTAINER IS NOT THE MACHINE, and saying so is worth more than any
  // finding in the list. Most of this describes an image somebody built,
  // not a host anybody administers, and acting on it fixes the wrong thing.
  if (facts.identity.container)
    gaps.push({
      what: "this looks like a container",
      why:
        "sshd, the firewall and the listening ports here belong to the image and " +
        "its network namespace rather than to the machine running it",
    });

  return {
    findings,
    gaps,
    summary: {
      host: facts.identity.prettyName,
      kernel: facts.identity.kernel,
      container: facts.identity.container,
      listeners: listeners.length,
      externallyBound: externals.length,
      sshListening,
      checkedFiles: facts.fileModes.length,
    },
  };
}
