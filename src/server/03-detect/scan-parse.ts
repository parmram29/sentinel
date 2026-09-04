/**
 * ===========================================================================
 *  3.15  SCAN OUTPUT -> FINDINGS
 * ===========================================================================
 *
 *  WHY PARSE AT ALL, RATHER THAN SHOW THE OUTPUT
 *    Because a wall of nmap output is not a finding, and the entire argument
 *    of this project is that findings are comparable: ranked by expected
 *    loss, carrying a detector, a confidence and a CWE, checked against a
 *    labelled corpus.
 *
 *    A scan result that bypasses all of that would be a second, unmeasured
 *    product wearing the same interface. So scanner output becomes Findings
 *    and goes through the same machinery as everything else.
 *
 *  ===========================================================================
 *  CONFIDENCE, AND WHY THESE ARE 'certain'
 *  ===========================================================================
 *    An open port observed by a TCP connect scan is a fact: a handshake
 *    completed. That is the same class of evidence as an AWS key matching a
 *    published issuer prefix, and a stronger one than any model opinion.
 *
 *    What is NOT certain is the interpretation. "Telnet is open" is
 *    observed; "this is exploitable" is not, and nothing here claims it. The
 *    findings below describe what was seen and why it is worth attention,
 *    which is the honest limit of a port scan.
 *
 *  NIKTO IS DIFFERENT, DELIBERATELY
 *    Nikto's own output is a list of guesses, many of them wrong - it is a
 *    famously noisy tool. Its findings are marked 'probable', so they are
 *    discounted by L.5 and cannot block a merge. Treating them as facts
 *    because they came from a program rather than a model would be exactly
 *    the mistake this project keeps refusing to make.
 *
 *  EDIT THIS FILE WHEN
 *    - a scanner's output format changes (pin it with a recorded sample)
 */
import type { Finding } from "../../types.js";

/** Services that should not be listening on anything, in this decade. */
const CLEARTEXT: Record<string, { name: string; why: string; cwe: string }> = {
  "21": { name: "FTP", why: "credentials and file contents cross the network in the clear", cwe: "CWE-319" },
  "23": { name: "Telnet", why: "the entire session, including the password, is unencrypted", cwe: "CWE-319" },
  "25": { name: "SMTP", why: "mail and credentials may cross in the clear without STARTTLS", cwe: "CWE-319" },
  "80": { name: "HTTP", why: "traffic is unencrypted and can be read or modified in transit", cwe: "CWE-319" },
  "110": { name: "POP3", why: "mailbox credentials cross the network in the clear", cwe: "CWE-319" },
  "143": { name: "IMAP", why: "mailbox credentials cross the network in the clear", cwe: "CWE-319" },
  "389": { name: "LDAP", why: "directory queries and bind credentials are unencrypted", cwe: "CWE-319" },
};

/** Services whose exposure is the finding, whatever version is running. */
const SENSITIVE: Record<string, { name: string; why: string; cwe: string; severity: string }> = {
  "445": { name: "SMB", why: "file sharing exposed to the network is a standard lateral movement path", cwe: "CWE-1327", severity: "High" },
  "3389": { name: "RDP", why: "remote desktop exposed to a network is among the most attacked services there is", cwe: "CWE-1327", severity: "High" },
  "3306": { name: "MySQL", why: "a database should not be reachable beyond the hosts that need it", cwe: "CWE-1327", severity: "High" },
  "5432": { name: "PostgreSQL", why: "a database should not be reachable beyond the hosts that need it", cwe: "CWE-1327", severity: "High" },
  "6379": { name: "Redis", why: "Redis has historically shipped with no authentication at all", cwe: "CWE-306", severity: "Critical" },
  "27017": { name: "MongoDB", why: "MongoDB has historically shipped bound to every interface with no authentication", cwe: "CWE-306", severity: "Critical" },
  "9200": { name: "Elasticsearch", why: "an exposed index is a data breach that requires no exploit", cwe: "CWE-306", severity: "Critical" },
  "11211": { name: "memcached", why: "unauthenticated, and a well-known reflection amplifier", cwe: "CWE-306", severity: "High" },
};

export interface OpenPort {
  port: string;
  protocol: string;
  state: string;
  service: string;
  product: string;
  version: string;
}

/**
 * Pull open ports out of nmap's XML.
 *
 * WHY REGEX AND NOT AN XML PARSER
 *   Adding an XML dependency to read four attributes would be carried by
 *   every future install, and nmap's schema for these elements has been
 *   stable for many years. The parser is deliberately narrow: it reads
 *   attributes off <port> and <service> elements and ignores everything
 *   else, so an unexpected document yields no findings rather than wrong
 *   ones.
 *
 *   This is a trade and it is worth naming: a hand-rolled parser is the sort
 *   of thing that silently stops matching after an upstream change. The test
 *   pins it against recorded output, and `scanned` in the route reports how
 *   many ports were seen, so "parsed nothing" is visible rather than silent.
 */
export function parseNmapXml(xml: string): OpenPort[] {
  const ports: OpenPort[] = [];

  const portBlocks = xml.match(/<port\b[^>]*>[\s\S]*?<\/port>|<port\b[^>]*\/>/g) ?? [];

  for (const block of portBlocks) {
    const attr = (source: string, name: string) =>
      source.match(new RegExp(`\\b${name}="([^"]*)"`))?.[1] ?? "";

    const head = block.match(/<port\b[^>]*>/)?.[0] ?? block;
    const state = block.match(/<state\b[^>]*>/)?.[0] ?? "";
    const service = block.match(/<service\b[^>]*>/)?.[0] ?? "";

    const portState = attr(state, "state");
    // Filtered and closed ports are not findings. Reporting them would bury
    // the open ones, which are the entire point.
    if (portState !== "open") continue;

    ports.push({
      port: attr(head, "portid"),
      protocol: attr(head, "protocol"),
      state: portState,
      service: attr(service, "name"),
      product: attr(service, "product"),
      version: attr(service, "version"),
    });
  }

  return ports;
}

/** True when nmap saw the host at all. */
export function hostIsUp(xml: string): boolean {
  return /<status\b[^>]*state="up"/.test(xml);
}

export function findingsFromPorts(target: string, ports: OpenPort[]): Finding[] {
  const findings: Finding[] = [];

  for (const p of ports) {
    const banner = [p.product, p.version].filter(Boolean).join(" ");
    const what = banner || p.service || "an unidentified service";

    const sensitive = SENSITIVE[p.port];
    const cleartext = CLEARTEXT[p.port];

    if (sensitive) {
      findings.push({
        finding: `${target} has ${sensitive.name} open on ${p.port}/${p.protocol}, running ${what}. ${sensitive.why[0].toUpperCase()}${sensitive.why.slice(1)}.`,
        domain: "Exposed Service",
        severity: sensitive.severity,
        cwe: sensitive.cwe,
        remediation: `Confirm this is intentional. If it is, bind ${sensitive.name} to localhost or restrict it with a firewall rule to the hosts that need it, and require authentication.`,
        affectedCode: `${target}:${p.port}`,
        detector: "scanner",
        // A completed TCP handshake. Observed, not inferred.
        confidence: "certain",
      });
      continue;
    }

    if (cleartext) {
      findings.push({
        finding: `${target} has ${cleartext.name} open on ${p.port}/${p.protocol}, running ${what}. ${cleartext.why[0].toUpperCase()}${cleartext.why.slice(1)}.`,
        domain: "Cleartext Transport",
        // MEDIUM, NOT HIGH. Port 80 open is extremely common and usually
        // redirects to 443. Calling every web server a High finding is how a
        // scanner teaches people to ignore it.
        severity: p.port === "80" ? "Low" : "Medium",
        cwe: cleartext.cwe,
        remediation:
          p.port === "80"
            ? `Confirm this redirects to HTTPS rather than serving content. If it does, this is expected.`
            : `Use the encrypted equivalent, or restrict access to hosts that cannot be reached by anybody else.`,
        affectedCode: `${target}:${p.port}`,
        detector: "scanner",
        confidence: "certain",
      });
      continue;
    }

    // Everything else is inventory rather than a problem. It is reported at
    // Informational because an operator asked what is listening, and a scan
    // that hides two thirds of its answer is not a scan.
    findings.push({
      finding: `${target} has ${p.port}/${p.protocol} open, running ${what}.`,
      domain: "Open Port",
      severity: "Informational",
      remediation: `Confirm this service is meant to be reachable from where this scan ran.`,
      affectedCode: `${target}:${p.port}`,
      detector: "scanner",
      confidence: "certain",
    });
  }

  return findings;
}

/**
 * Nikto writes one finding per line beginning "+ ".
 *
 * Its noise is why these are 'probable': the tool reports what MIGHT be there
 * based on paths and headers, and a large fraction of any nikto run is wrong.
 */
export function findingsFromNikto(target: string, stdout: string): Finding[] {
  const findings: Finding[] = [];

  for (const raw of stdout.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line.startsWith("+ ")) continue;

    const text = line.slice(2).trim();
    if (!text) continue;

    // Banner and progress lines start the same way and are not findings.
    if (/^(Target |Start Time|End Time|Server:|\d+ host\(s\) tested|Root Page)/i.test(text))
      continue;

    findings.push({
      finding: text,
      domain: "Web Server",
      // Nikto does not rate its own output, and inventing a severity per
      // finding would be inventing exactly the confident number this project
      // keeps removing. Medium, uniformly, discounted by confidence.
      severity: "Medium",
      remediation: `Verify against the server itself before acting. Nikto reports what may be present from paths and headers, and is frequently wrong.`,
      affectedCode: target,
      detector: "scanner",
      // NOT certain. See the header note.
      confidence: "probable",
    });
  }

  return findings;
}
