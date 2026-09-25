
import type { Finding } from "../../types.js";


const CLEARTEXT: Record<string, { name: string; why: string; cwe: string }> = {
  "21": { name: "FTP", why: "credentials and file contents cross the network in the clear", cwe: "CWE-319" },
  "23": { name: "Telnet", why: "the entire session, including the password, is unencrypted", cwe: "CWE-319" },
  "25": { name: "SMTP", why: "mail and credentials may cross in the clear without STARTTLS", cwe: "CWE-319" },
  "80": { name: "HTTP", why: "traffic is unencrypted and can be read or modified in transit", cwe: "CWE-319" },
  "110": { name: "POP3", why: "mailbox credentials cross the network in the clear", cwe: "CWE-319" },
  "143": { name: "IMAP", why: "mailbox credentials cross the network in the clear", cwe: "CWE-319" },
  "389": { name: "LDAP", why: "directory queries and bind credentials are unencrypted", cwe: "CWE-319" },
};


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
        
        confidence: "certain",
      });
      continue;
    }

    if (cleartext) {
      findings.push({
        finding: `${target} has ${cleartext.name} open on ${p.port}/${p.protocol}, running ${what}. ${cleartext.why[0].toUpperCase()}${cleartext.why.slice(1)}.`,
        domain: "Cleartext Transport",
        
        
        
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


export function findingsFromNikto(target: string, stdout: string): Finding[] {
  const findings: Finding[] = [];

  for (const raw of stdout.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line.startsWith("+ ")) continue;

    const text = line.slice(2).trim();
    if (!text) continue;

    
    if (/^(Target |Start Time|End Time|Server:|\d+ host\(s\) tested|Root Page)/i.test(text))
      continue;

    findings.push({
      finding: text,
      domain: "Web Server",
      
      
      
      severity: "Medium",
      remediation: `Verify against the server itself before acting. Nikto reports what may be present from paths and headers, and is frequently wrong.`,
      affectedCode: target,
      detector: "scanner",
      
      confidence: "probable",
    });
  }

  return findings;
}
