/**
 * Scanner output becomes findings (3.15).
 *
 * A WARNING ABOUT THESE FIXTURES, WHICH MATTERS MORE THAN THE TESTS
 *   nmap and nikto are not installed in the environment this was written in,
 *   so the samples below were written from the documented output formats
 *   rather than captured from a run. They are structurally faithful and they
 *   are NOT proof that the parser handles what your nmap actually emits.
 *
 *   The route reports `parsed` alongside the findings for exactly this
 *   reason: a parser that has stopped matching looks identical to a clean
 *   host, which is the worst failure mode a security tool has. First real
 *   scan on Kali, check that `openPorts` is not zero on a host you know has
 *   services, and replace these fixtures with the real output.
 *
 *   RESUME(scan-fixtures) BLOCKED
 *     Replace with output captured from a real nmap and nikto run on Kali.
 *     Until then this file tests the parser against a plausible document
 *     rather than a true one.
 */
import { describe, expect, it } from "vitest";
import {
  findingsFromNikto,
  findingsFromPorts,
  hostIsUp,
  parseNmapXml,
} from "../03-detect/scan-parse.js";

const NMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -oX - 192.168.1.10">
<host starttime="1737000000" endtime="1737000060">
<status state="up" reason="syn-ack" reason_ttl="64"/>
<address addr="192.168.1.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22">
  <state state="open" reason="syn-ack" reason_ttl="64"/>
  <service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10"/>
</port>
<port protocol="tcp" portid="23">
  <state state="open" reason="syn-ack" reason_ttl="64"/>
  <service name="telnet" method="table" conf="3"/>
</port>
<port protocol="tcp" portid="6379">
  <state state="open" reason="syn-ack" reason_ttl="64"/>
  <service name="redis" product="Redis key-value store" version="6.0.16" method="probed" conf="10"/>
</port>
<port protocol="tcp" portid="8080">
  <state state="closed" reason="conn-refused" reason_ttl="0"/>
  <service name="http-proxy" method="table" conf="3"/>
</port>
<port protocol="tcp" portid="9999">
  <state state="filtered" reason="no-response" reason_ttl="0"/>
</port>
</ports>
</host>
</nmaprun>`;

describe("3.15 nmap XML", () => {
  it("reads only the open ports", () => {
    const ports = parseNmapXml(NMAP_XML);

    // Closed and filtered are not findings. Reporting them would bury the
    // three that matter under the 65,000 that do not.
    expect(ports.map((p) => p.port)).toEqual(["22", "23", "6379"]);
  });

  it("keeps the service banner, which is what makes a port actionable", () => {
    const ports = parseNmapXml(NMAP_XML);
    const ssh = ports.find((p) => p.port === "22")!;

    expect(ssh.service).toBe("ssh");
    expect(ssh.product).toBe("OpenSSH");
    expect(ssh.version).toBe("8.9p1");
  });

  it("knows whether the host answered at all", () => {
    expect(hostIsUp(NMAP_XML)).toBe(true);
    expect(hostIsUp('<host><status state="down"/></host>')).toBe(false);
  });

  it("returns nothing rather than guessing at a document it cannot read", () => {
    // A parser that invents findings from unexpected input is worse than one
    // that finds none, because nobody checks a result that looks plausible.
    expect(parseNmapXml("")).toEqual([]);
    expect(parseNmapXml("<html>not nmap</html>")).toEqual([]);
    expect(parseNmapXml("nmap: command not found")).toEqual([]);
  });
});

describe("3.15 ports become ranked findings", () => {
  const findings = findingsFromPorts("192.168.1.10", parseNmapXml(NMAP_XML));

  it("rates an exposed Redis above an exposed telnet", () => {
    // Redis has historically shipped with no authentication at all, so
    // reaching it IS the breach. Telnet is unencrypted, which is bad and
    // still requires somebody on the path.
    const redis = findings.find((f) => f.finding.includes("Redis"))!;
    const telnet = findings.find((f) => f.finding.includes("Telnet"))!;

    expect(redis.severity).toBe("Critical");
    expect(telnet.severity).toBe("Medium");
  });

  it("reports an ordinary port as inventory, not as a problem", () => {
    // An operator asked what is listening. A scan that hides two thirds of
    // its answer is not a scan, but SSH on 22 is not a finding either.
    const ssh = findings.find((f) => f.finding.includes("22/tcp"))!;
    expect(ssh.severity).toBe("Informational");
    expect(ssh.finding).toContain("OpenSSH 8.9p1");
  });

  it("marks observed ports as certain, because a handshake completed", () => {
    // Same class of evidence as a key matching a published issuer prefix,
    // and stronger than anything a model says.
    expect(findings.every((f) => f.confidence === "certain")).toBe(true);
    expect(findings.every((f) => f.detector === "scanner")).toBe(true);
  });

  it("names the host and port so a finding can be acted on", () => {
    expect(findings.every((f) => f.affectedCode?.startsWith("192.168.1.10:"))).toBe(true);
  });
});

describe("3.15 nikto output is treated as the guesswork it is", () => {
  const NIKTO = `- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          192.168.1.10
+ Server: Apache/2.4.52 (Ubuntu)
+ /: The anti-clickjacking X-Frame-Options header is not present.
+ /: The X-Content-Type-Options header is not set.
+ /admin/: This might be interesting.
+ 8074 requests: 0 error(s) and 3 item(s) reported on remote host
+ End Time:           2026-09-03 22:00:00 (GMT0) (60 seconds)
---------------------------------------------------------------------------`;

  it("keeps the findings and drops the banner lines", () => {
    const findings = findingsFromNikto("192.168.1.10", NIKTO);
    const text = findings.map((f) => f.finding);

    expect(text).toContain("/: The anti-clickjacking X-Frame-Options header is not present.");
    expect(text).toContain("/admin/: This might be interesting.");

    expect(text.some((t) => t.startsWith("Target IP"))).toBe(false);
    expect(text.some((t) => t.startsWith("Server:"))).toBe(false);
    expect(text.some((t) => t.startsWith("End Time"))).toBe(false);
  });

  it("marks them probable, not certain", () => {
    // NOT BECAUSE A PROGRAM IS LESS TRUSTWORTHY THAN A PERSON, but because
    // nikto reports what MIGHT be there from paths and headers, and a large
    // fraction of any run is wrong. Treating its output as fact because it
    // came from a tool rather than a model would be the same mistake in a
    // different hat.
    const findings = findingsFromNikto("192.168.1.10", NIKTO);
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.every((f) => f.confidence === "probable")).toBe(true);
  });

  it("cannot block a merge, however many items it reports", async () => {
    const { blocksMerge } = await import("../../lib/risk.js");
    const findings = findingsFromNikto("192.168.1.10", NIKTO);
    expect(findings.some(blocksMerge)).toBe(false);
  });
});
