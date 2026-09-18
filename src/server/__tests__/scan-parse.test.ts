/**
 * Scanner output becomes findings (3.15).
 *
 * TWO KINDS OF FIXTURE, AND THE DIFFERENCE IS THE POINT
 *   The SYNTHETIC fixtures (eval/scan-fixtures/*-synthetic.*) are structurally
 *   faithful samples written from the documented nmap/nikto formats, not
 *   captured from a run. They drive the exact-assertion tests below - known
 *   ports, known services, known severities - and prove the parser's logic
 *   against a document whose answer we already know. They do NOT prove it
 *   handles what a real nmap on your machine emits.
 *
 *   The REAL fixtures (eval/scan-fixtures/*-real.*) are captured from an actual
 *   tool run. Until one is dropped in they say PLACEHOLDER and the structural
 *   test at the bottom skips itself, because a parser that has quietly stopped
 *   matching looks identical to a clean host - the worst failure a scanner has,
 *   and the one a synthetic sample cannot catch.
 *
 *   RESUME(scan-fixtures) KNOWN
 *     nmap-real.xml is now a real capture (nmap 7.98 against scanme.nmap.org)
 *     and the nmap structural test runs green - the parser matches genuine
 *     output, not just the synthetic sample. nikto-real.txt is still a
 *     PLACEHOLDER; drop a real `nikto -host ...` capture in and its structural
 *     test activates too. See eval/scan-fixtures/README.md.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  findingsFromNikto,
  findingsFromPorts,
  hostIsUp,
  parseNmapXml,
} from "../03-detect/scan-parse.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.resolve(HERE, "../../../eval/scan-fixtures");
const read = (name: string) => readFileSync(path.join(FIXTURES, name), "utf8");

const NMAP_XML = read("nmap-synthetic.xml");
const NIKTO = read("nikto-synthetic.txt");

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

// ---------------------------------------------------------------------------
// The half a synthetic sample cannot prove: does the parser match REAL output?
// These skip until eval/scan-fixtures/*-real.* are replaced with a capture.
// ---------------------------------------------------------------------------
const NMAP_REAL = read("nmap-real.xml");
const NIKTO_REAL = read("nikto-real.txt");
const hasRealNmap = !NMAP_REAL.includes("PLACEHOLDER");
const hasRealNikto = !NIKTO_REAL.includes("PLACEHOLDER");

describe("3.15 against a REAL capture", () => {
  it.skipIf(!hasRealNmap)("parses real nmap XML into well-formed port findings", () => {
    const ports = parseNmapXml(NMAP_REAL);
    // The one invariant a real capture proves and a synthetic one cannot: the
    // parser still matches. A host you scanned that HAS services must not come
    // back empty - that silent zero is the failure this test exists to catch.
    expect(ports.length).toBeGreaterThan(0);

    const findings = findingsFromPorts("real-host", ports);
    expect(findings.length).toBeGreaterThan(0);
    for (const f of findings) {
      expect(f.detector).toBe("scanner");
      expect(f.confidence).toBe("certain");
      expect(f.affectedCode).toContain("real-host:");
    }
  });

  it.skipIf(!hasRealNikto)("parses a real nikto run into well-formed probable findings", () => {
    // A clean host may report nothing, so this does not demand findings - only
    // that whatever comes back is shaped like every other scanner finding.
    const findings = findingsFromNikto("real-host", NIKTO_REAL);
    for (const f of findings) {
      expect(f.detector).toBe("scanner");
      expect(f.confidence).toBe("probable");
    }
  });
});
