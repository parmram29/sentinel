/**
 * Host installed-package advisories (3.18).
 *
 * ON THE MOCK
 *   Like the lockfile scanner (3.11), the OSV round trip runs against a local
 *   server speaking the OSV wire format, not against api.osv.dev - a test that
 *   depends on a third party fails when the third party is slow, and one that
 *   asserts on live advisory data breaks when a new advisory is published.
 *
 * WHAT THESE PIN
 *   The parsers, which turn pip's and npm's real output into the shape the OSV
 *   pipeline wants; the gating, which must send nothing until DEPENDENCY_SCAN
 *   is set; the gap reporting, which must make an unread package list visible
 *   rather than silent; and the full path, which must attribute a host package
 *   vulnerability to the "host" detector even though the CWE matches a
 *   dependency finding.
 */
import express from "express";
import type { Server } from "http";
import type { AddressInfo } from "net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { parsePipList, parseNpmGlobal } from "../03-detect/host/packages.js";
import type { HostFacts, ProbeResult } from "../03-detect/host/facts.js";

let osv: Server;

beforeAll(async () => {
  const app = express();
  app.use(express.json());

  app.post("/v1/querybatch", (req, res) => {
    res.json({
      results: req.body.queries.map((q: any) =>
        q.package.name === "requests" && q.version === "2.19.0"
          ? { vulns: [{ id: "GHSA-x84v-xcm2-53pg" }] }
          : {},
      ),
    });
  });

  app.get("/v1/vulns/:id", (_req, res) => {
    res.json({
      id: "GHSA-x84v-xcm2-53pg",
      aliases: ["CVE-2018-18074"],
      summary: "Credential leak in requests",
      database_specific: { severity: "HIGH" },
      affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "2.20.0" }] }] }],
    });
  });

  osv = app.listen(0, "127.0.0.1");
  await new Promise((r) => osv.once("listening", r));
  process.env.OSV_BASE_URL = `http://127.0.0.1:${(osv.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => osv.close(() => r()));
});

beforeEach(() => {
  vi.resetModules();
});

/** Load the scanner with DEPENDENCY_SCAN forced, since it reads at import. */
async function loadScanner(enabled: boolean) {
  process.env.DEPENDENCY_SCAN = enabled ? "true" : "false";
  vi.resetModules();
  return import("../03-detect/host/packages.js");
}

/** A HostFacts with only the package probes set; the rest is unused here. */
function factsWith(pip: ProbeResult<string>, npm: ProbeResult<string>): HostFacts {
  const absent = { status: "absent" as const };
  return {
    identity: { id: "kali", versionId: "", prettyName: "", kernel: "", arch: "x64", container: false },
    sshdConfig: absent,
    passwd: absent,
    sockets: absent,
    firewall: absent,
    packages: absent,
    pip,
    npmGlobal: npm,
    fileModes: [],
    unreadableFiles: [],
  };
}

describe("3.18 parsing installed package lists", () => {
  it("reads pip3 list --format=json", () => {
    const deps = parsePipList('[{"name":"requests","version":"2.19.0"},{"name":"flask","version":"3.0.0"}]');
    expect(deps).toHaveLength(2);
    expect(deps[0]).toMatchObject({ name: "requests", version: "2.19.0", ecosystem: "PyPI" });
  });

  it("reads npm ls -g --json", () => {
    const deps = parseNpmGlobal('{"dependencies":{"npm":{"version":"10.0.0"},"typescript":{"version":"5.4.0"}}}');
    expect(deps).toHaveLength(2);
    expect(deps.find((d) => d.name === "typescript")).toMatchObject({ version: "5.4.0", ecosystem: "npm" });
  });

  it("returns nothing for junk rather than throwing", () => {
    // A probe can return an error page or a truncated stream. Losing the whole
    // audit over that is worse than checking no packages.
    expect(parsePipList("not json")).toEqual([]);
    expect(parseNpmGlobal("<html>error</html>")).toEqual([]);
    expect(parseNpmGlobal('{"no":"dependencies key"}')).toEqual([]);
  });
});

describe("3.18 the consent gate", () => {
  it("sends nothing to OSV when DEPENDENCY_SCAN is off", async () => {
    const { scanHostPackages } = await loadScanner(false);
    const facts = factsWith(
      { status: "ok", value: '[{"name":"requests","version":"2.19.0"}]' },
      { status: "absent" },
    );
    const result = await scanHostPackages(facts);
    expect(result.findings).toEqual([]);
    expect(result.checked).toBe(0);
    // and it says so, rather than looking like a clean result
    expect(result.gaps.some((g) => /DEPENDENCY_SCAN/.test(g.why))).toBe(true);
  });
});

describe("3.18 reporting what could not be checked", () => {
  it("records an unread package list as a gap", async () => {
    const { scanHostPackages } = await loadScanner(true);
    const facts = factsWith(
      { status: "denied", note: "pip3 needs root" },
      { status: "ok", value: '{"dependencies":{}}' },
    );
    const result = await scanHostPackages(facts);
    expect(result.gaps.some((g) => g.what === "installed pip packages")).toBe(true);
  });
});

describe("3.18 the full path against OSV", () => {
  it("attributes a vulnerable installed package to the host detector", async () => {
    const { scanHostPackages } = await loadScanner(true);
    const facts = factsWith(
      { status: "ok", value: '[{"name":"requests","version":"2.19.0"}]' },
      { status: "ok", value: '{"dependencies":{}}' },
    );
    const result = await scanHostPackages(facts);
    expect(result.checked).toBe(1);
    expect(result.findings).toHaveLength(1);
    const f = result.findings[0];
    expect(f.detector).toBe("host");
    expect(f.confidence).toBe("certain");
    expect(f.cwe).toBe("CWE-1395");
    expect(f.finding).toContain("CVE-2018-18074");
    // the remediation names the manager, not a manifest override
    expect(f.remediation).toContain("pip");
  });
});
