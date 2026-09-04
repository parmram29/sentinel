/**
 * KEV and NVD reach a finding, and cannot break one (3.11, 3.12).
 *
 * WHY A REAL HTTP SERVER FOR NVD
 *   The same argument audit-e2e and malformed-report make. The behaviour
 *   under test is what happens on a 403, a timeout, and a shape that
 *   changed, and a hand-stubbed fetch tests the stub. This speaks the real
 *   wire format over a socket.
 *
 * WHY THE FAILURE CASES OUTNUMBER THE SUCCESS CASE
 *   NVD has had multi-day outages and rate limits aggressively. An
 *   enrichment that can fail an audit is worse than no enrichment, so most
 *   of this file is about the audit surviving.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import fs from "node:fs";
import path from "node:path";
import express from "express";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

const SCRATCH = path.join(process.cwd(), "node_modules", ".cache", "kev-test");

let nvd: Server;
let nvdCalls = 0;
/** What the mock NVD does next. */
let nvdMode: "ok" | "rateLimited" | "unknownCve" | "v2only" = "ok";

beforeAll(async () => {
  const mock = express();

  mock.get("/rest/json/cves/2.0", (req, res) => {
    nvdCalls++;

    if (nvdMode === "rateLimited") return res.status(403).send("rate limited");

    if (nvdMode === "unknownCve") return res.json({ vulnerabilities: [] });

    if (nvdMode === "v2only")
      return res.json({
        vulnerabilities: [
          {
            cve: {
              id: req.query.cveId,
              metrics: {
                cvssMetricV2: [{ cvssData: { vectorString: "AV:N/AC:L/Au:N/C:P/I:P/A:P" } }],
              },
            },
          },
        ],
      });

    return res.json({
      vulnerabilities: [
        {
          cve: {
            id: req.query.cveId,
            metrics: {
              cvssMetricV31: [
                {
                  cvssData: {
                    vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    baseScore: 9.8,
                  },
                },
              ],
            },
          },
        },
      ],
    });
  });

  nvd = mock.listen(0, "127.0.0.1");
  await new Promise((r) => nvd.once("listening", r));
  const port = (nvd.address() as AddressInfo).port;

  process.env.NVD_BASE_URL = `http://127.0.0.1:${port}/rest/json/cves/2.0`;
  // No pacing in tests. The real 700ms exists for NVD's rate limit, and
  // paying it here would add seconds to the suite for nothing.
  process.env.NVD_GAP_MS = "0";

  fs.mkdirSync(SCRATCH, { recursive: true });
});

afterAll(async () => {
  await new Promise((r) => nvd.close(r));
  fs.rmSync(SCRATCH, { recursive: true, force: true });
});

beforeEach(async () => {
  delete process.env.KEV_PATH;
  nvdCalls = 0;
  nvdMode = "ok";
  delete process.env.NVD_API_KEY;
  const { resetNvd } = await import("../03-detect/nvd.js");
  resetNvd();
});

describe("3.12 NVD is off unless a key is configured", () => {
  it("makes no request at all without one", async () => {
    // THE DEFAULT THAT MATTERS. NVD allows about 5 requests per 30 seconds
    // anonymously, so a lockfile with 40 vulnerable packages would blow
    // through the limit and turn a working audit into a slow one that ends
    // in 403s. Absent is a better default than present and failing.
    const { nvdEnabled, nvdVector } = await import("../03-detect/nvd.js");

    expect(nvdEnabled()).toBe(false);
    expect(await nvdVector("CVE-2021-44228")).toBe(null);
    expect(nvdCalls).toBe(0);
  });

  it("fetches the vector once a key is set", async () => {
    process.env.NVD_API_KEY = "test-key";
    const { nvdVector } = await import("../03-detect/nvd.js");

    expect(await nvdVector("CVE-2021-44228")).toBe(
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    );
    expect(nvdCalls).toBe(1);
  });
});

describe("3.12 NVD failures never reach the caller", () => {
  it("returns null on a rate limit rather than throwing", async () => {
    process.env.NVD_API_KEY = "test-key";
    nvdMode = "rateLimited";
    const { nvdVector } = await import("../03-detect/nvd.js");

    await expect(nvdVector("CVE-2021-44228")).resolves.toBe(null);
  });

  it("does not cache a rate limit as a miss", async () => {
    // THE SUBTLE ONE. A 403 is about this moment, not about this CVE.
    // Caching it would poison the answer for the rest of the process, so a
    // brief rate limit early in a large lockfile would silently disable
    // enrichment for every package after it.
    process.env.NVD_API_KEY = "test-key";
    const { nvdVector } = await import("../03-detect/nvd.js");

    nvdMode = "rateLimited";
    expect(await nvdVector("CVE-2021-44228")).toBe(null);

    nvdMode = "ok";
    expect(await nvdVector("CVE-2021-44228")).toContain("CVSS:3.1");
    expect(nvdCalls).toBe(2);
  });

  it("caches a genuine miss, so the rate limit is not spent twice", async () => {
    // The opposite case, and it must behave the opposite way. A CVE NVD does
    // not have will still not have it in four seconds.
    process.env.NVD_API_KEY = "test-key";
    nvdMode = "unknownCve";
    const { nvdVector } = await import("../03-detect/nvd.js");

    expect(await nvdVector("CVE-2021-44228")).toBe(null);
    expect(await nvdVector("CVE-2021-44228")).toBe(null);
    expect(nvdCalls).toBe(1);
  });

  it("ignores a CVSS v2 vector rather than mis-scoring it", async () => {
    // L.9 implements the v3 formula. A v2 vector through it yields a number
    // in range that is not the score, and nothing downstream could tell.
    process.env.NVD_API_KEY = "test-key";
    nvdMode = "v2only";
    const { nvdVector } = await import("../03-detect/nvd.js");

    expect(await nvdVector("CVE-2021-44228")).toBe(null);
  });

  it("refuses to ask about something that is not a CVE id", async () => {
    process.env.NVD_API_KEY = "test-key";
    const { nvdVector } = await import("../03-detect/nvd.js");

    expect(await nvdVector("GHSA-jfh8-c2jp-5v3q")).toBe(null);
    expect(await nvdVector("../../etc/passwd")).toBe(null);
    expect(nvdCalls).toBe(0);
  });
});

describe("3.11 the KEV catalogue", () => {
  /**
   * THESE TESTS USED TO READ THE REAL data/kev.json, AND CI WENT RED FOR IT.
   *
   *   Two of them asserted that a known CVE returned nothing, which was true
   *   only while the repository had no snapshot. The first person to follow
   *   the documentation and run `npm run kev` committed the catalogue,
   *   Log4Shell was in it, and the build broke on code nobody had touched.
   *
   *   The tests were checking the filesystem rather than the behaviour.
   *   KEV_PATH now points them at a file they wrote themselves, so each one
   *   states its own premise instead of inheriting the working directory's.
   */
  async function withSnapshot(name: string, contents: string) {
    const file = path.join(SCRATCH, name);
    fs.writeFileSync(file, contents);
    process.env.KEV_PATH = file;
    const kev = await import("../03-detect/kev.js");
    kev.resetKev();
    return kev;
  }

  const CATALOGUE = JSON.stringify({
    catalogVersion: "2026.09.01",
    dateReleased: "2026-09-01T12:00:00.000Z",
    vulnerabilities: [
      {
        cveID: "CVE-2021-44228",
        vendorProject: "Apache",
        product: "Log4j2",
        vulnerabilityName: "Apache Log4j2 Remote Code Execution",
        dateAdded: "2021-12-10",
        dueDate: "2021-12-24",
        requiredAction: "Apply updates per vendor instructions.",
        knownRansomwareCampaignUse: "Known",
      },
    ],
  });

  it("reports no signal when there is no snapshot", async () => {
    // A fresh clone has no snapshot and must audit correctly. This is
    // enrichment, not a dependency.
    process.env.KEV_PATH = path.join(SCRATCH, "does-not-exist.json");
    const kev = await import("../03-detect/kev.js");
    kev.resetKev();

    expect(kev.kevCatalogue()).toBe(null);
    expect(kev.kevEntryFor("CVE-2021-44228")).toBe(null);
  });

  it("finds a catalogued CVE, whatever case it is written in", async () => {
    const kev = await withSnapshot("good.json", CATALOGUE);

    const entry = kev.kevEntryFor("cve-2021-44228");
    expect(entry?.product).toBe("Log4j2");
    expect(entry?.dueDate).toBe("2021-12-24");
    // CISA writes "Known"/"Unknown" here rather than a boolean, and reading
    // that string as truthy would mark every entry as ransomware.
    expect(entry?.ransomware).toBe(true);
  });

  it("returns nothing for a CVE that is not catalogued", async () => {
    const kev = await withSnapshot("good2.json", CATALOGUE);
    expect(kev.kevEntryFor("CVE-2019-0708")).toBe(null);
  });

  it("survives a corrupt snapshot instead of crashing the server", async () => {
    // Written by a script that could have been handed a captive portal page.
    // A detector that throws on load takes the whole process down at import.
    const warnings: string[] = [];
    const realWarn = console.warn;
    console.warn = (...args: unknown[]) => warnings.push(args.join(" "));

    try {
      const kev = await withSnapshot("broken.json", "<html>not json</html>");
      expect(kev.kevEntryFor("CVE-2021-44228")).toBe(null);
    } finally {
      console.warn = realWarn;
    }

    // A MISSING snapshot is silent; a CORRUPT one is not. It means the
    // refresh script wrote something wrong, and staying quiet would let the
    // signal disappear without anybody noticing it had.
    expect(warnings.join("\n")).toContain("could not be parsed");
  });
});

describe("3.11 KEV changes the ranking, not just the text", () => {
  it("doubles exposure for an actively exploited finding", async () => {
    const { scoreFinding } = await import("../../lib/risk.js");

    const base = {
      finding: "vulnerable dependency",
      domain: "Vulnerable Dependency",
      severity: "High",
      remediation: "upgrade",
      detector: "dependency" as const,
      confidence: "certain" as const,
    };

    const quiet = scoreFinding(base);
    const exploited = scoreFinding({ ...base, knownExploited: true });

    expect(exploited.score).toBeCloseTo(quiet.score * 2, 6);
    expect(exploited.explanation).toContain("actively exploited");
    expect(quiet.explanation).not.toContain("actively exploited");
  });

  it("does not let the catalogue outrank the severity scale", async () => {
    // THE DELIBERATE CEILING. Impact quadruples per severity step, so a
    // multiplier above 4 would mean CISA's list silently overriding severity
    // altogether. At 2x an exploited HIGH beats a quiet HIGH and still loses
    // to a CRITICAL, which is the intended relationship.
    const { scoreFinding } = await import("../../lib/risk.js");

    const base = {
      finding: "x",
      domain: "Vulnerable Dependency",
      remediation: "y",
      detector: "dependency" as const,
      confidence: "certain" as const,
    };

    const exploitedHigh = scoreFinding({ ...base, severity: "High", knownExploited: true });
    const quietCritical = scoreFinding({ ...base, severity: "Critical" });
    const quietHigh = scoreFinding({ ...base, severity: "High" });

    expect(exploitedHigh.score).toBeGreaterThan(quietHigh.score);
    expect(exploitedHigh.score).toBeLessThan(quietCritical.score);
  });
});
