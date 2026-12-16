/**
 * Lockfile parsing and dependency advisories (sections 3.10 and 3.11).
 *
 * ON THE MOCK
 *   OSV is reached over the network, so these run against a local server
 *   speaking the same wire format rather than against api.osv.dev. That is
 *   deliberate beyond convenience: a test that depends on a third party is a
 *   test that fails when the third party is slow, and one that asserts on
 *   live advisory data is a test that breaks when a new advisory is
 *   published for a package it happened to name.
 *
 *   What the mock cannot prove is that OSV's real responses look like this.
 *   The shapes below are taken from the published OSV schema, and the live
 *   call is worth confirming once by hand with DEPENDENCY_SCAN=true.
 */
import express from "express";
import type { Server } from "http";
import type { AddressInfo } from "net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  parseNpmLock,
  parsePipRequirements,
  lockfileKind,
} from "../03-detect/lockfile.js";

let osv: Server;
let batchCalls: any[] = [];

beforeAll(async () => {
  const app = express();
  app.use(express.json());

  app.post("/v1/querybatch", (req, res) => {
    batchCalls.push(req.body);
    res.json({
      results: req.body.queries.map((q: any) =>
        q.package.name === "lodash" && q.version === "4.17.15"
          ? { vulns: [{ id: "GHSA-p6mc-m468-83gg" }] }
          : {},
      ),
    });
  });

  app.get("/v1/vulns/:id", (_req, res) => {
    res.json({
      id: "GHSA-p6mc-m468-83gg",
      aliases: ["CVE-2020-8203"],
      summary: "Prototype pollution in lodash",
      database_specific: { severity: "HIGH" },
      affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.19" }] }] }],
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
  batchCalls = [];
  vi.resetModules();
});

/** Load the module with DEPENDENCY_SCAN forced on, since it reads at import. */
async function loadScanner(enabled = true) {
  process.env.DEPENDENCY_SCAN = enabled ? "true" : "false";
  vi.resetModules();
  return import("../03-detect/dependency.js");
}

describe("3.10 recognising a lockfile", () => {
  it("knows the ones it can parse", () => {
    expect(lockfileKind("package-lock.json")).toBe("npm");
    expect(lockfileKind("app/package-lock.json")).toBe("npm");
    expect(lockfileKind("requirements.txt")).toBe("pip");
    expect(lockfileKind("requirements-dev.txt")).toBe("pip");
  });

  it("does not claim the ones it cannot", () => {
    // A parser that half works is worse than one honestly missing: it
    // reports a subset while looking complete.
    expect(lockfileKind("yarn.lock")).toBeNull();
    expect(lockfileKind("Cargo.lock")).toBeNull();
    expect(lockfileKind("package.json")).toBeNull();
  });
});

describe("3.10 package-lock.json", () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { name: "app", dependencies: { express: "^4.18.0" } },
      "node_modules/express": { version: "4.21.2" },
      "node_modules/lodash": { version: "4.17.15" },
      "node_modules/@scope/thing": { version: "1.2.3" },
      "node_modules/express/node_modules/debug": { version: "2.6.9" },
    },
  });

  it("reads exact versions, not the manifest's wishes", () => {
    const { dependencies } = parseNpmLock(lock);
    const express = dependencies.find((d) => d.name === "express");
    expect(express?.version).toBe("4.21.2");
  });

  it("keeps scoped names whole", () => {
    const { dependencies } = parseNpmLock(lock);
    expect(dependencies.map((d) => d.name)).toContain("@scope/thing");
  });

  it("finds nested transitive packages", () => {
    // The majority of an install is transitive, appears in no manifest, and
    // is where advisories usually land.
    const { dependencies } = parseNpmLock(lock);
    const debug = dependencies.find((d) => d.name === "debug");
    expect(debug?.version).toBe("2.6.9");
    expect(debug?.transitive).toBe(true);
  });

  it("marks a package the manifest asked for as direct", () => {
    const { dependencies } = parseNpmLock(lock);
    expect(dependencies.find((d) => d.name === "express")?.transitive).toBe(false);
  });

  it("does not count the project itself as its own dependency", () => {
    const { dependencies } = parseNpmLock(lock);
    expect(dependencies.map((d) => d.name)).not.toContain("app");
  });

  it("skips workspace links, which are listed twice", () => {
    const withLink = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "root" },
        "node_modules/pkg": { link: true, resolved: "packages/pkg" },
        "packages/pkg": { name: "pkg", version: "1.0.0" },
      },
    });
    const { dependencies } = parseNpmLock(withLink);
    expect(dependencies.filter((d) => d.name === "pkg")).toHaveLength(1);
  });

  it("keeps two versions of one package as two things to check", () => {
    // One can be vulnerable while the other is not, so the name alone is not
    // the identity.
    const twice = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "root" },
        "node_modules/semver": { version: "5.7.1" },
        "node_modules/a/node_modules/semver": { version: "7.5.4" },
      },
    });
    const { dependencies } = parseNpmLock(twice);
    expect(dependencies.filter((d) => d.name === "semver")).toHaveLength(2);
  });

  it("says so when the lockfile is too old to read", () => {
    const v1 = JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1" } } });
    const { dependencies, skipped } = parseNpmLock(v1);
    expect(dependencies).toEqual([]);
    expect(skipped[0].reason).toMatch(/v2 or later/);
  });

  it("does not throw on a truncated file", () => {
    const { dependencies, skipped } = parseNpmLock("{ not json");
    expect(dependencies).toEqual([]);
    expect(skipped[0].reason).toMatch(/valid JSON/);
  });
});

describe("3.10 requirements.txt", () => {
  it("takes pinned versions", () => {
    const { dependencies } = parsePipRequirements("django==4.2.7\nrequests==2.31.0");
    expect(dependencies).toEqual([
      { name: "django", version: "4.2.7", ecosystem: "PyPI", transitive: false },
      { name: "requests", version: "2.31.0", ecosystem: "PyPI", transitive: false },
    ]);
  });

  it("strips extras, which name the same distribution", () => {
    const { dependencies } = parsePipRequirements("requests[security]==2.31.0");
    expect(dependencies[0].name).toBe("requests");
  });

  it("ignores environment markers, which do not change the version", () => {
    const { dependencies } = parsePipRequirements(
      'tomli==2.0.1 ; python_version < "3.11"',
    );
    expect(dependencies[0].version).toBe("2.0.1");
  });

  it("does not swallow an inline comment into the version", () => {
    const { dependencies } = parsePipRequirements("flask==3.0.0  # pinned by hand");
    expect(dependencies[0].version).toBe("3.0.0");
  });

  it("refuses to guess at a range", () => {
    // Guessing means reporting a finding about a version that may not be
    // installed anywhere.
    const { dependencies, skipped } = parsePipRequirements("requests>=2.0");
    expect(dependencies).toEqual([]);
    expect(skipped[0].reason).toMatch(/not pinned/);
  });

  it("reports what it skipped rather than dropping it silently", () => {
    const { skipped } = parsePipRequirements(
      ["-r base.txt", "--index-url https://pypi.org/simple", "git+https://x/y.git"].join("\n"),
    );
    expect(skipped).toHaveLength(3);
  });

  it("skips blank lines and comments without complaint", () => {
    const { dependencies, skipped } = parsePipRequirements("\n# deps\n\nflask==3.0.0\n");
    expect(dependencies).toHaveLength(1);
    expect(skipped).toEqual([]);
  });
});

describe("3.11 advisories", () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { name: "app", dependencies: { lodash: "^4.17.0" } },
      "node_modules/lodash": { version: "4.17.15" },
      "node_modules/express": { version: "4.21.2" },
    },
  });

  it("reports a known-vulnerable package with certainty", async () => {
    const { scanDependencies } = await loadScanner();
    const result = await scanDependencies("package-lock.json", lock);

    expect(result.findings).toHaveLength(1);
    const [f] = result.findings;
    expect(f.detector).toBe("dependency");
    expect(f.confidence).toBe("certain");
    expect(f.cwe).toBe("CWE-1395");
    expect(f.severity).toBe("High");
  });

  it("prefers the CVE, which can be looked up anywhere", async () => {
    const { scanDependencies } = await loadScanner();
    const { findings } = await scanDependencies("package-lock.json", lock);
    expect(findings[0].finding).toContain("CVE-2020-8203");
  });

  it("names the version that fixes it", async () => {
    const { scanDependencies } = await loadScanner();
    const { findings } = await scanDependencies("package-lock.json", lock);
    expect(findings[0].remediation).toContain("4.17.19");
  });

  it("carries the same fix as structured data, not just prose", async () => {
    // 7.15 (auto-remediation PRs) acts on this field directly rather than
    // parsing "Upgrade lodash to 4.17.19" back out of the finding text.
    const { scanDependencies } = await loadScanner();
    const { remediations } = await scanDependencies("package-lock.json", lock);

    expect(remediations).toEqual([
      {
        package: "lodash",
        ecosystem: "npm",
        currentVersion: "4.17.15",
        fixedVersion: "4.17.19",
        transitive: false,
        advisoryId: "CVE-2020-8203",
      },
    ]);
  });

  it("says nothing about the packages with no advisories", async () => {
    const { scanDependencies } = await loadScanner();
    const { findings, checked } = await scanDependencies("package-lock.json", lock);
    expect(checked).toBe(2);
    expect(findings.map((f) => f.affectedCode)).toEqual(["lodash@4.17.15"]);
  });

  it("sends names and versions, and nothing else", async () => {
    // The dependency list identifies somebody's stack. Sending the lockfile,
    // a path, or a repository name would leak more than the check needs.
    const { scanDependencies } = await loadScanner();
    await scanDependencies("package-lock.json", lock);

    const sent = JSON.stringify(batchCalls[0]);
    expect(batchCalls[0].queries[0]).toEqual({
      package: { name: "lodash", ecosystem: "npm" },
      version: "4.17.15",
    });
    expect(sent).not.toContain("package-lock.json");
    expect(sent).not.toContain("node_modules");
  });

  it("is off unless switched on", async () => {
    const { scanDependencies } = await loadScanner(false);
    const result = await scanDependencies("package-lock.json", lock);

    expect(result.findings).toEqual([]);
    expect(batchCalls).toHaveLength(0);
  });

  it("survives OSV being unreachable", async () => {
    // An audit that fails entirely because a third party is down would be a
    // worse tool than one that says nothing about dependencies.
    const good = process.env.OSV_BASE_URL;
    process.env.OSV_BASE_URL = "http://127.0.0.1:1";

    const { scanDependencies } = await loadScanner();
    const result = await scanDependencies("package-lock.json", lock);

    expect(result.findings).toEqual([]);
    process.env.OSV_BASE_URL = good;
  });

  it("ignores a file that is not a lockfile", async () => {
    const { scanDependencies } = await loadScanner();
    const result = await scanDependencies("index.js", "const a = 1;");
    expect(result.findings).toEqual([]);
    expect(batchCalls).toHaveLength(0);
  });
});
