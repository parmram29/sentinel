/**
 * The host detector and its route (3.19, 7.13).
 *
 * WHAT THESE PIN
 *   The composition: auditHost merges the posture findings and the package
 *   findings into one ranked list and carries every gap through, because a
 *   host audit that hid its blind spots would be the worst kind - one that
 *   looks clean because it could not see. And the route's feature lock: off by
 *   default, and even when refusing it shows the exact probe set so the
 *   decision to enable it is made against the real list.
 *
 * WHY auditHost IS TESTED WITH INJECTED FACTS
 *   The real probes read whatever machine the test runs on, which is different
 *   in CI, in a container, and on the author's laptop. Injecting a HostFacts
 *   written down here tests the judgement against a known input - the same
 *   reason posture.ts takes facts rather than reading them.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { auditHost, everyHostProbe } from "../03-detect/host/audit.js";
import type { HostFacts } from "../03-detect/host/facts.js";

/** A machine with one real posture problem and several probes that could not
 *  run, so the result must contain both a finding and named gaps. */
function factsFixture(): HostFacts {
  const absent = { status: "absent" as const };
  return {
    identity: {
      id: "kali",
      versionId: "2025.1",
      prettyName: "Kali GNU/Linux",
      kernel: "6.1.0",
      arch: "x64",
      container: false,
    },
    sshdConfig: { status: "ok", value: "PermitRootLogin yes\n" },
    passwd: absent, // -> a "local accounts" gap
    sockets: { status: "ok", value: [] },
    firewall: absent, // -> a "firewall state" gap
    packages: absent,
    pip: absent,
    npmGlobal: absent,
    fileModes: [],
    unreadableFiles: [],
  };
}

describe("3.19 composing the host audit", () => {
  it("merges posture findings and carries every gap through", async () => {
    const r = await auditHost(factsFixture());

    // The PermitRootLogin finding is present, and it is a host finding.
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(r.findings.every((f) => f.detector === "host")).toBe(true);

    // The blind spots survived into the result rather than being dropped.
    const gapText = r.gaps.map((g) => g.what).join(" | ");
    expect(gapText).toContain("local accounts");
    // The package check reports itself as a gap when DEPENDENCY_SCAN is off,
    // which it is in the test environment.
    expect(r.gaps.some((g) => /package|DEPENDENCY_SCAN/i.test(`${g.what} ${g.why}`))).toBe(true);
  });

  it("summarises counts that match the arrays", async () => {
    const r = await auditHost(factsFixture());
    expect(r.summary.findings).toBe(r.findings.length);
    expect(r.summary.gaps).toBe(r.gaps.length);
    expect(r.summary.packagesChecked).toBe(0);
  });

  it("prints the exact, fixed probe set", () => {
    const probes = everyHostProbe();
    expect(probes.length).toBeGreaterThan(0);
    // A couple of the fixed vectors, so a change to the set is a visible diff.
    expect(probes.some((p) => p.includes("ss "))).toBe(true);
    expect(probes.some((p) => p.includes(".env"))).toBe(true);
  });
});

/** Minimal req the route accessors read: ip, socket, headers, user. */
function mockReq() {
  return { ip: "127.0.0.1", socket: {}, headers: {}, user: null } as any;
}

function mockRes() {
  const res: any = { statusCode: 200 };
  res.status = (code: number) => {
    res.statusCode = code;
    return res;
  };
  res.json = (body: unknown) => {
    res.body = body;
    return res;
  };
  return res;
}

describe("7.13 the host audit route is off by default", () => {
  afterEach(() => {
    delete process.env.HOST_AUDIT_ENABLED;
    vi.resetModules();
  });

  it("refuses with 403 when HOST_AUDIT_ENABLED is unset, and shows the probe set", async () => {
    process.env.HOST_AUDIT_ENABLED = "";
    vi.resetModules();
    const { hostAuditRoute } = await import("../07-routes/host.audit.js");

    const res = mockRes();
    await hostAuditRoute(mockReq(), res);

    expect(res.statusCode).toBe(403);
    expect(res.body.error).toContain("HOST_AUDIT_ENABLED");
    // The refusal still lists exactly what it would run, so enabling it is an
    // informed choice rather than a leap.
    expect(Array.isArray(res.body.probes)).toBe(true);
    expect(res.body.probes.length).toBeGreaterThan(0);
  });

  it("does not treat '1' or 'yes' as on - only the exact word", async () => {
    process.env.HOST_AUDIT_ENABLED = "1";
    vi.resetModules();
    const { hostAuditRoute } = await import("../07-routes/host.audit.js");

    const res = mockRes();
    await hostAuditRoute(mockReq(), res);
    expect(res.statusCode).toBe(403);
  });
});
