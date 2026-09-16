/**
 * The host checks (3.17), against fixtures rather than against this machine.
 *
 * WHY NOT RUN THE REAL PROBES
 *   A test that reads /etc/ssh/sshd_config passes or fails for reasons nobody
 *   chose: CI has no sshd, the Kali laptop has one configured differently,
 *   and a container has neither. Worse, the interesting cases are the broken
 *   ones, and a test cannot break the machine it is running on to produce
 *   them.
 *
 *   This is the same lesson the KEV tests learned the hard way, where two
 *   assertions passed only while data/kev.json did not exist and CI went red
 *   the day somebody followed the documentation. A check must state its own
 *   premise rather than inherit the filesystem's.
 *
 * SO facts.ts IS TESTED THROUGH ITS PARSERS, and posture.ts through a facts
 * object written by hand. Between them that covers everything except the
 * subprocess calls, which are fixed argument vectors with no input to get
 * wrong.
 */
import { describe, expect, it } from "vitest";
import { parseSockets, type HostFacts } from "../03-detect/host/facts.js";
import {
  assessHost,
  rootEquivalentAccounts,
  sshdDirective,
} from "../03-detect/host/posture.js";

// Real `ss -tulpn` output, including the IPv6 and udp rows that break naive
// splitting on ":".
const SS_OUTPUT = `Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*
tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*     users:(("sshd",pid=612,fd=3))
tcp   LISTEN 0      244    127.0.0.1:5432      0.0.0.0:*     users:(("postgres",pid=901,fd=5))
tcp   LISTEN 0      511    *:3000              *:*           users:(("node",pid=1422,fd=19))
tcp   LISTEN 0      128    [::]:22             [::]:*        users:(("sshd",pid=612,fd=4))
tcp   LISTEN 0      244    [::1]:5433          [::]:*        users:(("postgres",pid=901,fd=7))`;

/** A machine with nothing wrong with it, to be modified per test. */
function cleanFacts(): HostFacts {
  return {
    identity: {
      id: "kali",
      versionId: "2025.3",
      prettyName: "Kali GNU/Linux Rolling",
      kernel: "6.12.0-kali1-amd64",
      arch: "x64",
      container: false,
    },
    sshdConfig: { status: "ok", value: "PermitRootLogin prohibit-password\n" },
    passwd: { status: "ok", value: "root:x:0:0:root:/root:/bin/bash\nkali:x:1000:1000::/home/kali:/bin/bash\n" },
    sockets: { status: "ok", value: [] },
    firewall: { status: "ok", value: "Status: active" },
    packages: { status: "ok", value: "" },
    pip: { status: "absent", note: "pip3 is not installed on this machine." },
    npmGlobal: { status: "ok", value: "{}" },
    fileModes: [],
    unreadableFiles: [],
  };
}

describe("3.15 parsing ss output", () => {
  const listeners = parseSockets(SS_OUTPUT);

  it("reads every listening and unconnected socket", () => {
    // udp rows report UNCONN rather than LISTEN, and a bound udp port is
    // still somewhere traffic can be sent.
    expect(listeners).toHaveLength(6);
  });

  it("splits an IPv6 address from its port correctly", () => {
    // THE BUG THIS EXISTS TO CATCH. Splitting on the first colon turns
    // [::]:22 into address "[" and a port of nothing. The last colon is the
    // separator; every earlier one belongs to the address.
    const v6 = listeners.find((l) => l.address === "[::]");
    expect(v6?.port).toBe(22);
  });

  it("knows loopback from everything else", () => {
    const byPort = (p: number, addr: string) =>
      listeners.find((l) => l.port === p && l.address === addr);

    expect(byPort(5432, "127.0.0.1")?.external).toBe(false);
    expect(byPort(5433, "[::1]")?.external).toBe(false);
    expect(byPort(22, "0.0.0.0")?.external).toBe(true);
    // ss writes the wildcard as * on some builds and 0.0.0.0 on others.
    expect(byPort(3000, "*")?.external).toBe(true);
  });

  it("reads the process name when ss could see it", () => {
    expect(listeners.find((l) => l.port === 3000)?.process).toBe("node");
  });

  it("survives a header-only or empty answer", () => {
    expect(parseSockets("")).toEqual([]);
    expect(parseSockets("Netid State Recv-Q Send-Q\n")).toEqual([]);
  });
});

describe("3.17 reading sshd_config", () => {
  it("takes the FIRST occurrence, which is what OpenSSH does", () => {
    // The opposite of dotenv, and the opposite of most people's instinct.
    // Reading the last one would report a setting sshd is ignoring.
    const config = "PermitRootLogin no\nPermitRootLogin yes\n";
    expect(sshdDirective(config, "PermitRootLogin")).toBe("no");
  });

  it("ignores comments and is not case sensitive about the keyword", () => {
    const config = "# PermitRootLogin yes\npermitrootlogin no\n";
    expect(sshdDirective(config, "PermitRootLogin")).toBe("no");
  });

  it("stops at a Match block rather than reporting a conditional as global", () => {
    // Everything after Match applies to one user or address. Treating it as
    // global would report a restriction on one account as though it covered
    // everybody - a confident wrong answer, which is worse than none.
    const config = "Match User deploy\nPermitRootLogin yes\n";
    expect(sshdDirective(config, "PermitRootLogin")).toBe(null);
  });

  it("returns null for a directive that is not there", () => {
    expect(sshdDirective("PasswordAuthentication no\n", "PermitRootLogin")).toBe(null);
  });
});

describe("3.17 sshd findings", () => {
  it("reports root login, empty passwords and password auth", () => {
    const facts = cleanFacts();
    facts.sshdConfig = {
      status: "ok",
      value:
        "PermitRootLogin yes\nPermitEmptyPasswords yes\nPasswordAuthentication yes\n",
    };
    facts.sockets = { status: "ok", value: parseSockets(SS_OUTPUT) };

    const { findings } = assessHost(facts);
    const text = findings.map((f) => f.finding).join("\n");

    expect(text).toContain("PermitRootLogin yes");
    expect(text).toContain("empty password");
    expect(text).toContain("password authentication");

    const empty = findings.find((f) => f.finding.includes("empty password"))!;
    expect(empty.severity).toBe("Critical");
    expect(empty.cwe).toBe("CWE-258");
    expect(empty.detector).toBe("host");
    // Read from a file, not judged. Nothing here is an opinion.
    expect(empty.confidence).toBe("certain");
  });

  it("says nothing about a default configuration", () => {
    // prohibit-password is OpenSSH's own default, so an absent or default
    // directive must not produce a finding. A report full of "you are using
    // the default" is a report nobody finishes reading.
    const facts = cleanFacts();
    expect(assessHost(facts).findings).toHaveLength(0);
  });

  it("lowers severity by one step when nothing is listening on 22", () => {
    // THE REACHABILITY RULE. A bad directive on a box with no sshd running is
    // a bad line in a file, not a way in. Reporting Critical for a service
    // that is not running is how a tool teaches people to ignore it.
    const facts = cleanFacts();
    facts.sshdConfig = { status: "ok", value: "PermitEmptyPasswords yes\n" };
    facts.sockets = { status: "ok", value: [] };

    const finding = assessHost(facts).findings[0];
    expect(finding.severity).toBe("High");
    expect(finding.finding).toContain("latent");
  });

  it("treats an unknown socket state as listening, not as safe", () => {
    // The probe failed, so whether sshd is running is UNKNOWN. Assuming the
    // reassuring answer would quietly downgrade a real finding on the one
    // machine we could not look at.
    const facts = cleanFacts();
    facts.sshdConfig = { status: "ok", value: "PermitEmptyPasswords yes\n" };
    facts.sockets = { status: "denied", note: "ss needs root" };

    const { findings, gaps } = assessHost(facts);
    expect(findings[0].severity).toBe("Critical");
    expect(gaps.map((g) => g.what)).toContain("listening sockets");
  });
});

describe("3.17 exposed services", () => {
  it("reports a database on a wildcard address as High", () => {
    const facts = cleanFacts();
    facts.sockets = {
      status: "ok",
      value: parseSockets(
        "tcp LISTEN 0 244 0.0.0.0:5432 0.0.0.0:* users:((\"postgres\",pid=1,fd=5))",
      ),
    };

    const finding = assessHost(facts).findings[0];
    expect(finding.severity).toBe("High");
    expect(finding.finding).toContain("PostgreSQL");
    expect(finding.domain).toBe("Exposed Service");
  });

  it("says nothing about a service bound to loopback", () => {
    const facts = cleanFacts();
    facts.sockets = { status: "ok", value: parseSockets(SS_OUTPUT) };

    const ports = assessHost(facts)
      .findings.filter((f) => f.domain === "Exposed Service")
      .map((f) => f.affectedCode);

    // 5432 and 5433 are on loopback in the fixture and must not appear; 3000
    // is on the wildcard and must.
    expect(ports.join(" ")).toContain("3000");
    expect(ports.join(" ")).not.toContain("5432");
  });

  it("does not report sshd on 22 as an exposed service in itself", () => {
    // A machine you administer remotely is supposed to answer there. Its
    // configuration is checked separately, and that is the part that decides
    // whether it is safe.
    const facts = cleanFacts();
    facts.sockets = { status: "ok", value: parseSockets(SS_OUTPUT) };

    const exposed = assessHost(facts).findings.filter(
      (f) => f.domain === "Exposed Service",
    );
    expect(exposed.every((f) => !f.affectedCode?.includes(":22"))).toBe(true);
  });
});

describe("3.17 file permissions", () => {
  it("reports Sentinel's own .env, and says what is in it", () => {
    const facts = cleanFacts();
    facts.fileModes = [
      {
        path: "/home/kali/sentinel/.env",
        mode: "0644",
        groupOrOtherReadable: true,
        ownedByThisUser: true,
      },
    ];

    const finding = assessHost(facts).findings[0];
    expect(finding.severity).toBe("High");
    expect(finding.finding).toContain("provider API key");
    expect(finding.remediation).toContain("chmod 600");
  });

  it("reports a readable /etc/shadow as Critical", () => {
    const facts = cleanFacts();
    facts.fileModes = [
      { path: "/etc/shadow", mode: "0644", groupOrOtherReadable: true, ownedByThisUser: false },
    ];
    expect(assessHost(facts).findings[0].severity).toBe("Critical");
  });

  it("says nothing about a correctly locked file", () => {
    const facts = cleanFacts();
    facts.fileModes = [
      {
        path: "/home/kali/.ssh/id_ed25519",
        mode: "0600",
        groupOrOtherReadable: false,
        ownedByThisUser: true,
      },
    ];
    expect(assessHost(facts).findings).toHaveLength(0);
  });

  it("leaves the standard 0640 /etc/shadow alone but flags a wider mode", () => {
    // 0640 root:shadow IS group-readable (so groupOrOtherReadable is true), and
    // it is the Debian/Ubuntu default and CIS-accepted - the shadow group
    // reading it is by design. The host corpus caught the old rule flagging it;
    // posture now flags only world access or group write. 0644 still fires.
    const good = cleanFacts();
    good.fileModes = [
      { path: "/etc/shadow", mode: "0640", groupOrOtherReadable: true, ownedByThisUser: false },
    ];
    expect(assessHost(good).findings).toHaveLength(0);

    const bad = cleanFacts();
    bad.fileModes = [
      { path: "/etc/shadow", mode: "0644", groupOrOtherReadable: true, ownedByThisUser: false },
    ];
    expect(assessHost(bad).findings[0].severity).toBe("Critical");
  });
});

describe("3.17 accounts", () => {
  it("finds a second uid 0 account", () => {
    const passwd =
      "root:x:0:0:root:/root:/bin/bash\n" +
      "backup2:x:0:0::/home/backup2:/bin/bash\n" +
      "kali:x:1000:1000::/home/kali:/bin/bash\n";
    expect(rootEquivalentAccounts(passwd)).toEqual(["backup2"]);
  });

  it("does not report root itself", () => {
    expect(rootEquivalentAccounts("root:x:0:0:root:/root:/bin/bash\n")).toEqual([]);
  });

  it("recommends treating the machine as compromised rather than repairing it", () => {
    const facts = cleanFacts();
    facts.passwd = {
      status: "ok",
      value: "root:x:0:0::/root:/bin/bash\nsvc:x:0:0::/home/svc:/bin/sh\n",
    };
    const finding = assessHost(facts).findings[0];
    expect(finding.remediation).toContain("compromised");
  });
});

describe("3.17 the firewall, and gaps in the evidence", () => {
  it("reports an inactive firewall only when something is exposed", () => {
    const quiet = cleanFacts();
    quiet.firewall = { status: "ok", value: "Status: inactive" };
    // Nothing listening externally, so an inactive firewall protects nothing
    // and is not a finding. A finding present in every report is one nobody
    // reads.
    expect(assessHost(quiet).findings).toHaveLength(0);

    const exposed = cleanFacts();
    exposed.firewall = { status: "ok", value: "Status: inactive" };
    exposed.sockets = {
      status: "ok",
      value: parseSockets("tcp LISTEN 0 511 0.0.0.0:8080 0.0.0.0:*"),
    };
    const text = assessHost(exposed).findings.map((f) => f.finding).join("\n");
    expect(text).toContain("firewall is inactive");
  });

  it("reports a probe that could not run, rather than passing silently", () => {
    // The whole point of the gap list. ufw needs root, and a check that was
    // skipped must never look like a check that found nothing.
    const facts = cleanFacts();
    facts.firewall = { status: "denied", note: "ufw needs root to answer." };

    const { gaps } = assessHost(facts);
    expect(gaps.find((g) => g.what === "firewall state")?.why).toContain("root");
  });

  it("says plainly when this is a container", () => {
    const facts = cleanFacts();
    facts.identity.container = true;

    const { gaps } = assessHost(facts);
    expect(gaps.map((g) => g.what).join(" ")).toContain("container");
  });
});

describe("3.17 host findings rank with everything else", () => {
  it("scores through the same risk model as every other detector", async () => {
    const { scoreFinding } = await import("../../lib/risk.js");

    const facts = cleanFacts();
    facts.fileModes = [
      { path: "/etc/shadow", mode: "0644", groupOrOtherReadable: true, ownedByThisUser: false },
    ];

    const score = scoreFinding(assessHost(facts).findings[0]);
    expect(score.score).toBeGreaterThan(0);
    // A ranking a reviewer cannot interrogate is one they will not trust.
    expect(score.explanation.length).toBeGreaterThan(0);
  });
});
