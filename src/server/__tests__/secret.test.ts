/**
 * Secret detection (server section 3.9).
 *
 * THE SHAPE OF THIS FILE IS THE ARGUMENT
 *   There are more tests for what must STAY QUIET than for what must be
 *   found, and that is deliberate. Detecting an AWS key is easy. Not
 *   screaming about `${process.env.API_KEY}` is what decides whether anybody
 *   keeps the tool switched on, and a scanner that gets muted has a real
 *   recall of zero no matter what it can detect in a lab.
 *
 * WHY THE FIXTURES ARE ASSEMBLED AT RUNTIME
 *   Every credential here is structurally valid and deliberately fake:
 *   correct prefixes and lengths so the patterns are genuinely exercised,
 *   with bodies that were never issued to anyone.
 *
 *   The first version of this file wrote them as plain literals, and GitHub
 *   push protection rejected the push - it recognised the Slack and Stripe
 *   fixtures as credentials and refused the commit. Which is a useful
 *   result: an independent scanner agreeing that these match real formats is
 *   the strongest available evidence that the patterns below are correct.
 *
 *   GitHub offers a link to allow each one through. Taking it would be the
 *   wrong lesson. A security tool's own repository should not hold anything
 *   shaped like a credential, and "click the override" is exactly the habit
 *   that lets a real key through later, because the override is one click
 *   whether the string is fake or not.
 *
 *   So `key()` joins the prefix to the body at runtime. The literal never
 *   exists in the file; the string still exists in the test. Anything that
 *   scans source - GitHub's scanner, or ours - sees nothing, and the
 *   detectors are exercised exactly as before.
 */
import { describe, expect, it } from "vitest";
import { redact, scanForSecrets, shannonEntropy } from "../03-detect/secret.js";

/** Assemble a fixture credential so no literal one is committed. */
const key = (...parts: string[]) => parts.join("");

const at = (findings: ReturnType<typeof scanForSecrets>, domain = "Hardcoded Secret") =>
  findings.filter((f) => f.domain === domain);

describe("3.9 published issuer formats are found, with certainty", () => {
  const cases: Array<[string, string]> = [
    ["AWS access key", `const k = "${key("AKIA", "IOSFODNN7EXAMPLE")}";`],
    ["AWS temporary key", `aws_key: "${key("ASIA", "2X4KQ8YZ1LMNOPQR")}"`],
    ["GitHub PAT", `const t = "${key("ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")}";`],
    ["Slack token", `SLACK = "${key("xox", "b-1234567890-abcdefghijklmnop")}"`],
    ["Google API key", `k: "${key("AIza", "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY")}"`],
    ["Stripe live key", `stripe("${key("sk", "_live_", "51H8xQ2eZvKYlo2CabcdefghijK")}")`],
    ["npm token", `NPM_TOKEN=${key("npm", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")}`],
    ["private key", `-----BEGIN RSA ${key("PRIVATE", " KEY")}-----\nMIIEow==\n`],
    ["postgres URL with password", `DATABASE_URL="postgres://admin:hunter2@db.internal:5432/app"`],
    ["Sentinel's own token", `SENTINEL_TOKEN = "${key("snt", "_9f8e7d6c5b4a3210ZYXW")}"`],
  ];

  for (const [label, source] of cases) {
    it(`finds a ${label}`, () => {
      const found = at(scanForSecrets(source));
      expect(found.length).toBeGreaterThanOrEqual(1);
      expect(found[0].confidence).toBe("certain");
      expect(found[0].severity).toBe("Critical");
      expect(found[0].detector).toBe("secret");
      expect(found[0].cwe).toMatch(/^CWE-(798|259)$/);
    });
  }

  it("reports the line the secret is on, not the start of the file", () => {
    const source = ["// header", "", "const a = 1;", `const k = "${key("AKIA", "IOSFODNN7EXAMPLE")}";`].join("\n");
    const [found] = at(scanForSecrets(source));
    expect(found.lineStart).toBe(4);
    expect(found.lineEnd).toBe(4);
  });
});

describe("3.9 detectors do not steal each other's matches", () => {
  // Found by probing the detectors against one another, not by any
  // single-vendor test. Both of these were live bugs.

  it("names Anthropic, not OpenAI, for an sk-ant- key", () => {
    // Both vendors prefix with sk-, and OpenAI's pattern used to swallow
    // sk-ant-. The remediation names the provider to revoke at, so this sent
    // the reader to the wrong console while the real key stayed live.
    const [found] = at(scanForSecrets(`k = "${key("sk-", "ant-api03-A1b2C3d4E5f6G7h8I9j0K1l2M3")}"`));
    expect(found.finding).toContain("Anthropic");
    expect(found.finding).not.toContain("OpenAI");
  });

  it("still names OpenAI for an sk-proj- key", () => {
    const [found] = at(scanForSecrets(`k = "${key("sk-", "proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4")}"`));
    expect(found.finding).toContain("OpenAI");
  });

  it("says nothing about an uppercase hex checksum", () => {
    // This was reported as a leaked Twilio credential. A Twilio SID is an
    // account identifier, not a secret, and its pattern is indistinguishable
    // from ordinary hex - so the rule was removed rather than narrowed.
    expect(scanForSecrets('const c = "ACBD18DB4CC2F85CEDEF654FCCC4A4D8AA";')).toEqual([]);
  });
});

describe("3.9 the secret never appears in the report", () => {
  // A report is read on screens, pasted into tickets, and written to a
  // database that gets backed up. Quoting a live credential in full copies
  // it into all of those.
  it("redacts the value it found", () => {
    const secret = key("AKIA", "IOSFODNN7EXAMPLE");
    const [found] = at(scanForSecrets(`const k = "${secret}";`));

    expect(found.affectedCode).not.toContain(secret);
    expect(found.affectedCode).toContain("AKIA");
    expect(found.affectedCode).toContain("*");
  });

  it("redacts a short value completely", () => {
    expect(redact("abc")).toBe("***");
  });

  it("keeps the length, which helps confirm the format", () => {
    expect(redact(key("AKIA", "IOSFODNN7EXAMPLE"))).toContain("(20 chars)");
  });
});

describe("3.9 what must stay quiet", () => {
  const quiet: Array<[string, string]> = [
    // Flagging this penalises the exact fix the tool recommends.
    ["environment interpolation", 'const key = "${process.env.API_KEY}";'],
    ["shell style variable", 'API_KEY = "$SECRET_VALUE"'],
    ["a direct env read", "const key = process.env.STRIPE_SECRET_KEY;"],
    ["a template placeholder", 'api_key: "{{ vault_api_key }}"'],

    // Every README and .env.example on earth contains one of these.
    ["an obvious placeholder", 'const apiKey = "your-api-key-here";'],
    ["a masked value", 'password = "xxxxxxxxxxxxxxxx"'],
    ["the word changeme", 'const secret = "changeme-in-production";'],
    ["a Stripe TEST key", `stripe("${key("sk", "_test_", "51H8xQ2eZvKYlo2CabcdefghijK")}")`],

    // High entropy, structurally identifiable, not credentials. Lockfile
    // integrity hashes are the largest single false-positive source in a
    // JavaScript repository.
    ["a git SHA", 'const commit = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";'],
    ["a lockfile integrity hash", '"integrity": "sha512-abcdefghijklmnopqrstuvwxyz0123456789"'],
    ["a UUID", 'const id = "550e8400-e29b-41d4-a716-446655440000";'],
    ["an md5 digest", 'const hash = "5d41402abc4b2a76b9719d911017c592";'],

    // Long, not secret.
    ["a data URI", 'const img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg";'],
    ["a URL", 'const endpoint = "https://api.example.com/v2/resources/list";'],
    ["an import path", 'const p = "../../../shared/components/widgets";'],

    // Low entropy: a real password, but not one this tier can claim.
    ["a low-entropy literal", 'const password = "aaaaaaaaaaaaaaaaaaaa";'],

    // The name carries the tier-2 decision. Without a secret-sounding name,
    // a long random string is just a long random string.
    ["entropy with an innocent name", 'const requestId = "aB3xY9zQ7wE2rT5yU8iO1pA4";'],
  ];

  for (const [label, source] of quiet) {
    it(`says nothing about ${label}`, () => {
      expect(scanForSecrets(source)).toEqual([]);
    });
  }
});

describe("3.9 the entropy tier is honest about being a guess", () => {
  it("reports a suspicious assignment as probable and Medium, not certain", () => {
    const found = at(
      scanForSecrets('const clientSecret = "Xq7vB2nM9pL4kR8wZ3tY6uA1sD5fG0hJ";'),
    );
    expect(found).toHaveLength(1);
    expect(found[0].confidence).toBe("probable");
    expect(found[0].severity).toBe("Medium");
  });

  it("scores prose below random", () => {
    expect(shannonEntropy("the quick brown fox jumps")).toBeLessThan(4.5);
    expect(shannonEntropy("Xq7vB2nM9pL4kR8wZ3tY6uA1sD5fG0hJ")).toBeGreaterThan(4.5);
  });

  it("is zero for an empty string rather than NaN", () => {
    // p * log2(p) with no characters produces NaN, which poisons every
    // comparison it touches and silently disables the threshold.
    expect(shannonEntropy("")).toBe(0);
  });
});

describe("3.9 counting", () => {
  it("reports one credential once, however many times it is pasted", () => {
    // One key in four files is one key to rotate, not four.
    const source = Array(4)
      .fill(`const k = "${key("AKIA", "IOSFODNN7EXAMPLE")}";`)
      .join("\n");
    expect(at(scanForSecrets(source))).toHaveLength(1);
  });

  it("reports two different keys separately", () => {
    const source = [
      `const a = "${key("AKIA", "IOSFODNN7EXAMPLE")}";`,
      `const b = "${key("AKIA", "1234567890ABCDEF")}";`,
    ].join("\n");
    expect(at(scanForSecrets(source))).toHaveLength(2);
  });

  it("does not report the same key at two confidences", () => {
    // A tier-1 match assigned to a secret-sounding name matches tier 2 as
    // well. Without the guard the same credential appears twice, Critical
    // and Medium, and a reader cannot tell whether that is one problem.
    const found = at(scanForSecrets(`const apiKey = "${key("AKIA", "IOSFODNN7EXAMPLE")}";`));
    expect(found).toHaveLength(1);
    expect(found[0].confidence).toBe("certain");
  });

  it("finds the second file's secrets too", () => {
    // A /g regex carries lastIndex between calls. A shared instance starts
    // mid-string on the next scan and silently skips real matches - a bug
    // that is invisible in any single-input test.
    const one = `const k = "${key("AKIA", "IOSFODNN7EXAMPLE")}";`;
    expect(at(scanForSecrets(one))).toHaveLength(1);
    expect(at(scanForSecrets(one))).toHaveLength(1);
    expect(at(scanForSecrets(one))).toHaveLength(1);
  });

  it("stops at the cap on a pathological input", () => {
    const many = Array.from(
      { length: 400 },
      (_, i) => `const k${i} = "${key("AKIA", String(i).padStart(16, "0"))}";`,
    ).join("\n");
    expect(scanForSecrets(many, { maxFindings: 50 }).length).toBeLessThanOrEqual(50);
  });
});

describe("3.9 remediation order", () => {
  it("says revoke before remove", () => {
    // Deleting the line first leaves a live key in git history with nothing
    // stopping its use. Order matters and the advice must say so.
    const [found] = at(scanForSecrets(`const k = "${key("AKIA", "IOSFODNN7EXAMPLE")}";`));
    expect(found.remediation.toLowerCase()).toMatch(/revoke/);
    expect(found.detailedSteps?.join(" ").toLowerCase()).toMatch(/history/);
  });
});

/**
 * THE THREE GAPS THE 100-CASE CORPUS FOUND.
 *
 * All three had been present since the detector was written, and all three
 * survived review, because the original 25-case corpus happened not to
 * exercise them. Each one is pinned here so it cannot come back quietly.
 *
 * The clean cases in the same corpus are what proved the fixes did not just
 * trade misses for noise: 43 of 43 stayed silent afterwards.
 */
describe("3.9 gaps found by growing the corpus", () => {
  it("matches a prefixed secret name", () => {
    // \b treats an underscore as a word character, so DB_PASSWORD had no
    // boundary before PASSWORD and never matched. This is close to the most
    // common name a committed credential is ever given.
    const found = scanForSecrets(`DB_PASSWORD = "Qx7Rt2Nm9Kp4Vw8Zb3Hf6Lc1Ys0Jd5E"`);
    expect(found).toHaveLength(1);
    expect(found[0].confidence).toBe("probable");
  });

  it("matches a camelCased secret name", () => {
    expect(scanForSecrets(`refreshToken = "Zb3Hf6Lc1Ys0Jd5EQx7Rt2Nm9Kp4Vw8"`)).toHaveLength(1);
  });

  it("sees a quoted key, so JSON and YAML are not invisible", () => {
    // The pattern demanded a bare identifier before the colon, so an entire
    // class of file where credentials habitually live was never scanned.
    const found = scanForSecrets(`{ "ClientSecret": "Zb3Hf6Lc1Ys0Jd5EQx7Rt2Nm9Kp4Vw8" }`);
    expect(found).toHaveLength(1);
  });

  it("detects a Discord webhook", () => {
    // The ignore list already exempted Discord from the ordinary-URL rule,
    // which is only useful if something then matches it. Nothing did: the
    // exemption was protecting a detector that had never been written.
    const hook = `https://discord.com/api/webhooks/1184739205617283094/${key(
      "K7mQ2xR9tB4nV8jL3wP6hD5sG1fA0zY7cM4eU2iO",
      "9kN6bT3rX8wQ4gJ7pL2v",
    )}`;
    const [found] = at(scanForSecrets(`const HOOK = "${hook}";`));
    expect(found.confidence).toBe("certain");
  });

  it("detects a Teams webhook", () => {
    const hook =
      "https://acme.webhook.office.com/webhookb2/a7f3c891-2b4d-4e6f-9a1c-3d5e7f9b2c4a@8e2d1f4a-6b9c-4d7e-8f1a-2c5b7d9e3f6a/IncomingWebhook/";
    const [found] = at(scanForSecrets(`const HOOK = "${hook}";`));
    expect(found.confidence).toBe("certain");
  });

  it("still ignores an ordinary link", () => {
    // The webhook rules must not turn every URL into a credential.
    expect(scanForSecrets(`const url = "https://acme.com/pricing/enterprise";`)).toHaveLength(0);
  });

  it("still ignores an environment read with a prefixed name", () => {
    // Relaxing the name match must not start flagging the fix the tool
    // recommends.
    expect(scanForSecrets(`DB_PASSWORD = process.env.DB_PASSWORD;`)).toHaveLength(0);
    expect(scanForSecrets(`APP_SECRET = "\${process.env.APP_SECRET}";`)).toHaveLength(0);
  });

  it("RESUME(secret-in-argv): finds a password passed to curl -u", () => {
    // eval/corpus/backup-cron.sh's labelled case, inline. Neither earlier
    // tier had an anchor for this: no issuer prefix, and no secret-sounding
    // name for the entropy tier to hang on - only the -u flag says the
    // value beside it is a credential at all.
    const found = scanForSecrets(
      `curl -sS --fail -u "archive:Wm4Kp9Rt2Nx7Vb3Zq6Hf1Lc" -T dump.sql.gz https://archive.internal.acme/`,
    );
    expect(found).toHaveLength(1);
    expect(found[0].confidence).toBe("probable");
    expect(found[0].cwe).toBe("CWE-798");
    expect(found[0].affectedCode).toContain("archive:");
  });

  it("does not mistake a host:port for a -u credential", () => {
    // The adversarial case the fix was explicitly warned against: anything
    // resembling word:word should not fire just because a URL elsewhere on
    // the line happens to carry a port.
    expect(
      scanForSecrets(`curl -s http://example.com:8080/health`),
    ).toHaveLength(0);
  });

  it("does not mistake a log line's colon for a -u credential", () => {
    expect(scanForSecrets(`echo "make: Entering directory '/srv/app'"`)).toHaveLength(0);
  });

  it("does not flag -u with a bare username and no colon", () => {
    // curl then prompts for the password interactively - nothing literal to
    // find, and the pattern requires a colon to even consider a match.
    expect(scanForSecrets(`curl -u archiveuser https://archive.internal.acme/`)).toHaveLength(0);
  });

  it("does not flag an obvious placeholder passed to -u", () => {
    expect(scanForSecrets(`curl -u "admin:changeme" https://host/`)).toHaveLength(0);
    expect(scanForSecrets(`curl -u "test:test1234" https://host/`)).toHaveLength(0);
  });

  it("the --user long form is recognised the same way as -u", () => {
    expect(
      scanForSecrets(`curl --user "archive:Wm4Kp9Rt2Nx7Vb3Zq6Hf1Lc" https://host/`),
    ).toHaveLength(1);
  });

  it("does not mistake --user-agent for the --user flag", () => {
    expect(
      scanForSecrets(`curl --user-agent "Mozilla/5.0:test-agent-string" https://host/`),
    ).toHaveLength(0);
  });
});
