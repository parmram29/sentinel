/**
 * ===========================================================================
 *  3.9  SECRET DETECTION - the findings that do not need a model
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    Until now every finding Sentinel produced was an opinion. A language
 *    model read the code and formed a view, and that view could be wrong in
 *    either direction with no way to tell which.
 *
 *    A leaked credential is not an opinion. `AKIA` followed by sixteen
 *    uppercase alphanumerics is an AWS access key identifier, because AWS
 *    defines it to be. Nothing has to be believed. That is why these
 *    findings are recorded with confidence 'certain' (migration 180) while
 *    everything the model produces is 'probable' however sure it sounded.
 *
 *  WHY DETERMINISTIC DETECTION BEATS THE MODEL HERE, NOT JUST TIES IT
 *    1. It cannot miss one because it was distracted by something else in
 *       the file, and it cannot decide differently on a second run.
 *    2. It costs nothing. No tokens, no budget hold, no provider outage.
 *    3. It works on the whole file. The model sees a truncated payload; this
 *       reads every line.
 *    4. It gives exact line numbers, which a model only approximates.
 *
 *    A secret is also the finding that matters most and ages worst: a
 *    committed key is live until somebody rotates it, and git keeps it
 *    forever.
 *
 *  THE DESIGN TENSION, STATED HONESTLY
 *    A scanner that flags every long random-looking string is useless, and
 *    that is the usual failure. Base64 image data, minified bundles, hashes,
 *    UUIDs and lockfile integrity strings are all high-entropy and none of
 *    them are secrets. Alert on them and the tool gets muted, which costs
 *    more than the misses.
 *
 *    So there are two tiers, deliberately separated, and they are NOT the
 *    same kind of claim:
 *
 *      KNOWN ISSUERS   a documented prefix from a named provider. Certain.
 *                      Reported CRITICAL.
 *      HIGH ENTROPY    a long unstructured string assigned to a name that
 *                      suggests a secret. Probable. Reported MEDIUM, and
 *                      only with the surrounding assignment as evidence.
 *
 *    Everything in the first tier is provable. Nothing in the second is, and
 *    it says so rather than borrowing the first tier's authority.
 *
 *  WHAT THIS IS NOT
 *    It does not verify that a key is live - that would mean sending
 *    somebody's credential to a third party from a security tool, which is
 *    indefensible whatever the benefit. It reports the shape, and a person
 *    decides.
 *
 *  EDIT THIS FILE WHEN
 *    - a provider publishes a new credential prefix (add to ISSUERS)
 *    - a false positive class appears repeatedly (add to IGNORE, with the
 *      reason, and add a test that proves it stays quiet)
 */
import type { Finding } from "../../types.js";

/**
 * Credential formats published by their issuers.
 *
 * Each entry is a shape the vendor documents, which is what makes a match
 * certain rather than suspicious. The CWE for all of them is 798, "Use of
 * Hard-coded Credentials".
 */
interface Issuer {
  name: string;
  pattern: RegExp;
  cwe: string;
}

const ISSUERS: Issuer[] = [
  // AWS publishes these prefixes: AKIA long-term, ASIA temporary, AGPA
  // group, AIDA user. Twenty characters total.
  { name: "AWS access key ID", pattern: /\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b/g, cwe: "CWE-798" },

  // GitHub's 2021 format. The prefix says which kind of token it is, and
  // every one of them is enough to act as somebody.
  { name: "GitHub personal access token", pattern: /\bghp_[A-Za-z0-9]{36}\b/g, cwe: "CWE-798" },
  { name: "GitHub OAuth token", pattern: /\bgho_[A-Za-z0-9]{36}\b/g, cwe: "CWE-798" },
  { name: "GitHub app token", pattern: /\b(?:ghu|ghs)_[A-Za-z0-9]{36}\b/g, cwe: "CWE-798" },
  { name: "GitHub refresh token", pattern: /\bghr_[A-Za-z0-9]{36,255}\b/g, cwe: "CWE-798" },

  // sk_live is a Stripe SECRET key against real money. sk_test is not, and
  // is deliberately absent from this list - flagging test keys is how a
  // scanner teaches people to ignore it.
  { name: "Stripe live secret key", pattern: /\bsk_live_[A-Za-z0-9]{16,}\b/g, cwe: "CWE-798" },
  { name: "Stripe live restricted key", pattern: /\brk_live_[A-Za-z0-9]{16,}\b/g, cwe: "CWE-798" },

  { name: "Slack token", pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g, cwe: "CWE-798" },
  { name: "Slack webhook", pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_+/]{8,}/g, cwe: "CWE-798" },

  // DISCORD AND TEAMS WERE NAMED AS CREDENTIALS AND NEVER DETECTED.
  //   URL_IS_A_CREDENTIAL below has always exempted these two from the
  //   ordinary-URL rule, which is only useful if something goes on to match
  //   them - and nothing did. The exemption was protecting a detector that
  //   was never written, so both webhook types passed straight through.
  //
  //   A comment claiming coverage is not coverage. The corpus is what turned
  //   that from a plausible-looking list into a measured miss.
  {
    name: "Discord webhook",
    pattern: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{40,}/g,
    cwe: "CWE-798",
  },
  {
    name: "Microsoft Teams webhook",
    pattern: /https:\/\/[a-z0-9-]+\.webhook\.office\.com\/webhookb2\/[A-Za-z0-9@/-]{30,}/gi,
    cwe: "CWE-798",
  },

  { name: "Google API key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g, cwe: "CWE-798" },

  // ANTHROPIC BEFORE OPENAI, AND THE LOOKAHEAD, BOTH FOR ONE REASON.
  //   Both vendors prefix with "sk-", so a plain /sk-[A-Za-z0-9_-]{20,}/
  //   matches sk-ant- too. Whichever entry ran first claimed the key, and
  //   OpenAI ran first - so an Anthropic credential was reported as an
  //   OpenAI one.
  //
  //   That is not a cosmetic mislabel. The remediation tells the reader
  //   which provider to revoke at, so the finding sent them to the wrong
  //   console while their real key stayed live. A confident, specific,
  //   wrong instruction is worse than a vague one.
  //
  //   Found by probing the detectors against each other rather than by any
  //   single-vendor test, which is why the ordering test below exists.
  { name: "Anthropic API key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, cwe: "CWE-798" },
  { name: "OpenAI API key", pattern: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g, cwe: "CWE-798" },

  { name: "SendGrid API key", pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, cwe: "CWE-798" },
  { name: "npm access token", pattern: /\bnpm_[A-Za-z0-9]{36}\b/g, cwe: "CWE-798" },

  // DELIBERATELY ABSENT: the Twilio account SID, /AC[0-9a-fA-F]{32}/.
  //   Two reasons, and the second is the disqualifying one.
  //
  //   It is not a credential. The SID identifies an account the way a
  //   username does; the auth token beside it is the secret. Reporting an
  //   identifier as a leaked credential is a Critical finding about nothing.
  //
  //   And the pattern is indistinguishable from ordinary uppercase hex, so
  //   any 34-character checksum in a config file matched it. A probe with
  //   "ACBD18DB4CC2F85CEDEF654FCCC4A4D8AA" was reported as a leaked Twilio
  //   credential. A rule that cannot tell a checksum from a secret does not
  //   belong in the tier whose entire claim is certainty.

  // A private key header. The most serious single line in this file: it is
  // not a credential that can be rotated quietly, it is an identity.
  {
    name: "Private key",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
    cwe: "CWE-798",
  },

  // A connection string with the password inline. CWE-259 is the more
  // specific "Use of Hard-coded Password".
  {
    name: "Database URL with inline password",
    pattern: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/]+:[^\s:@/]+@[^\s/]+/g,
    cwe: "CWE-259",
  },

  // Sentinel's own service tokens (migration 140). A security tool that
  // leaks its own credential and does not notice would be a poor
  // advertisement.
  { name: "Sentinel service token", pattern: /\bsnt_[A-Za-z0-9_-]{16,}\b/g, cwe: "CWE-798" },
];

/**
 * Names that mean the value beside them is meant to be secret.
 *
 * The entropy tier fires only when a high-entropy string is ASSIGNED to one
 * of these. Entropy alone is not evidence of anything - a git SHA has plenty
 * and is not a secret - so the variable name is doing the real work, and the
 * entropy only rules out `password = "changeme"`.
 */
/**
 *  RESUME(secret-in-argv) KNOWN
 *    A credential passed as a command argument is missed:
 *
 *        curl -u "archive:Wm4Kp9Rt2Nx7Vb3Zq6Hf1Lc" https://...
 *
 *    Both tiers need an anchor this has none of - no issuer prefix, and no
 *    assignment to a secret-sounding name for the entropy tier to hang on.
 *    eval/corpus/backup-cron.sh is labelled and LEFT FAILING on purpose, so
 *    recall reads 97.3% rather than 100%.
 *
 *    Fixing it means a third rule shape matching user:password inside an
 *    argument. Do that against the 43 clean cases: the risk is flagging
 *    every host:port pair and every "make: entry" in a log line, and the
 *    clean half of the corpus is what will tell you.
 */
const SECRET_NAME =
  /\b(?:api[_\s-]?key|apikey|secret|secret[_\s-]?key|password|passwd|pwd|token|auth[_\s-]?token|access[_\s-]?token|private[_\s-]?key|client[_\s-]?secret|credential)\b/i;

/**
 * Split a variable name into words before matching it.
 *
 * WHY THIS EXISTS, AND IT IS THE MOST EMBARRASSING GAP THE CORPUS FOUND.
 *   SECRET_NAME anchors on \b, and an underscore is a word character. So
 *   `DB_PASSWORD` had NO word boundary before `PASSWORD` and did not match -
 *   nor did `APP_SECRET`, `refreshToken`, or `clientSecret`.
 *
 *   That is not an exotic edge case. `DB_PASSWORD` is close to the single
 *   most common name a committed credential is given, and the entropy tier
 *   was blind to every prefixed and camelCased variant of every name in the
 *   list. The rule read as though it covered them.
 *
 *   Found by growing the evaluation corpus to 100 cases, not by review: the
 *   original 25 happened to use bare names like `clientSecret` and
 *   `$apiKey`, so nothing ever exercised a prefix.
 */
function nameWords(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .toLowerCase();
}

/**
 * An assignment of a quoted literal to a secret-sounding name.
 *
 * The optional quotes around the NAME are what let this see JSON and YAML.
 * Without them `"ClientSecret": "..."` did not match, because the pattern
 * demanded a bare identifier before the colon - so an entire class of file
 * where credentials habitually live was invisible to the entropy tier.
 */
const ASSIGNMENT =
  /["']?([A-Za-z_$][\w$-]*)["']?\s*[:=]\s*["'`]([^"'`\n]{16,})["'`]/g;

/**
 * Strings that look like secrets and are not.
 *
 * Every entry here was chosen because flagging it makes the tool worse. A
 * scanner people mute has a recall of zero regardless of what it detects.
 */
const IGNORE: RegExp[] = [
  // The universal way of saying "put your key here". Flagging an example
  // means flagging every README and .env.example in existence.
  /^(?:x{4,}|y{4,}|0{4,}|\*{4,}|\.{3,})$/i,
  /\b(?:example|sample|placeholder|dummy|changeme|your[_-]?\w*here|replace[_-]?me|todo|fixme|xxx+)\b/i,
  /^(?:sk_test_|pk_test_)/,

  // Template interpolation. `${process.env.API_KEY}` is the CORRECT pattern:
  // flagging it would penalise exactly the fix the tool recommends.
  /\$\{[^}]*\}/,
  /\{\{[^}]*\}\}/,
  /^%[\w()]+%$/,
  /^\$[A-Z_]+$/,
  /process\.env\./,
  /os\.environ/,

  // Hex digests and UUIDs: high entropy, structurally identifiable, not
  // credentials. Lockfile integrity hashes are the biggest single source of
  // entropy false positives in a JavaScript repository.
  /^[0-9a-f]{32}$/i,
  /^[0-9a-f]{40}$/i,
  /^[0-9a-f]{64}$/i,
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  /^sha(?:256|512)-/,

  // Data URIs and import paths: long, not secret.
  /^data:/i,
  /^[./~@][\w./-]*$/,

  // A CONNECTION STRING OUT OF A README.
  //   Found by the evaluation, not by reading the code. SETUP.md contains
  //
  //       DATABASE_URL=postgres://user:password@localhost:5432/dev
  //
  //   and it was reported as a leaked credential at Critical. Every getting
  //   started guide ever written contains a line like that, so this single
  //   rule would have fired on documentation in most repositories the tool
  //   was ever pointed at - which is exactly how a scanner gets muted.
  //
  //   The tell is that the credentials are the words for credentials. A real
  //   password is not the string "password", and a production host is not
  //   localhost. Matching on that keeps the rule useful against db.py, whose
  //   DSN carries a genuine-looking password against an internal hostname.
  /^\w+:\/\/(?:user|username|user_name|admin|root|myuser|dbuser|changeme|example|test|foo)?:(?:password|passwd|pass|secret|changeme|example|mypassword|test|hunter|123456|xxx+)@/i,
  /^\w+:\/\/[^@]*@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|example\.(?:com|org|net))(?::\d+)?/i,
];

/**
 * A plain URL is not a secret, but a URL CAN BE one.
 *
 * Slack, Discord and Teams webhooks are bearer credentials that happen to be
 * shaped like links: anyone holding one can post as that integration, with
 * no other authentication. A blanket "ignore anything starting with https"
 * swallows them.
 *
 * That blanket rule used to sit in IGNORE above, and the evaluation scored
 * the Slack webhook case as a miss because of it - the issuer pattern
 * matched and the ignore list then threw the match away. Two rules that are
 * each individually reasonable, combining into a silent gap.
 */
const URL_IS_A_CREDENTIAL =
  /^https:\/\/(?:hooks\.slack\.com\/services\/|discord(?:app)?\.com\/api\/webhooks\/|[a-z0-9-]+\.webhook\.office\.com\/)/i;

function isOrdinaryUrl(value: string): boolean {
  return /^https?:\/\//i.test(value) && !URL_IS_A_CREDENTIAL.test(value);
}

/**
 * Shannon entropy in bits per character.
 *
 * A measure of unpredictability. English prose sits near 3.5 to 4, a random
 * base64 string near 5.5 to 6. The threshold below is set at 4.0, which
 * separates "sentence" from "random" while accepting that the middle is
 * genuinely ambiguous - which is exactly why this tier reports 'probable'
 * rather than 'certain'.
 */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);

  let bits = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

const ENTROPY_THRESHOLD = 4.0;

function isIgnorable(value: string): boolean {
  return isOrdinaryUrl(value) || IGNORE.some((rx) => rx.test(value));
}

/** Which 1-based line an index falls on. */
function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === "\n") line++;
  }
  return line;
}

/**
 * Show enough of a secret to find it, and not enough to use it.
 *
 * A report is read on screens, pasted into tickets, and stored in a database
 * that is backed up. Quoting a live credential in full copies it into every
 * one of those. Four leading characters identify which key it is; the rest
 * is redacted, and the length is kept because it helps confirm the format.
 */
export function redact(secret: string): string {
  if (secret.length <= 8) return "*".repeat(secret.length);
  return `${secret.slice(0, 4)}${"*".repeat(Math.min(secret.length - 4, 20))} (${secret.length} chars)`;
}

export interface SecretScanOptions {
  /** Shown in the finding so a person knows which file to open. */
  sourceLabel?: string | null;
  /** Safety valve for a pathological input. */
  maxFindings?: number;
}

/**
 * Scan text for committed credentials.
 *
 * Returns ordinary Finding objects, so everything downstream - the
 * fingerprint, the identity upsert, the triage queue, the report - handles
 * them exactly like a model finding, distinguished only by `detector` and
 * `confidence`.
 */
export function scanForSecrets(
  text: string,
  options: SecretScanOptions = {},
): Finding[] {
  const findings: Finding[] = [];
  const max = options.maxFindings ?? 50;

  // Deduplicate on the secret itself. The same key pasted into four files in
  // one payload is one leaked credential to rotate, not four.
  const seen = new Set<string>();

  // --- Tier 1: published issuer formats. Certain. --------------------------
  for (const issuer of ISSUERS) {
    // Fresh RegExp per scan: a /g regex carries lastIndex between calls, so a
    // shared instance would start mid-string on the second file and silently
    // skip matches. A classic and completely invisible bug.
    const rx = new RegExp(issuer.pattern.source, issuer.pattern.flags);

    let m: RegExpExecArray | null;
    while ((m = rx.exec(text)) !== null && findings.length < max) {
      const value = m[0];
      if (isIgnorable(value) || seen.has(value)) continue;
      seen.add(value);

      const line = lineOf(text, m.index);
      findings.push({
        finding: `${issuer.name} committed to source. This credential is live until somebody revokes it, and if this file has ever been pushed it is in the repository's history permanently, where deleting the line does not remove it.`,
        domain: "Hardcoded Secret",
        severity: "Critical",
        cwe: issuer.cwe,
        remediation: `Revoke this credential at the provider first, before anything else - it should be assumed compromised. Then issue a replacement, supply it through an environment variable, and purge it from git history.`,
        affectedCode: redact(value),
        lineStart: line,
        lineEnd: line,
        detector: "secret",
        // A documented issuer prefix. Nothing was judged.
        confidence: "certain",
        detailedSteps: [
          `A ${issuer.name} appears at line ${line}${options.sourceLabel ? ` of ${options.sourceLabel}` : ""}. Anyone who can read this file can act as its owner. If the repository is public, assume automated scrapers already have it: keys committed to public repositories are typically found and used within minutes.`,
          `Revoke it at the provider now. Rotating before removing is the right order - removing the line first leaves a live key sitting in git history with nothing stopping its use.`,
          `Replace the literal with a value read from the environment, and confirm the file is clean: 'git log -p -S "<fragment>"' shows every commit that touched it, and the secret must be purged from those too.`,
        ],
      });
    }
  }

  // --- Tier 2: high entropy against a secret-sounding name. Probable. ------
  const assign = new RegExp(ASSIGNMENT.source, ASSIGNMENT.flags);
  let a: RegExpExecArray | null;
  while ((a = assign.exec(text)) !== null && findings.length < max) {
    const [, name, value] = a;

    if (!SECRET_NAME.test(nameWords(name))) continue;
    if (isIgnorable(value) || seen.has(value)) continue;
    if (shannonEntropy(value) < ENTROPY_THRESHOLD) continue;

    // Already reported by tier 1, with certainty. Reporting it again at a
    // lower confidence would make the same credential appear twice at two
    // different severities.
    if (ISSUERS.some((i) => new RegExp(i.pattern.source).test(value))) continue;

    seen.add(value);
    const line = lineOf(text, a.index);

    findings.push({
      finding: `A high-entropy value is assigned to "${name}", which suggests a credential written into source rather than supplied at runtime.`,
      domain: "Hardcoded Secret",
      severity: "Medium",
      cwe: "CWE-798",
      remediation: `If this is a real credential, revoke and rotate it, then read it from the environment. If it is test data, move it to a fixture file so it is obviously not live.`,
      affectedCode: `${name} = ${redact(value)}`,
      lineStart: line,
      lineEnd: line,
      detector: "secret",
      // The name suggests it and the entropy is consistent with it. Neither
      // proves it. A person decides, and the severity says so.
      confidence: "probable",
    });
  }

  return findings;
}
