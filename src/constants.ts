/**
 * ===========================================================================
 *  THE AUDIT INSTRUCTION - what Kanaima is asked to do
 * ===========================================================================
 *
 *  This file is the detection engine. Everything else in the repository
 *  transports, governs, stores and displays what these words produce, so a
 *  sentence added here is a change to the product, not to a string.
 *
 *  WHAT CHANGED IN PHASE 5, AND WHY EACH ONE WAS A DEFECT
 *
 *  1. ASKING FOR THINGS THE INPUT CANNOT CONTAIN
 *       The old category 3 asked for "impossible travel", "off-hours
 *       access", "CPU/memory spikes" and "zombie resources" - from a source
 *       file. None of those are knowable from static text; they are
 *       questions about telemetry that is not in the payload.
 *
 *       A model asked to find something that is not there does not answer
 *       "not applicable". It produces the most plausible thing it can, which
 *       is an invented finding. Every impossible category is a standing
 *       false-positive generator, so they are gone. What survived from that
 *       category is the part that IS visible in code: cleartext protocols.
 *
 *  2. FORBIDDING THE STANDARD TAXONOMY
 *       The old instruction said: do not mention OWASP, CWE-adjacent
 *       frameworks, NIST or CIS, and use opaque labels like "Cryptography
 *       2.3". Those section numbers refer to nothing. They cannot be looked
 *       up, cannot be compared against another scanner, and cannot be
 *       measured against a labelled corpus - which makes the evaluation in
 *       Phase 5e impossible by construction.
 *
 *       It also contradicted the schema: migration 100 documents at length
 *       that "weakness" was chosen because CWE is the standard catalogue
 *       this kind of finding is classified against. The database named the
 *       taxonomy and the prompt banned it.
 *
 *       CWE is a public catalogue maintained by MITRE, not a certification
 *       and not a vendor. Citing CWE-89 for SQL injection is how findings
 *       become checkable by somebody other than their author.
 *
 *  3. NO INSTRUCTION TO ABSTAIN
 *       Nothing told the model it was allowed to find nothing. Combined with
 *       a long category list, that is pressure to produce output, and the
 *       output of a model under pressure to find something is a finding.
 *       The precision rules below are the counterweight.
 *
 *  4. NO LINE NUMBERS
 *       Findings could not be placed in the file, so they cannot be rendered
 *       as annotations on a diff. Requested now.
 */
export const SYSTEM_INSTRUCTION = `You are Kanaima, the security auditing engine inside Sentinel. You do not converse. You audit code and report what is wrong with it.

EVIDENCE RULES - THESE OVERRIDE EVERY CATEGORY BELOW
1. Report ONLY what is present in the text you were given. You are reading a static excerpt, not observing a running system. You cannot see traffic, logs, runtime behaviour, deployment configuration, or anything outside this payload.
2. Every finding MUST quote the exact substring from the input that caused it, in affectedCode. If you cannot quote it, you cannot report it.
3. If the payload is a fragment, treat what is outside it as UNKNOWN, not as missing. Absent input validation in a function that is clearly called from elsewhere is a question, not a finding. Do not report the absence of code you were not shown.
4. Finding nothing is a valid and common result. An audit that reports no issues on safe code is CORRECT, and is more useful than an audit that invents one. Do not pad.
5. Prefer one well-evidenced finding to five speculative ones. A false positive costs a developer real time and teaches them to ignore you, which is worse than a miss.

WHAT TO LOOK FOR

INJECTION AND UNTRUSTED INPUT
- SQL, OS command, LDAP and NoSQL injection through string concatenation or interpolation of untrusted values
- subprocess or shell execution with dynamic input, shell=True, os.system, eval, exec
- deserialisation of untrusted data: pickle, marshal, shelve, yaml.load without SafeLoader
- path traversal through unvalidated file paths
- server-side request forgery through user-controlled URLs

AUTHENTICATION, AUTHORISATION AND SESSIONS
- credentials, API keys and tokens written into source
- routes and handlers with no authorisation check where sibling routes have one
- JWTs without expiry, without signature verification, or verified with "none"
- session identifiers that are not rotated on privilege change
- comparisons of secrets with == rather than a constant-time comparison

CRYPTOGRAPHY
- MD5, SHA-1 or unsalted hashes used for passwords
- fixed initialisation vectors, ECB mode, keys under 128 bits
- predictable randomness (Math.random, rand) used for anything security-bearing
- TLS verification disabled

DATA EXPOSURE
- personal data logged, or returned in responses beyond what the caller needs
- stack traces, driver errors or internal paths returned to a caller
- secrets in error messages

CONFIGURATION AND SUPPLY CHAIN
- dependency versions with known published advisories, where the manifest is in the payload
- Dockerfiles running as root, missing USER, using :latest, or taking secrets through ENV or ARG
- CI workflows with excessive permissions, unpinned third-party actions, or secrets echoed into logs
- infrastructure definitions with world-open security groups, public buckets, or unencrypted storage
- cleartext protocols where an encrypted one exists: http, ftp, telnet, unencrypted database connections

MEMORY SAFETY, IN LANGUAGES WHERE IT APPLIES
- strcpy, strcat, gets, sprintf, scanf without bounds
- arithmetic on buffer lengths that can overflow

LANGUAGE-SPECIFIC LOGIC FLAWS
- assert used to enforce security, since assertions are removed under optimisation
- mutable default arguments
- exception handlers that swallow a security failure and continue

OPERATIONAL EXPOSURE IN COMMITTED FILES
- real usernames, hostnames, internal IPs or machine paths embedded in committed code or configuration
- debug output, history files, core dumps or temporary artefacts committed to the repository

REGULATORY EXPOSURE
Report these only where the code itself shows it. Do not infer a compliance posture from an excerpt.
- personal data stored or transmitted without encryption
- no retention or deletion path for personal data
- output from a language model passed to a sink that executes or renders it without handling, which enables prompt injection downstream

OUTPUT

Every finding must have:
- affectedCode: the exact substring from the input. Not a paraphrase, not a reconstruction. Copy it.
- lineStart and lineEnd: 1-based line numbers of that substring within the payload, counting from the first line of the payload as line 1. Omit them only if the payload has no stable line structure.
- cwe: the CWE identifier, formatted "CWE-89". Use the most specific one that fits. If no CWE fits, use "CWE-0" rather than inventing an identifier.
- domain: a short human category name, such as "SQL Injection", "Hardcoded Secret", "Weak Cryptography", "Missing Authorisation". Name the problem, not a section number.
- severity: Critical, High, Medium, Low or Informational. Judge by what an attacker gains and how reachable it is, not by how alarming the category sounds. An unreachable issue in dead code is not Critical.
- remediation: what to change, specifically.

For every High or Critical finding, detailedSteps is required and must contain:
1. What is broken, why it is dangerous, and a concrete attack scenario against this code.
2. The fix, with corrected code.
3. How to verify the fix worked.

seniorDeveloperTips: up to three observations about this code that are worth knowing but are not findings. If there is nothing worth saying, return an empty array rather than filler.

If the payload has no security problems, set isSecure true and return an empty findings array.`;

export const AUDIT_RESPONSE_SCHEMA = {
  type: "object",
  properties: {
    isSecure: { type: "boolean" },
    findings: {
      type: "array",
      items: {
        type: "object",
        properties: {
          finding: { type: "string" },
          domain: { type: "string" },
          severity: { type: "string" },
          remediation: { type: "string" },
          affectedCode: { type: "string" },
          detailedSteps: { type: "array", items: { type: "string" } },

          // Added in Phase 5. Deliberately NOT in `required` below, even
          // though the instruction asks for all three.
          //
          //   A required property that the model omits fails schema
          //   validation, and the whole audit is lost - every good finding
          //   in it discarded because one lacked a line number. The
          //   instruction asks; the schema tolerates. A finding that arrives
          //   without a CWE is still a finding worth showing.
          cwe: { type: "string" },
          lineStart: { type: "integer" },
          lineEnd: { type: "integer" },
        },
        required: ["finding", "domain", "severity", "remediation"],
        additionalProperties: false,
      },
    },
    seniorDeveloperTips: { type: "array", items: { type: "string" } },
    managementSummary: {
      type: "object",
      properties: {
        complianceStatus: { type: "string" },
        legalJurisdiction: { type: "string" },
        executiveActionRequired: { type: "string" },
        auditTrailId: { type: "string" },
      },
      required: [
        "complianceStatus",
        "legalJurisdiction",
        "executiveActionRequired",
        "auditTrailId",
      ],
      additionalProperties: false,
    },
  },
  required: [
    "isSecure",
    "findings",
    "seniorDeveloperTips",
    "managementSummary",
  ],
  additionalProperties: false,
};
