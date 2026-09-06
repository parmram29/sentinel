/**
 * ===========================================================================
 *  3.5  THREAT SIGNATURES - notice a nasty payload, but do not refuse it
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Scans an incoming payload for patterns that look like attack strings and
 *    returns their labels.
 *
 *  WHY IT DOES NOT BLOCK - THIS IS THE IMPORTANT PART
 *    Sentinel is a security auditor. Its users are SUPPOSED to paste code
 *    containing SQL injection, XSS and command injection - that is the whole
 *    product. Blocking on these patterns would break the app's core use case.
 *
 *    So the result is logged, never enforced. It exists so an operator can see
 *    "someone submitted something that looked like an attack" in the SIEM feed
 *    and judge for themselves.
 *
 *  BIG-O NOTE
 *    O(n) in payload length for well-behaved patterns. Regex backtracking can
 *    be O(2^n) in theory; mitigated here because the patterns are simple and
 *    bounded ({0,20}, {0,80}) and the payload itself is capped (1.2.2).
 *
 *  EDIT THIS FILE WHEN
 *    - you want to recognise another attack shape (add to THREAT_SIGNATURES)
 */

export const THREAT_SIGNATURES: { label: string; pattern: RegExp }[] = [
  {
    label: "SQLi",
    pattern: /(\bUNION\b.{0,20}\bSELECT\b|\bDROP\b.{0,10}\bTABLE\b)/i,
  },
  { label: "XSS", pattern: /<script[\s\S]*?>[\s\S]*?<\/script>/i },
  { label: "PathTraversal", pattern: /\.\.[/\\]/ },
  {
    label: "TemplateInjection",
    pattern: /\$\{[\s\S]{0,80}\}|#\{[\s\S]{0,80}\}/,
  },
  { label: "SSRF", pattern: /(wget|curl)\s+https?:\/\//i },
  {
    label: "CodeInjection",
    pattern: /\b(eval|exec|system|passthru|shell_exec)\s*\(/i,
  },
  { label: "XXE", pattern: /<!ENTITY\s/i },
  { label: "LDAP_Injection", pattern: /[)(|*\\].*(?:uid|cn|dc)=/i },
];

export function scanForThreats(payload: string): string[] {
  return THREAT_SIGNATURES.filter(({ pattern }) => pattern.test(payload)).map(
    ({ label }) => label,
  );
}
