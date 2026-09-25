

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
