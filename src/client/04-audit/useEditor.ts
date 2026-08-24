/**
 * ===========================================================================
 *  C4.1  EDITOR STATE - the text on screen and the report beside it
 * ===========================================================================
 *
 *  WHY THIS TINY HOOK EXISTS
 *    Two different features write to the same three values:
 *
 *      the file workspace (C3.2)  when you click a file, it loads that file's
 *                                 content and the findings attached to it
 *      the audit runner   (C4.2)  when an audit finishes, it writes the report
 *
 *    If either owned the state, the other would have to import it, and the two
 *    would depend on each other in a circle. Hoisting the shared values into
 *    their own hook breaks that: both depend on this, and this depends on
 *    nothing.
 *
 *    That is the general fix for a circular dependency - find what the two
 *    sides actually share, and give it its own home.
 */
import { useState } from "react";
import type { AuditResult } from "../../types";

export interface Editor {
  inputCode: string;
  setInputCode: React.Dispatch<React.SetStateAction<string>>;
  auditResult: AuditResult | null;
  setAuditResult: React.Dispatch<React.SetStateAction<AuditResult | null>>;
  error: string | null;
  setError: React.Dispatch<React.SetStateAction<string | null>>;
}

export function useEditor(): Editor {
  const [inputCode, setInputCode] = useState("");
  const [auditResult, setAuditResult] = useState<AuditResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  return {
    inputCode,
    setInputCode,
    auditResult,
    setAuditResult,
    error,
    setError,
  };
}
