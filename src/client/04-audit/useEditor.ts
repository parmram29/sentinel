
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
