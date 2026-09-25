
import { useEffect, useState } from "react";
import type { AuditResult, HistoryEntry } from "../../types";
import { newId } from "../../lib/id";

const HISTORY_KEY = "sentinel_audit_history";
const SESSION_KEY = "sentinel_session_id";
const HISTORY_LIMIT = 50;

export interface SessionGroup {
  id: string;
  entries: HistoryEntry[];
  isCurrent: boolean;
}

export function useAuditHistory() {
  const [history, setHistory] = useState<HistoryEntry[]>([]);

  const [sessionId, setSessionId] = useState<string>(() => {
    try {
      const existing = localStorage.getItem(SESSION_KEY);
      if (existing) return existing;
    } catch {
      
    }
    const fresh = newId();
    try {
      localStorage.setItem(SESSION_KEY, fresh);
    } catch {
      
    }
    return fresh;
  });

  useEffect(() => {
    try {
      const stored = localStorage.getItem(HISTORY_KEY);
      if (stored) setHistory(JSON.parse(stored));
    } catch {
      
      
      localStorage.removeItem(HISTORY_KEY);
    }
  }, []);

  const startNewSession = () => {
    const fresh = newId();
    try {
      localStorage.setItem(SESSION_KEY, fresh);
    } catch {
      
    }
    setSessionId(fresh);
  };

  const saveToHistory = (
    result: AuditResult,
    input: string,
    filePath?: string,
  ) => {
    const entry: HistoryEntry = {
      id: newId(),
      timestamp: Date.now(),
      trailId: result.managementSummary.auditTrailId,
      complianceStatus: result.managementSummary.complianceStatus,
      isSecure: result.isSecure,
      findingCount: result.findings.length,
      inputSummary: input.slice(0, 120).replace(/\s+/g, " "),
      result,
      sessionId,
      filePath,
    };

    setHistory((prev) => {
      const updated = [entry, ...prev].slice(0, HISTORY_LIMIT);
      try {
        localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
      } catch {
        
      }
      return updated;
    });
  };

  const clearHistory = () => {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      
    }
  };

  
  const sessionGroups: SessionGroup[] = (() => {
    const groups: SessionGroup[] = [];
    for (const entry of history) {
      const key = entry.sessionId ?? "legacy";
      const last = groups[groups.length - 1];
      if (last && last.id === key) last.entries.push(entry);
      else groups.push({ id: key, entries: [entry], isCurrent: key === sessionId });
    }
    return groups;
  })();

  return {
    history,
    sessionId,
    sessionGroups,
    saveToHistory,
    clearHistory,
    startNewSession,
  };
}
