/**
 * ===========================================================================
 *  C5.1  AUDIT HISTORY - past reports, grouped into sessions
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Keeps the last 50 reports in localStorage, grouped by "session".
 *
 *  WHAT A SESSION IS, AND WHY
 *    A codebase often gets uploaded in several parts. Without grouping, those
 *    audits read as unrelated entries in a flat list. A session ties them
 *    together so the history reads as ONE continuing report.
 *
 *    The session id is persisted, so a page refresh does not silently split a
 *    run in half. Starting a new one is deliberate - a button, not a timeout.
 *
 *  WHY IDS COME FROM newId() AND NOT crypto.randomUUID()
 *    Because calling it directly here produced a blank white page in Safari
 *    while working perfectly in Chrome - it throws outside a secure context,
 *    and this runs inside a useState initializer, so the throw unmounted the
 *    whole app. See src/lib/id.ts.
 *
 *  WHY EVERY localStorage CALL IS WRAPPED IN try/catch
 *    localStorage throws in private-browsing modes, when the quota is full,
 *    and when a browser is configured to block site data. None of those should
 *    take down the app: history is a convenience, not the product.
 *
 *  EDIT THIS FILE WHEN
 *    - you want more or fewer entries kept (HISTORY_LIMIT)
 *    - history should live on the server instead of the browser
 */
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
      /* storage unavailable - fall through to a fresh id */
    }
    const fresh = newId();
    try {
      localStorage.setItem(SESSION_KEY, fresh);
    } catch {
      /* ignore */
    }
    return fresh;
  });

  useEffect(() => {
    try {
      const stored = localStorage.getItem(HISTORY_KEY);
      if (stored) setHistory(JSON.parse(stored));
    } catch {
      // Corrupt JSON would break every render, so discard it rather than
      // leaving the app permanently broken by one bad write.
      localStorage.removeItem(HISTORY_KEY);
    }
  }, []);

  const startNewSession = () => {
    const fresh = newId();
    try {
      localStorage.setItem(SESSION_KEY, fresh);
    } catch {
      /* ignore */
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
        /* over quota - keep it in memory for this tab at least */
      }
      return updated;
    });
  };

  const clearHistory = () => {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      /* ignore */
    }
  };

  /**
   * History grouped by session, newest first.
   *
   * Entries are already newest-first, so one pass is enough: start a new group
   * whenever the session id changes. O(n) in entries, no sorting needed.
   */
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
