/**
 * ===========================================================================
 *  C6.1  URL SCAN - fetch a page, then offer to audit it
 * ===========================================================================
 *
 *  THE TWO-STEP FLOW, AND WHY IT IS TWO STEPS
 *    Fetching and auditing are separate actions on purpose. After the fetch
 *    the user is offered a box to paste BACKEND source into - because a page's
 *    HTML and JavaScript only show the client half of an application, and most
 *    interesting findings live on the server side.
 *
 *    Auditing immediately would remove that opportunity.
 *
 *  WHERE THE SAFETY LIVES
 *    Nothing here validates the URL. That is deliberate: the SERVER must be
 *    the one to refuse a private address (server section 3.3), because it is
 *    the machine doing the fetching. A check here would be advisory at best
 *    and trivially bypassed with curl.
 */
import { useState } from "react";
import { fetchUrlContent } from "../../services/auditService";

export interface UrlFetchResult {
  content: string;
  scriptCount: number;
  url: string;
}

export function useUrlScan(
  onError: (message: string) => void,
  /** See useAuditRunner: a function, because a challenge token is single use. */
  getCaptchaToken?: () => Promise<string | null>,
) {
  const [urlInput, setUrlInput] = useState("");
  const [isFetchingUrl, setIsFetchingUrl] = useState(false);
  const [urlFetchResult, setUrlFetchResult] = useState<UrlFetchResult | null>(null);
  const [showSourcePrompt, setShowSourcePrompt] = useState(false);
  const [urlSourceCode, setUrlSourceCode] = useState("");

  const fetchUrl = async () => {
    if (!urlInput.trim()) return;

    setIsFetchingUrl(true);
    setUrlFetchResult(null);
    setShowSourcePrompt(false);
    setUrlSourceCode("");
    onError("");

    try {
      const result = await fetchUrlContent(urlInput.trim(), await getCaptchaToken?.());
      setUrlFetchResult(result);
      setShowSourcePrompt(true);
    } catch (err: any) {
      onError(err.message || "Failed to fetch URL.");
    } finally {
      setIsFetchingUrl(false);
    }
  };

  /**
   * The payload to audit: the fetched page, optionally with pasted source
   * appended under a clear marker so the model can tell the two apart.
   */
  const buildPayload = (includeSource: boolean): string | null => {
    if (!urlFetchResult) return null;
    return includeSource && urlSourceCode.trim()
      ? `${urlFetchResult.content}\n\n--- User-Provided Source Code ---\n${urlSourceCode}`
      : urlFetchResult.content;
  };

  return {
    urlInput,
    setUrlInput,
    isFetchingUrl,
    urlFetchResult,
    showSourcePrompt,
    setShowSourcePrompt,
    urlSourceCode,
    setUrlSourceCode,
    fetchUrl,
    buildPayload,
  };
}
