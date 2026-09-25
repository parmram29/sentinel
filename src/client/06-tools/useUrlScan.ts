
import { useState } from "react";
import { fetchUrlContent } from "../../services/auditService";

export interface UrlFetchResult {
  content: string;
  scriptCount: number;
  url: string;
}

export function useUrlScan(
  onError: (message: string) => void,
  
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
