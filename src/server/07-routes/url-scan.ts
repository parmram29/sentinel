/**
 * ===========================================================================
 *  7.2  POST /api/url-scan - fetch a page and its scripts for auditing
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Fetches a URL's HTML, pulls out inline scripts, follows up to three
 *    external script sources, and returns the lot as one auditable payload.
 *
 *  THE DANGEROUS PART
 *    This route makes the SERVER fetch a URL the USER chose. That is the
 *    definition of SSRF, so every fetch here goes through safeFetch (3.3),
 *    which resolves DNS and revalidates every redirect hop. Never call plain
 *    fetch() in this file.
 *
 *  WHY AN SSRF ATTEMPT EARNS A STRIKE
 *    Typing a bad URL gets a 400. Pointing at 169.254.169.254 is not a typo -
 *    it is someone probing for cloud credentials, so it gets a 403 and a
 *    strike (3.1).
 *
 *  THE CAPS ARE DELIBERATE
 *    200 KB of HTML, 3 external scripts, 50 KB each, 10-second timeout. A
 *    hostile page could otherwise stream forever, and every byte fetched
 *    becomes input tokens someone pays for.
 */
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { assertPublicUrl, safeFetch } from "../03-security/ssrf.js";

const HTML_CAP = 200_000;
const SCRIPT_CAP = 50_000;
const MAX_EXTERNAL_SCRIPTS = 3;
const FETCH_TIMEOUT_MS = 10_000;
const UA = "Sentinel-Lite/2.0 Security-Auditor";

export async function urlScanRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  try {
    const { url } = req.body;
    if (!url || typeof url !== "string")
      return res.status(400).json({ error: "URL is required." });

    // --- 1. Is this URL safe to fetch at all? ----------------------------
    let parsed: URL;
    try {
      parsed = await assertPublicUrl(url);
    } catch (e: any) {
      const message = e?.message ?? "Invalid URL.";
      if (message.includes("Private/internal")) {
        strike(ip, `SSRF attempt: ${url.slice(0, 80)}`, rid);
        return res.status(403).json({ error: message });
      }
      return res.status(400).json({ error: "Invalid URL." });
    }

    siem("INFO", "URL_SCAN_REQUEST", ip, rid, { url: url.slice(0, 200) });

    // --- 2. Fetch the page, with a timeout -------------------------------
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    let html: string;
    try {
      const r = await safeFetch(url, {
        signal: controller.signal,
        headers: { "User-Agent": UA },
      });
      clearTimeout(timeout);
      if (!r.ok)
        return res.status(502).json({ error: `URL returned ${r.status}.` });
      html = (await r.text()).slice(0, HTML_CAP);
    } catch (e: any) {
      clearTimeout(timeout);
      return res.status(502).json({
        error:
          e.name === "AbortError"
            ? "Request timed out."
            : "Failed to fetch URL.",
      });
    }

    // --- 3. Inline scripts -----------------------------------------------
    const scriptMatches = [
      ...html.matchAll(/<script(?![^>]*src)[^>]*>([\s\S]*?)<\/script>/gi),
    ];
    const inlineScripts = scriptMatches
      .map((m) => m[1].trim())
      .filter((s) => s.length > 0)
      .join("\n\n");

    // --- 4. External scripts, first-party only ---------------------------
    // CDN and analytics bundles are huge, third-party, and not what the user
    // asked to audit - skipping them saves tokens and noise.
    const scriptSrcs = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)]
      .map((m) => m[1])
      .filter((s) => !s.includes("cdn") && !s.includes("analytics"))
      .slice(0, 5);

    const origin = `${parsed.protocol}//${parsed.host}`;
    const fetchedScripts: string[] = [];
    for (const src of scriptSrcs.slice(0, MAX_EXTERNAL_SCRIPTS)) {
      try {
        const fullSrc = src.startsWith("http")
          ? src
          : `${origin}${src.startsWith("/") ? "" : "/"}${src}`;
        const r = await safeFetch(fullSrc, { headers: { "User-Agent": UA } });
        if (r.ok)
          fetchedScripts.push(
            `--- External Script: ${src} ---\n${(await r.text()).slice(0, SCRIPT_CAP)}`,
          );
      } catch {
        // One unreachable script must not fail the whole scan.
      }
    }

    // --- 5. Assemble one auditable payload -------------------------------
    const content = [
      `--- Page HTML: ${url} ---\n${html}`,
      inlineScripts ? `--- Inline Scripts ---\n${inlineScripts}` : "",
      ...fetchedScripts,
    ]
      .filter(Boolean)
      .join("\n\n");

    res.json({
      content,
      scriptCount: scriptMatches.length + fetchedScripts.length,
      url,
    });
  } catch (err: any) {
    siem("HIGH", "URL_SCAN_ERROR", ip, rid, { error: err?.message });
    res.status(500).json({ error: "Failed to scan URL." });
  }
}
