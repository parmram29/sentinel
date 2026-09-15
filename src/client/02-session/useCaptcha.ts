/**
 * ===========================================================================
 *  C2.2  THE CHALLENGE WIDGET - loaded only when the server asks for one
 * ===========================================================================
 *
 *  WHY THE SCRIPT IS NOT IN index.html
 *    Most people running Sentinel run it for themselves, with no CAPTCHA
 *    configured and frequently no internet - the Kali machine audits offline.
 *    A <script src="https://challenges.cloudflare.com/..."> in the document
 *    head would be fetched by every one of them, on every load, to power a
 *    feature they have switched off. On an offline machine it is a hanging
 *    request in front of the page.
 *
 *    So the script is injected only after GET /api/runtime says a site key
 *    exists, which is the same rule the rest of this UI follows: the server
 *    decides how the application behaves, and the front end asks (C1.1).
 *
 *  WHY THE TOKEN IS NOT KEPT IN STATE FOR LATER
 *    A Turnstile token is single use and expires in about five minutes.
 *    Holding one and reusing it produces a "timeout-or-duplicate" refusal
 *    that looks exactly like a failing CAPTCHA, so this asks for a fresh one
 *    per request instead. execute() is the whole interface: it renders a
 *    challenge, waits for it, and resolves with a token good for one call.
 *
 *  WHEN THERE IS NO CAPTCHA
 *    execute() resolves with null and callers send no header. The server, in
 *    the same configuration, is not checking for one. Nothing branches twice.
 */
import { useCallback, useEffect, useRef, useState } from "react";

const SCRIPT_ID = "cf-turnstile";
const SCRIPT_SRC =
  "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

interface TurnstileApi {
  render: (
    container: HTMLElement,
    options: {
      sitekey: string;
      callback: (token: string) => void;
      "error-callback": () => void;
      "timeout-callback"?: () => void;
      execution?: "render" | "execute";
      appearance?: "always" | "execute" | "interaction-only";
      theme?: "auto" | "light" | "dark";
    },
  ) => string;
  execute: (widgetId: string) => void;
  reset: (widgetId: string) => void;
  remove: (widgetId: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

/** Load the script once per page, however many hooks want it. */
let scriptPromise: Promise<void> | null = null;

function loadScript(): Promise<void> {
  if (scriptPromise) return scriptPromise;

  scriptPromise = new Promise((resolve, reject) => {
    if (document.getElementById(SCRIPT_ID)) return resolve();

    const el = document.createElement("script");
    el.id = SCRIPT_ID;
    el.src = SCRIPT_SRC;
    el.async = true;
    el.defer = true;
    el.onload = () => resolve();
    el.onerror = () => {
      // Let a later attempt retry rather than caching the failure forever:
      // this fails on a dropped connection as readily as on a blocked domain.
      scriptPromise = null;
      reject(new Error("The challenge script could not be loaded."));
    };
    document.head.appendChild(el);
  });

  return scriptPromise;
}

export interface CaptchaHandle {
  /** True when the server asked for challenges at all. */
  required: boolean;
  /** Where the widget draws itself. Render this div whenever required. */
  containerRef: React.RefObject<HTMLDivElement | null>;
  /**
   * A token for exactly one request, or null when no CAPTCHA is configured.
   * Rejects with a message worth showing when the challenge cannot complete.
   */
  execute: () => Promise<string | null>;
}

export function useCaptcha(siteKey: string | null | undefined): CaptchaHandle {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetId = useRef<string | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    if (!siteKey) return;

    let cancelled = false;

    loadScript()
      .then(() => {
        if (cancelled || !containerRef.current || !window.turnstile) return;
        if (widgetId.current !== null) return;

        // execution:"execute" with appearance:"interaction-only" means no
        // visible box until a challenge is actually needed, and nothing at
        // all for a visitor Cloudflare is already confident about. The point
        // is to price out scripts, not to tax people with puzzles.
        widgetId.current = window.turnstile.render(containerRef.current, {
          sitekey: siteKey,
          execution: "execute",
          appearance: "interaction-only",
          theme: "auto",
          callback: () => {},
          "error-callback": () => {},
        });
        setReady(true);
      })
      .catch(() => {
        // Leave ready false. execute() then explains itself rather than
        // hanging on a promise that will never settle.
      });

    return () => {
      cancelled = true;
      if (widgetId.current !== null && window.turnstile) {
        window.turnstile.remove(widgetId.current);
        widgetId.current = null;
      }
    };
  }, [siteKey]);

  const execute = useCallback((): Promise<string | null> => {
    if (!siteKey) return Promise.resolve(null);

    if (!ready || widgetId.current === null || !window.turnstile)
      return Promise.reject(
        new Error(
          "The challenge could not load. A privacy extension or an ad blocker " +
            "may be blocking challenges.cloudflare.com.",
        ),
      );

    const api = window.turnstile;
    const id = widgetId.current;

    return new Promise((resolve, reject) => {
      // A stuck widget must not leave the button spinning forever. Twenty
      // seconds is far longer than a challenge takes and short enough to
      // fail while somebody is still watching.
      const timer = setTimeout(() => {
        api.reset(id);
        reject(new Error("The challenge timed out. Please try again."));
      }, 20_000);

      // Re-rendering with fresh callbacks is how one widget serves many
      // requests: each execute() installs the handlers for its own token.
      api.reset(id);
      (api as any).render(containerRef.current!, {
        sitekey: siteKey,
        execution: "execute",
        appearance: "interaction-only",
        theme: "auto",
        callback: (token: string) => {
          clearTimeout(timer);
          resolve(token);
        },
        "error-callback": () => {
          clearTimeout(timer);
          reject(new Error("The challenge failed. Please try again."));
        },
        "timeout-callback": () => {
          clearTimeout(timer);
          reject(new Error("The challenge expired. Please try again."));
        },
      });

      api.execute(id);
    });
  }, [siteKey, ready]);

  return { required: Boolean(siteKey), containerRef, execute };
}
