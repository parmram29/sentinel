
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
      
      
      scriptPromise = null;
      reject(new Error("The challenge script could not be loaded."));
    };
    document.head.appendChild(el);
  });

  return scriptPromise;
}

export interface CaptchaHandle {
  
  required: boolean;
  
  containerRef: React.RefObject<HTMLDivElement | null>;
  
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
      
      
      
      const timer = setTimeout(() => {
        api.reset(id);
        reject(new Error("The challenge timed out. Please try again."));
      }, 20_000);

      
      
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
