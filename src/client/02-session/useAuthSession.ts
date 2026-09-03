/**
 * ===========================================================================
 *  C2.1  AUTH SESSION - who is signed in, from the server's point of view
 * ===========================================================================
 *
 *  WHAT CHANGED
 *    This used to hold a Supabase session object and subscribe to that
 *    library's auth state. It now asks the server, once, and remembers the
 *    answer.
 *
 *  WHY THERE IS NO TOKEN IN THIS FILE
 *    There cannot be. The session lives in an HttpOnly cookie, which
 *    JavaScript is forbidden to read - so an attacker who gets a script onto
 *    the page cannot steal it either. See src/lib/auth-client.ts.
 *
 *    That is a real trade: no token also means no client-side expiry check,
 *    so the interface learns a session has ended by being told 401. That is
 *    handled where requests are made, not guessed at here.
 *
 *  WHY THERE IS NO onAuthStateChange EQUIVALENT
 *    Supabase pushed changes; this polls once on mount and after sign in or
 *    out. Sessions last eight hours and change only when this tab causes it,
 *    so a subscription would be machinery for an event that does not happen.
 *
 *  EDIT THIS FILE WHEN
 *    - a second factor is added to the sign-in flow
 *    - the interface needs to react to a session ending mid-use
 */
import { useCallback, useEffect, useState } from "react";
import {
  currentIdentity,
  signOut as apiSignOut,
  type AuthIdentity,
} from "../../lib/auth-client";

export function useAuthSession() {
  const [session, setSession] = useState<AuthIdentity | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [showLogin, setShowLogin] = useState(false);

  const refresh = useCallback(async () => {
    const identity = await currentIdentity();
    setSession(identity);
    return identity;
  }, []);

  useEffect(() => {
    let cancelled = false;

    currentIdentity().then((identity) => {
      // A resolved promise after unmount would set state on a dead component.
      if (cancelled) return;
      setSession(identity);
      setAuthLoading(false);
    });

    return () => {
      cancelled = true;
    };
  }, []);

  const logout = useCallback(async () => {
    // Clear locally FIRST. The server call is what actually revokes the
    // session, but the interface should not sit on a signed-in screen waiting
    // for a network round trip to tell it something it already decided.
    setSession(null);
    await apiSignOut();
  }, []);

  return { session, authLoading, showLogin, setShowLogin, logout, refresh };
}
