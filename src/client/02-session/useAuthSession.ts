/**
 * ===========================================================================
 *  C2.1  AUTH SESSION - who is signed in, if anyone
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Tracks the Supabase session and exposes whether the login screen should
 *    be shown.
 *
 *  THE BLANK-PAGE BUG THIS GUARDS AGAINST
 *    When VITE_SUPABASE_URL / VITE_SUPABASE_ANON_KEY are missing from a build,
 *    there is no Supabase client at all. Touching it here would throw AFTER
 *    render, which unmounts the whole React tree and replaces the explanatory
 *    screen with a completely blank page.
 *
 *    The first fix only added the explanation screen and STILL went blank,
 *    because this effect ran anyway. Both guards are required: the screen, and
 *    the early return below. A fix that is almost right can look identical to
 *    no fix at all.
 *
 *  REMEMBER
 *    VITE_ variables are inlined at BUILD time. Setting them and restarting
 *    does nothing - the bundle has to be rebuilt.
 */
import { useEffect, useState } from "react";
import { supabase, supabaseConfigured } from "../../lib/supabase";

export function useAuthSession() {
  const [session, setSession] = useState<any>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [showLogin, setShowLogin] = useState(false);

  useEffect(() => {
    // See the header: without a client there is nothing to ask.
    if (!supabaseConfigured) {
      setAuthLoading(false);
      return;
    }

    supabase.auth.getSession().then(({ data: { session } }) => {
      setSession(session);
      setAuthLoading(false);
    });

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) =>
      setSession(session),
    );
    return () => subscription.unsubscribe();
  }, []);

  const logout = async () => {
    await supabase.auth.signOut();
    setSession(null);
  };

  /** Re-read the session after the login form reports success. */
  const refresh = () =>
    supabase.auth.getSession().then(({ data: { session } }) => setSession(session));

  return { session, authLoading, showLogin, setShowLogin, logout, refresh };
}
