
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
      
      if (cancelled) return;
      setSession(identity);
      setAuthLoading(false);
    });

    return () => {
      cancelled = true;
    };
  }, []);

  const logout = useCallback(async () => {
    
    
    
    setSession(null);
    await apiSignOut();
  }, []);

  return { session, authLoading, showLogin, setShowLogin, logout, refresh };
}
