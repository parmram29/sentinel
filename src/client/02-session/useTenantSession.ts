
import { useCallback, useEffect, useState } from "react";
import {
  currentTenant,
  tenantSignOut,
  type TenantIdentity,
} from "../../lib/tenant-client";

// Mirrors useAuthSession.ts exactly, one layer down - a tenant identity
// and an operator identity are resolved independently (separate cookies,
// separate server tables) and must stay that way on the client too, so
// App.tsx holds both hooks side by side rather than one hook trying to
// represent either kind of session.
export function useTenantSession() {
  const [tenant, setTenant] = useState<TenantIdentity | null>(null);
  const [tenantLoading, setTenantLoading] = useState(true);

  const refresh = useCallback(async () => {
    const identity = await currentTenant();
    setTenant(identity);
    return identity;
  }, []);

  useEffect(() => {
    let cancelled = false;

    currentTenant().then((identity) => {
      if (cancelled) return;
      setTenant(identity);
      setTenantLoading(false);
    });

    return () => {
      cancelled = true;
    };
  }, []);

  const signOut = useCallback(async () => {
    setTenant(null);
    await tenantSignOut();
  }, []);

  return { tenant, tenantLoading, signOut, refresh };
}
