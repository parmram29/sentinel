/**
 * ===========================================================================
 *  C7.1  GATE SCREENS - the three states before the app can render
 * ===========================================================================
 *
 *  WHAT THESE ARE
 *    Full-page states that REPLACE the app rather than appearing inside it.
 *    They live together because they share that property, and because seeing
 *    all three in one file makes the startup sequence obvious:
 *
 *      still loading     ->  spinner                      (transient)
 *      login required    ->  AuthGate                     (handled in App)
 *
 *  ONE SCREEN WAS DELETED HERE, AND THAT IS THE INTERESTING PART
 *    ConfigMissingScreen used to explain, at length, that the bundle had been
 *    built without VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY - and that
 *    setting them now would not help, because VITE_ variables are inlined at
 *    BUILD time and the app had to be rebuilt. It existed because that
 *    failure was otherwise a BLANK WHITE PAGE with the cause visible only in
 *    a console nobody had open.
 *
 *    It is gone because the situation it explained can no longer arise. With
 *    Supabase retired, the client has NO build-time configuration at all: it
 *    talks to /api/auth on its own origin, and the session is a cookie the
 *    browser manages.
 *
 *    Deleting a screen because a whole class of failure stopped existing is a
 *    better outcome than writing a clearer version of it. The best error
 *    message is the one that can never be shown.
 */
import { AlertTriangle, Loader2 } from "lucide-react";

export function LoadingScreen() {
  return (
    <div className="min-h-screen bg-zinc-950 flex items-center justify-center">
      <Loader2 className="w-8 h-8 text-emerald-500 animate-spin" />
    </div>
  );
}
