/**
 * ===========================================================================
 *  5.1  SUPABASE - verify that a token belongs to a real account
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Holds the admin client and turns an Authorization header into a user.
 *
 *  WHAT IT DELIBERATELY DOES NOT DO
 *    Decide whether that user is allowed to do anything. That is 5.2's job,
 *    and keeping the two apart is the whole point - see the warning there.
 *
 *  SECURITY NOTE
 *    SUPABASE_SERVICE_ROLE_KEY bypasses every row-level security rule in the
 *    database. It must never be prefixed VITE_ (Vite would inline it into the
 *    public bundle) and never sent to the browser.
 *
 *  WHY THE CLIENT IS BUILT LAZILY
 *    It used to be constructed at import time. When environment validation
 *    moved out of import time (see 1.1), that turned into a regression: this
 *    module still ran on import, createClient threw
 *
 *        Error: supabaseUrl is required.
 *
 *    ...from deep inside a library, BEFORE validateEnvironment() could print
 *    the actionable message. The exact confusing failure the validation exists
 *    to prevent.
 *
 *    Building it on first use fixes it and follows the same rule that caused
 *    it: importing a module should not DO anything. Read configuration at
 *    import time if you like; act on it only when someone asks.
 */
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { Request } from "express";
import { strike } from "../03-security/reputation.js";
import { getIP, getRid } from "../04-http/request.js";

let client: SupabaseClient | null = null;

/** The admin client, built on first use. See the header for why not sooner. */
export function supabaseAdmin(): SupabaseClient {
  if (!client)
    client = createClient(
      process.env.SUPABASE_URL!,
      process.env.SUPABASE_SERVICE_ROLE_KEY!,
    );
  return client;
}

/**
 * Resolve a bearer token to a Supabase user.
 *
 * Returns null when NO token was supplied - that is an anonymous visitor, not
 * an error, and public demo mode may still admit them.
 * Throws when a token WAS supplied and turned out to be invalid - that is
 * either a bug or an attack, and it earns a strike.
 */
export async function resolveUser(req: Request) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) return null;

  // A service token is not a session, and must not be treated as a failed
  // one. Without this guard the token below goes to Supabase, is rejected,
  // and earns the caller an IP STRIKE (3.1) - so an MCP client using a
  // perfectly valid token would block its own address on the third request.
  //
  // Recognising the `snt_` marker and declining to answer is the whole fix:
  // "this is not a session" is a different answer from "this session is bad",
  // and only the second one deserves a strike. See 5.4.
  if (authHeader.slice(7).startsWith("snt_")) return null;

  const {
    data: { user },
    error,
  } = await supabaseAdmin().auth.getUser(authHeader.slice(7));

  if (error || !user) {
    strike(getIP(req), "Invalid auth token", getRid(req));
    throw new Error("Invalid or expired session.");
  }
  return user;
}
