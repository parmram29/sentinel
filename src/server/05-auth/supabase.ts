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
 */
import { createClient } from "@supabase/supabase-js";
import type { Request } from "express";
import { strike } from "../03-security/reputation.js";
import { getIP, getRid } from "../04-http/request.js";

export const supabaseAdmin = createClient(
  process.env.SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
);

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

  const {
    data: { user },
    error,
  } = await supabaseAdmin.auth.getUser(authHeader.slice(7));

  if (error || !user) {
    strike(getIP(req), "Invalid auth token", getRid(req));
    throw new Error("Invalid or expired session.");
  }
  return user;
}
