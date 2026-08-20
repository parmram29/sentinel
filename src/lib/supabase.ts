import { createClient } from "@supabase/supabase-js";

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL;
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY;

/**
 * Whether the client half of the config is present.
 *
 * VITE_ variables are inlined at *build* time, not read at runtime, so a
 * bundle built without them cannot be fixed by setting them and restarting —
 * it has to be rebuilt. Calling createClient without them throws during module
 * evaluation, which leaves a blank page and an error only visible in the
 * console. Flag it instead so the app can explain what to do.
 */
export const supabaseConfigured = Boolean(supabaseUrl && supabaseAnonKey);

export const supabase = supabaseConfigured
  ? createClient(supabaseUrl, supabaseAnonKey)
  : (null as unknown as ReturnType<typeof createClient>);
