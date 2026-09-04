/**
 * ===========================================================================
 *  5.5  PASSWORDS - hashing, verifying, and why argon2id
 * ===========================================================================
 *
 *  HASHING IS NOT ENCRYPTION
 *    Encryption is a locked box: with the key you get the original back.
 *    Hashing is a blender. Put in a strawberry, get smoothie, and there is no
 *    un-blend.
 *
 *    So how do you check a password you cannot reverse? You blend the guess
 *    and compare smoothies. Same input always produces the same output, so a
 *    match proves the password was right - and the password itself was never
 *    stored.
 *
 *    That is the whole reason a breach is a scandal for some companies and a
 *    shrug for others. You cannot leak what you never had.
 *
 *  WHY argon2id AND NOT bcrypt, SHA-256, OR ANYTHING FAST
 *    An attacker holding stolen hashes guesses offline, as fast as their
 *    hardware allows. A modern graphics card computes billions of simple
 *    hashes per second, because it has thousands of small cores that each do
 *    the same cheap arithmetic.
 *
 *    argon2id is deliberately slow AND deliberately MEMORY-HUNGRY, and the
 *    second part is the clever half. Force every guess to allocate 19 MB and
 *    a GPU's advantage evaporates: its cores have very little memory each, so
 *    it can no longer run thousands of guesses side by side.
 *
 *    For an honest user logging in: about 50 to 100 milliseconds, once.
 *    Unnoticeable. For an attacker: billions of guesses per second becomes
 *    thousands. A password that would have fallen in an hour now takes
 *    centuries.
 *
 *    THAT TRADE - unnoticeable for the user, ruinous for the attacker - is
 *    the entire design, and it is the thing to be able to explain.
 *
 *    The "id" is a hybrid of two variants: argon2i resists side-channel
 *    attacks, argon2d resists GPU cracking, and argon2id takes both. It is
 *    the variant RFC 9106 recommends when you have no specific reason to
 *    choose otherwise.
 *
 *  WHY THERE IS NO SALT PARAMETER HERE
 *    A salt stops one precomputed table from cracking every account at once,
 *    and stops two users with the same password having the same hash. The
 *    argon2 library generates a random one per call and stores it INSIDE the
 *    returned string, along with the parameters used.
 *
 *    That is why the stored value looks like
 *      $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
 *    and why verification needs nothing but that string and the password.
 *    It also means raising the cost later does not invalidate old hashes -
 *    each one remembers how it was made.
 *
 *  CONTRAST WITH THE OTHER TWO SECRETS IN THIS SYSTEM
 *    Session tokens (5.4) and service tokens (5.3) use plain SHA-256, and
 *    that is not an inconsistency.
 *
 *    argon2 exists to defend a GUESSABLE secret. A password might be
 *    "sentinel2026". Those tokens are 32 bytes from a cryptographic random
 *    source - unguessable - so slowness would buy nothing and would tax every
 *    single authenticated request.
 *
 *    MATCH THE DEFENCE TO THE ACTUAL THREAT, not to a habit.
 *
 *  EDIT THIS FILE WHEN
 *    - the cost parameters need raising (see the note on rehashing below)
 *    - password policy changes
 */
import argon2 from "argon2";
import { envNum } from "../01-config/env.js";

/**
 * Cost parameters, following the RFC 9106 second recommended option.
 *
 *   memoryCost  19456 KiB (19 MiB) - the GPU-resistant part
 *   timeCost    2 passes over that memory
 *   parallelism 1 lane
 *
 * WHY THESE ARE CONFIGURABLE BUT NOT LOWERED BY DEFAULT
 *   Hardware gets faster, so today's setting is tomorrow's weak one. Reading
 *   them from the environment means raising the cost is a config change.
 *
 *   The floor is not configurable downward past what is defended here,
 *   because a setting that can be quietly weakened is not a defence. If a
 *   machine genuinely cannot afford 19 MiB per login, the honest fix is a
 *   better machine, not a worse hash.
 */
const OPTIONS = {
  type: argon2.argon2id,
  memoryCost: Math.max(19456, envNum("ARGON2_MEMORY_KIB", 19456)),
  timeCost: Math.max(2, envNum("ARGON2_TIME_COST", 2)),
  parallelism: Math.max(1, envNum("ARGON2_PARALLELISM", 1)),
} as const;

/** The shortest password this system will accept. */
export const MIN_PASSWORD_LENGTH = 12;

/**
 * Why 12 and not 8, and why there is no "must contain a symbol" rule.
 *
 * Composition rules ("one uppercase, one digit, one symbol") reliably produce
 * `Password1!` - and they push people toward passwords that are hard to
 * remember and easy to guess, because everyone applies the same
 * transformations to the same weak base.
 *
 * Length is what actually costs an attacker something, so length is what is
 * required. This follows NIST SP 800-63B, which recommends exactly this:
 * require length, drop composition rules, and do not force periodic rotation.
 */
export function passwordProblems(password: string): string[] {
  const problems: string[] = [];

  if (password.length < MIN_PASSWORD_LENGTH) {
    problems.push(
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters. ` +
        `Length is what makes a password expensive to guess - a long ordinary ` +
        `phrase beats a short complicated one.`,
    );
  }

  // argon2 hashes bytes, and a pathological input would mean a pathological
  // amount of work per login attempt - which is a denial of service someone
  // can trigger without an account.
  if (Buffer.byteLength(password, "utf8") > 1024) {
    problems.push("Password must be under 1024 bytes.");
  }

  return problems;
}

/** Hash a password for storage. The salt and parameters travel with it. */
export async function hashPassword(password: string): Promise<string> {
  const problems = passwordProblems(password);
  if (problems.length > 0) throw new Error(problems[0]);
  return argon2.hash(password, OPTIONS);
}

/**
 * Check a password against a stored hash.
 *
 * WHY A MALFORMED HASH RETURNS false RATHER THAN THROWING
 *   A row whose digest is corrupt, truncated, or left over from an older
 *   scheme should mean "this password does not match", not a 500. Throwing
 *   would turn one bad row into an error the user cannot act on, and would
 *   distinguish it from a wrong password - which tells an attacker something
 *   about the account.
 */
export async function verifyPassword(
  storedHash: string,
  password: string,
): Promise<boolean> {
  if (!storedHash || !password) return false;
  try {
    // No options passed, deliberately. verify() reads the parameters from
    // inside the stored hash, which is exactly why raising the cost later
    // does not lock anybody out - each hash remembers how it was made.
    // TypeScript catches the mistake of passing them: VerifyOptions and the
    // hashing options have nothing in common.
    return await argon2.verify(storedHash, password);
  } catch {
    return false;
  }
}

/**
 * Does this hash use weaker parameters than we now require?
 *
 * WHY THIS EXISTS
 *   Raising the cost does not re-hash anything: existing rows keep the
 *   parameters they were made with, for ever, unless something notices.
 *
 *   The only moment the plaintext password is available to re-hash is DURING
 *   A SUCCESSFUL LOGIN. So the login path checks this, and silently upgrades
 *   the stored hash when it is behind. Users are migrated as they arrive, and
 *   nobody has to be told anything.
 */
export function needsRehash(storedHash: string): boolean {
  try {
    return argon2.needsRehash(storedHash, OPTIONS);
  } catch {
    // Unparseable means it was not made by this scheme at all, so it
    // certainly needs replacing.
    return true;
  }
}
