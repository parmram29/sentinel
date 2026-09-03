/**
 * ===========================================================================
 *  3.4  CONSTANT-TIME COMPARE - do not leak a secret through a stopwatch
 * ===========================================================================
 *
 *  THE ATTACK (timing attack)
 *    Comparing strings with === stops at the first character that differs. So
 *    checking a guess against the real secret takes microscopically longer for
 *    every character you got right. Measure enough attempts and you can
 *    recover the secret one character at a time.
 *
 *  THE SUBTLE BUG THIS FIXES
 *    crypto.timingSafeEqual compares in constant time, but THROWS when the two
 *    buffers differ in length. A bare try/catch around it returns instantly on
 *    a length mismatch - which leaks the length through the fast path.
 *
 *    Hashing both sides first gives two digests that are always exactly 32
 *    bytes, so the comparison never throws and never leaks.
 *
 *  USED BY
 *    7.4 routes/webhook.ts (HMAC signature), 7.6 routes/events.ts (passphrase)
 */
import crypto from "crypto";

export function timingSafeCompare(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a).digest();
  const hb = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}
