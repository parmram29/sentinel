/**
 * ===========================================================================
 *  ID GENERATION - one that works in every browser
 * ===========================================================================
 *
 *  THE BUG THIS EXISTS FOR
 *    The app called `crypto.randomUUID()` directly, inside a useState
 *    initializer. In Safari that threw, React unmounted the whole tree, and
 *    the user got a BLANK WHITE PAGE. In Chrome it worked perfectly. Same
 *    code, same server, same bundle.
 *
 *  WHY SAFARI AND NOT CHROME
 *    `crypto.randomUUID` has two requirements, and Safari is stricter on both:
 *
 *      1. Safari 15.4 or newer (March 2022).
 *      2. A SECURE CONTEXT. Chrome always treats http://localhost as secure.
 *         Safari does not do so reliably, so the whole `crypto` surface can be
 *         missing on exactly the URL a developer tests against.
 *
 *    That combination makes it a perfect trap: it works on the machine of
 *    whoever wrote it, and fails for someone else with no error anyone can see
 *    without opening a console.
 *
 *  THE RULE WORTH TAKING FROM THIS
 *    A throw during render is not a broken feature - it is a broken PAGE.
 *    React unmounts everything rather than showing a partial tree. So anything
 *    called during render must either be guaranteed to exist or be guarded.
 *    "Guaranteed" means guaranteed in the oldest browser you support, not in
 *    the one on your desk.
 *
 *  ON STRENGTH
 *    These ids are local grouping keys - a session id, a history row id. They
 *    are never secrets, tokens, or anything an attacker gains by guessing. The
 *    strongest source available is used, but the final fallback is deliberately
 *    allowed to be weak rather than letting the page die.
 */

/** A v4-shaped unique id, using the best source this browser actually has. */
export function newId(): string {
  const c: Crypto | undefined = globalThis.crypto;

  // 1. The good path, where it exists.
  if (typeof c?.randomUUID === "function") {
    try {
      return c.randomUUID();
    } catch {
      // Present but refusing (some hardened / non-secure contexts do this).
    }
  }

  // 2. Still cryptographically strong, and far more widely available -
  //    getRandomValues predates randomUUID by about a decade.
  if (typeof c?.getRandomValues === "function") {
    try {
      const b = c.getRandomValues(new Uint8Array(16));
      b[6] = (b[6] & 0x0f) | 0x40; // version 4
      b[8] = (b[8] & 0x3f) | 0x80; // variant 10xx
      const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
      return (
        `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-` +
        `${hex.slice(16, 20)}-${hex.slice(20)}`
      );
    } catch {
      // Fall through rather than take the page down.
    }
  }

  // 3. Last resort. Not strong - but see "On strength" above, and a weak id
  //    beats a blank page.
  return (
    `${Date.now().toString(16)}-` +
    `${Math.random().toString(16).slice(2, 10)}-` +
    `${Math.random().toString(16).slice(2, 10)}`
  );
}
