/**
 * ===========================================================================
 *  4.0  REQUEST TYPE AUGMENTATION - stop casting to `any`
 * ===========================================================================
 *
 *  WHAT THIS FIXES
 *    Middleware attaches things to the request object: a request id (4.1), the
 *    resolved user and whether they are a demo visitor (5.2). Express's own
 *    Request type knows nothing about those, so every read used to be written
 *    `(req as any).user`.
 *
 *  WHY THAT WAS WORTH FIXING
 *    `as any` disables type checking at exactly the point where it matters
 *    most. `(req as any).isPublic` and `(req as any).ispublic` both compile;
 *    one of them is always undefined, which is FALSY, which silently means
 *    "this is an operator". A typo in an auth check is the worst class of
 *    silent bug, and `any` is what makes it silent.
 *
 *  HOW IT WORKS
 *    TypeScript's declaration merging: re-open Express's own namespace and add
 *    fields to its Request interface. Every `req.user` in the codebase is now
 *    checked, and a typo is a compile error.
 *
 *  EDIT THIS FILE WHEN
 *    - middleware starts attaching something new to the request
 */
/**
 * The signed-in analyst, as this project defines one.
 *
 * This used to be Supabase's User type. Authentication is now argon2id plus a
 * sessions table this project owns (5.5, 5.6), so the shape is ours too - and
 * it is deliberately small: an email and a role, which is all any route here
 * has ever actually used.
 */
interface AnalystUser {
  email: string;
  duty: string;
}

import type { TokenIdentity } from "../05-auth/token.js";

declare global {
  namespace Express {
    interface Request {
      /** Correlation id stamped by attachRequestId (4.1). */
      rid?: string;
      /** The Supabase user, when one was resolved (5.1 / 5.2). */
      user?: AnalystUser | null;
      /**
       * True when this request was admitted as an ANONYMOUS demo visitor.
       * Routes use it to pick the smaller limits and to withhold cost detail.
       */
      isPublic?: boolean;
      /** A verified service token (5.4), when the caller is a program. */
      token?: TokenIdentity;
    }
  }
}

export {};
