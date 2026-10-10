

interface AnalystUser {
  email: string;
  duty: string;
}

interface TenantUser {
  tenantId: number;
  githubLogin: string;
}

import type { TokenIdentity } from "../05-auth/token.js";

declare global {
  namespace Express {
    interface Request {

      rid?: string;

      user?: AnalystUser | null;

      isPublic?: boolean;

      token?: TokenIdentity;

      tenant?: TenantUser | null;
    }
  }
}

export {};
