

export interface AuthIdentity {
  email: string;
  duty: string;
}

async function readError(res: Response, fallback: string): Promise<string> {
  try {
    const body = await res.json();
    return typeof body?.error === "string" ? body.error : fallback;
  } catch {
    return fallback;
  }
}


export async function currentIdentity(): Promise<AuthIdentity | null> {
  try {
    const res = await fetch("/api/auth/me", { credentials: "same-origin" });
    if (!res.ok) return null;
    return (await res.json()) as AuthIdentity;
  } catch {
    
    
    return null;
  }
}


export async function signIn(
  email: string,
  password: string,
  captchaToken?: string | null,
): Promise<AuthIdentity> {
  const res = await fetch("/api/auth/login", {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(captchaToken ? { "X-Captcha-Token": captchaToken } : {}),
    },
    body: JSON.stringify({ email, password }),
  });

  if (!res.ok) {
    throw new Error(await readError(res, "Sign in failed."));
  }

  
  
  return (await res.json()) as AuthIdentity;
}


export async function signUp(
  email: string,
  password: string,
  captchaToken?: string | null,
): Promise<AuthIdentity> {
  const res = await fetch("/api/auth/signup", {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(captchaToken ? { "X-Captcha-Token": captchaToken } : {}),
    },
    body: JSON.stringify({ email, password }),
  });

  if (!res.ok) {
    throw new Error(await readError(res, "Sign up failed."));
  }

  return (await res.json()) as AuthIdentity;
}


export async function signOut(everywhere = false): Promise<void> {
  await fetch("/api/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ everywhere }),
  }).catch(() => {
    
    
    
  });
}
