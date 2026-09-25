
import argon2 from "argon2";
import { envNum } from "../01-config/env.js";


const OPTIONS = {
  type: argon2.argon2id,
  memoryCost: Math.max(19456, envNum("ARGON2_MEMORY_KIB", 19456)),
  timeCost: Math.max(2, envNum("ARGON2_TIME_COST", 2)),
  parallelism: Math.max(1, envNum("ARGON2_PARALLELISM", 1)),
} as const;


export const MIN_PASSWORD_LENGTH = 12;


export function passwordProblems(password: string): string[] {
  const problems: string[] = [];

  if (password.length < MIN_PASSWORD_LENGTH) {
    problems.push(
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters. ` +
        `Length is what makes a password expensive to guess - a long ordinary ` +
        `phrase beats a short complicated one.`,
    );
  }

  
  
  
  if (Buffer.byteLength(password, "utf8") > 1024) {
    problems.push("Password must be under 1024 bytes.");
  }

  return problems;
}


export async function hashPassword(password: string): Promise<string> {
  const problems = passwordProblems(password);
  if (problems.length > 0) throw new Error(problems[0]);
  return argon2.hash(password, OPTIONS);
}


export async function verifyPassword(
  storedHash: string,
  password: string,
): Promise<boolean> {
  if (!storedHash || !password) return false;
  try {
    
    
    
    
    
    return await argon2.verify(storedHash, password);
  } catch {
    return false;
  }
}


export function needsRehash(storedHash: string): boolean {
  try {
    return argon2.needsRehash(storedHash, OPTIONS);
  } catch {
    
    
    return true;
  }
}
