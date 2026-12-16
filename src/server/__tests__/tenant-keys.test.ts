/**
 * Tenant provider key encryption (tenant-keys.ts) - the first secret in
 * this codebase that must be recoverable rather than hashed.
 *
 * Needs no database and no mock server: encryptApiKey/decryptApiKey are
 * pure functions over a key read from TENANT_KEY_ENCRYPTION_KEY, so a
 * real round trip against real crypto is the whole test, the same way
 * fingerprint.ts's pure-function tests need nothing external either.
 */
import { randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  decryptApiKey,
  encryptApiKey,
  hasTenantKeyEncryption,
} from "../05-auth/tenant-keys.js";

function freshMasterKey(): string {
  return randomBytes(32).toString("base64");
}

beforeEach(() => {
  process.env.TENANT_KEY_ENCRYPTION_KEY = freshMasterKey();
});

afterEach(() => {
  delete process.env.TENANT_KEY_ENCRYPTION_KEY;
});

describe("tenant provider key encryption", () => {
  it("is absent with no key configured", () => {
    delete process.env.TENANT_KEY_ENCRYPTION_KEY;
    expect(hasTenantKeyEncryption()).toBe(false);
    process.env.TENANT_KEY_ENCRYPTION_KEY = freshMasterKey();
    expect(hasTenantKeyEncryption()).toBe(true);
  });

  it("decrypts back to exactly the plaintext it encrypted", () => {
    const plaintext = "sk-ant-api03-this-is-a-fake-test-key-not-real";
    const packed = encryptApiKey(plaintext);
    expect(decryptApiKey(packed)).toBe(plaintext);
  });

  it("produces a different ciphertext for the same plaintext each time", () => {
    // A fresh random iv every call - otherwise two tenants with the same
    // key would reveal that fact from the stored bytes alone.
    const plaintext = "sk-ant-api03-same-key-twice";
    const a = encryptApiKey(plaintext);
    const b = encryptApiKey(plaintext);
    expect(a.equals(b)).toBe(false);
    expect(decryptApiKey(a)).toBe(plaintext);
    expect(decryptApiKey(b)).toBe(plaintext);
  });

  it("refuses to decrypt under a different master key", () => {
    const packed = encryptApiKey("sk-ant-api03-wrong-key-test");
    process.env.TENANT_KEY_ENCRYPTION_KEY = freshMasterKey();
    expect(() => decryptApiKey(packed)).toThrow();
  });

  it("detects a single flipped byte in the ciphertext - the AEAD guarantee", () => {
    // This is the whole reason GCM, not plain AES-CBC: a tampered or
    // corrupted row must fail loudly, not decrypt into garbage that gets
    // sent to a provider as someone's API key.
    const packed = encryptApiKey("sk-ant-api03-tamper-detection-test");
    const tampered = Buffer.from(packed);
    tampered[tampered.length - 1] ^= 0xff;
    expect(() => decryptApiKey(tampered)).toThrow();
  });

  it("detects a flipped byte in the auth tag itself", () => {
    const packed = encryptApiKey("sk-ant-api03-tag-tamper-test");
    const tampered = Buffer.from(packed);
    tampered[15] ^= 0xff; // byte 15 sits inside the 12-byte iv + 16-byte tag region
    expect(() => decryptApiKey(tampered)).toThrow();
  });

  it("rejects a master key that is not exactly 32 bytes", () => {
    process.env.TENANT_KEY_ENCRYPTION_KEY = Buffer.from("too short").toString("base64");
    expect(() => encryptApiKey("sk-ant-api03-short-key-test")).toThrow(/32 bytes/);
  });
});
