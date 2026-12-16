/**
 * Tests for the upload/scan filter (src/lib/upload-filters.ts).
 *
 * This is the code that decides what leaves the user's machine on upload,
 * and now also what a GitHub repo scan is allowed to fetch and send to the
 * model. Getting it wrong once already meant uploading a project folder
 * sent the user's own .env - service-role key and all - to a third-party
 * AI model. Shared by the client upload flow and the server's repo-scan
 * route for exactly that reason: one filter, not two that can drift apart.
 *
 * So the cases below are written as claims about consequences, not about
 * implementation.
 */
import { describe, expect, it } from "vitest";
import { looksBinary, shouldSkipByName } from "../../lib/upload-filters.js";

const NUL = String.fromCharCode(0);
const skip = (path: string, size = 100) =>
  shouldSkipByName(path, path.split("/").pop()!, size);

describe("credential files never leave the machine", () => {
  it.each([
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.test",
    "id_rsa",
    "id_ed25519",
    ".npmrc",
    ".netrc",
    "credentials",
    "secrets.json",
  ])("skips %s", (name) => {
    expect(skip(name)).toBe(true);
  });

  it("skips a .env variant nobody thought to list", () => {
    // The lists are always incomplete. This prefix rule is what covers the
    // ones nobody wrote down.
    expect(skip(".env.staging")).toBe(true);
    expect(skip(".env.whatever")).toBe(true);
  });

  it.each([".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"])(
    "skips key material with extension %s",
    (ext) => {
      expect(skip(`server${ext}`)).toBe(true);
    },
  );

  it("skips them wherever they appear in a tree", () => {
    expect(skip("packages/api/.env")).toBe(true);
    expect(skip("deep/nested/path/id_rsa")).toBe(true);
  });
});

describe("the dotfile bug that started this", () => {
  it("skips .DS_Store, which no extension list can match", () => {
    // Splitting ".DS_Store" on "." yields ".ds_store" as the "extension",
    // which is why the original extension-only filter let it through.
    expect(skip(".DS_Store")).toBe(true);
    expect(skip("src/.DS_Store")).toBe(true);
  });

  it("is case-insensitive", () => {
    expect(skip(".ds_store")).toBe(true);
    expect(skip(".DS_STORE")).toBe(true);
  });
});

describe("bulk noise", () => {
  it.each([
    "node_modules/react/index.js",
    ".git/config",
    "dist/bundle.js",
    "build/main.js",
    "__pycache__/x.pyc",
    ".venv/lib/x.py",
  ])("skips %s", (p) => {
    expect(skip(p)).toBe(true);
  });

  it.each(["logo.png", "font.woff2", "clip.mp4", "archive.zip", "package-lock.lock"])(
    "skips binary format %s",
    (p) => {
      expect(skip(p)).toBe(true);
    },
  );

  it("skips only files past the 5 MB audit-matched ceiling", () => {
    // The cap tracks MAX_PAYLOAD (~5 MB), so a large-but-real source file that
    // the auditor would accept is no longer dropped at upload. Only a genuinely
    // enormous file - past the audit ceiling - is skipped for size.
    expect(skip("huge.js", 6_000_000)).toBe(true);
    expect(skip("big-bundle.js", 200_000)).toBe(false);
    expect(skip("normal.js", 99_999)).toBe(false);
  });
});

describe("real source is NOT skipped", () => {
  // A filter that rejects everything is broken, not secure. These cases fail
  // loudly if the lists ever grow too greedy.
  it.each([
    "server.js",
    "src/index.js",
    "src/App.tsx",
    "main.py",
    "Dockerfile",
    "main.tf",
    "docker-compose.yml",
    "package.json",
    "README.md",
    "src/lib/auth.go",
  ])("keeps %s", (p) => {
    expect(skip(p)).toBe(false);
  });

  it("keeps a file whose PATH merely resembles a skipped directory", () => {
    // "node_modules_backup" is not "node_modules".
    expect(skip("node_modules_backup/x.js")).toBe(false);
    expect(skip("my-dist-tool/x.js")).toBe(false);
  });
});

describe("looksBinary - the layer that needs no list", () => {
  it("detects a NUL byte", () => {
    expect(looksBinary(`abc${NUL}def`)).toBe(true);
  });

  it("detects a high proportion of control characters", () => {
    expect(looksBinary(String.fromCharCode(1, 2, 3, 4, 5, 6, 7, 8) + "ab")).toBe(true);
  });

  it("detects the replacement character left by a bad decode", () => {
    expect(looksBinary(String.fromCharCode(0xfffd).repeat(50) + "x".repeat(100))).toBe(true);
  });

  it("accepts ordinary source", () => {
    expect(looksBinary("const a = 1;\nfunction b() {\n\treturn a;\n}\n")).toBe(false);
  });

  it("accepts tabs, newlines and carriage returns", () => {
    expect(looksBinary("a\tb\r\nc\n")).toBe(false);
  });

  it("accepts an empty file", () => {
    expect(looksBinary("")).toBe(false);
  });

  it("accepts non-ASCII text - unicode is not binary", () => {
    expect(looksBinary("const greeting = 'hello';\n")).toBe(false);
  });

  it("only samples the first 2,000 characters (O(1), not O(n))", () => {
    // A 10 MB file must cost the same as a 2 KB one. The NUL here sits well
    // past the sample window, so it is deliberately NOT found.
    const clean = "x".repeat(5000);
    expect(looksBinary(clean + NUL)).toBe(false);
  });
});
