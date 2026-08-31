/**
 * ===========================================================================
 *  3.10  LOCKFILES - what is actually installed
 * ===========================================================================
 *
 *  WHY THE LOCKFILE AND NOT THE MANIFEST
 *    package.json says "express": "^4.18.0". That is a WISH. It describes a
 *    range of acceptable versions, and which one is installed depends on when
 *    somebody last ran npm install.
 *
 *    package-lock.json says express 4.21.2, exactly, along with every
 *    transitive dependency the manifest never mentions. Only one of those two
 *    files can answer "am I affected by this advisory", and it is not the
 *    one people read.
 *
 *    The distinction matters more than it sounds: the majority of packages in
 *    a modern install are transitive. They appear in no manifest, nobody
 *    chose them, and they are where advisories usually land.
 *
 *  WHAT IS PARSED, AND WHAT IS NOT
 *    npm  package-lock.json, formats v2 and v3
 *    pip  requirements.txt, pinned entries only
 *
 *    Deliberately absent: yarn.lock, Cargo.lock, go.sum, Gemfile.lock. Each
 *    is a different format with its own edge cases, and a parser that half
 *    works is worse than one that is honestly missing - it reports a subset
 *    while looking complete, so nobody knows the coverage is partial.
 *
 *  ON UNPINNED PYTHON REQUIREMENTS
 *    `requests>=2.0` is skipped, not guessed. A range cannot be checked
 *    against an advisory without resolving it, resolving it means knowing
 *    what the index would serve today, and guessing at that would produce
 *    findings about a version that may not be installed anywhere. Skipping is
 *    reported, so the gap is visible rather than silent.
 */

export type Ecosystem = "npm" | "PyPI";

export interface Dependency {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  /** True when nothing in any manifest asked for this directly. */
  transitive: boolean;
}

export interface LockfileScan {
  dependencies: Dependency[];
  /** Entries that could not be pinned to one version, with the reason. */
  skipped: Array<{ raw: string; reason: string }>;
}

/** Recognise a lockfile by name, so callers do not have to guess. */
export function lockfileKind(
  filename: string,
): "npm" | "pip" | null {
  const base = filename.split("/").pop()?.toLowerCase() ?? "";
  if (base === "package-lock.json") return "npm";
  if (base === "requirements.txt" || /^requirements[-.].*\.txt$/.test(base))
    return "pip";
  return null;
}

/**
 * package-lock.json, lockfileVersion 2 and 3.
 *
 * Both keep the real tree under "packages", where each key is an install
 * path. Version 1's "dependencies" tree is not read: it is nested rather than
 * flat, npm has emitted v2 or later since 2020, and supporting it properly
 * means a recursive walk with different semantics for the same information.
 */
export function parseNpmLock(source: string): LockfileScan {
  const dependencies: Dependency[] = [];
  const skipped: Array<{ raw: string; reason: string }> = [];

  let doc: any;
  try {
    doc = JSON.parse(source);
  } catch {
    return { dependencies, skipped: [{ raw: "package-lock.json", reason: "not valid JSON" }] };
  }

  const packages = doc?.packages;
  if (!packages || typeof packages !== "object") {
    return {
      dependencies,
      skipped: [
        {
          raw: "package-lock.json",
          reason: `no "packages" key (lockfileVersion ${doc?.lockfileVersion ?? "unknown"}; v2 or later required)`,
        },
      ],
    };
  }

  const seen = new Set<string>();

  for (const [installPath, entry] of Object.entries<any>(packages)) {
    // "" is the project itself, not a dependency of it.
    if (installPath === "") continue;

    // link entries point at a workspace already listed under its own path;
    // counting both would report the same package twice.
    if (entry?.link === true) continue;

    // A package name can appear under several paths when versions conflict,
    // so the name alone is not the identity - the pair is. Two versions of
    // one package are two things to check, and one of them can be vulnerable
    // while the other is not.
    const name = entry?.name ?? nameFromPath(installPath);
    const version = entry?.version;

    if (!name || typeof version !== "string") {
      skipped.push({ raw: installPath, reason: "no resolvable name or version" });
      continue;
    }

    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    dependencies.push({
      name,
      version,
      ecosystem: "npm",
      // npm marks direct dependencies of the root; everything else arrived
      // because something asked for it.
      transitive: !isDirect(packages, name),
    });
  }

  return { dependencies, skipped };
}

/** node_modules/@scope/name -> @scope/name, node_modules/a/node_modules/b -> b */
function nameFromPath(installPath: string): string | null {
  const parts = installPath.split("node_modules/");
  const last = parts[parts.length - 1];
  return last || null;
}

function isDirect(packages: Record<string, any>, name: string): boolean {
  const root = packages[""];
  if (!root) return false;
  return Boolean(
    root.dependencies?.[name] ||
      root.devDependencies?.[name] ||
      root.optionalDependencies?.[name] ||
      root.peerDependencies?.[name],
  );
}

/**
 * requirements.txt, pinned entries only.
 *
 * The format is loose enough that most of this function is about what to
 * refuse: comments, blank lines, options like -r and --index-url, editable
 * installs, direct URLs, and ranges that are not one version.
 */
export function parsePipRequirements(source: string): LockfileScan {
  const dependencies: Dependency[] = [];
  const skipped: Array<{ raw: string; reason: string }> = [];
  const seen = new Set<string>();

  for (const line of source.split(/\r?\n/)) {
    // Strip inline comments, then whitespace. A trailing "# pinned by hand"
    // would otherwise become part of the version.
    const text = line.split("#")[0].trim();
    if (!text) continue;

    if (text.startsWith("-") || text.startsWith("--")) {
      skipped.push({ raw: text, reason: "pip option, not a package" });
      continue;
    }

    if (/^[a-z+]+:\/\//i.test(text) || text.includes("@ ")) {
      skipped.push({ raw: text, reason: "direct URL or VCS install, no version to check" });
      continue;
    }

    // Environment markers (`; python_version < "3.9"`) do not change the
    // version, so they are simply removed.
    const withoutMarker = text.split(";")[0].trim();

    // Extras (`requests[security]==2.31.0`) name the same distribution, so
    // they are stripped rather than treated as a different package.
    const pinned = /^([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._*+!-]+)$/.exec(
      withoutMarker,
    );

    if (!pinned) {
      skipped.push({
        raw: text,
        reason: "not pinned with ==, so the installed version is unknown",
      });
      continue;
    }

    const [, name, version] = pinned;

    // A wildcard pin is a range wearing a pin's clothes.
    if (version.includes("*")) {
      skipped.push({ raw: text, reason: "wildcard version" });
      continue;
    }

    const key = `${name.toLowerCase()}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    dependencies.push({
      name,
      version,
      ecosystem: "PyPI",
      // requirements.txt does not distinguish. Claiming to know would be a
      // guess presented as a fact.
      transitive: false,
    });
  }

  return { dependencies, skipped };
}

/** Parse whichever lockfile this is, or return nothing. */
export function parseLockfile(filename: string, source: string): LockfileScan | null {
  const kind = lockfileKind(filename);
  if (kind === "npm") return parseNpmLock(source);
  if (kind === "pip") return parsePipRequirements(source);
  return null;
}
