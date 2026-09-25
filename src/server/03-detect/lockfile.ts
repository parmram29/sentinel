

export type Ecosystem = "npm" | "PyPI";

export interface Dependency {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  
  transitive: boolean;
}

export interface LockfileScan {
  dependencies: Dependency[];
  
  skipped: Array<{ raw: string; reason: string }>;
}


export function lockfileKind(
  filename: string,
): "npm" | "pip" | null {
  const base = filename.split("/").pop()?.toLowerCase() ?? "";
  if (base === "package-lock.json") return "npm";
  if (base === "requirements.txt" || /^requirements[-.].*\.txt$/.test(base))
    return "pip";
  return null;
}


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
      
      
      transitive: false,
    });
  }

  return { dependencies, skipped };
}


export function parseLockfile(filename: string, source: string): LockfileScan | null {
  const kind = lockfileKind(filename);
  if (kind === "npm") return parseNpmLock(source);
  if (kind === "pip") return parsePipRequirements(source);
  return null;
}
