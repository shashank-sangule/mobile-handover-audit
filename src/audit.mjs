import {
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import path from "node:path";

export const TOOL_NAME = "@divweavers/mobile-handover-audit";
export const TOOL_VERSION = "0.2.0";
export const MAX_TEXT_FILE_BYTES = 1024 * 1024; // 1 MiB cap to avoid unbounded memory reads
export const DEFAULT_MAX_DEPTH = 6;
export const DEFAULT_MAX_ENTRIES = 10_000;

export const DISCLAIMER =
  "Handover-readiness aid only; not a comprehensive security audit, secret scanner, or native build verification.";

const SECRET_FILE_PATTERNS = [
  /^\.env(?:\..+)?$/i,
  /\.(?:jks|keystore|p12|mobileprovision)$/i,
  /^key\.properties$/i,
  /^AuthKey_.*\.p8$/i,
];

const ENV_TEMPLATE_FILE_RE = /^\.env\.(?:example|sample|template|schema)$/i;

export const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  ".dart_tool",
  "build",
  "Pods",
  ".gradle",
  ".next",
  ".expo",
  "dist",
  "coverage",
  ".turbo",
  ".cache",
  "vendor",
  "DerivedData",
  ".cxx",
  "intermediates",
]);

const MONOREPO_CONTAINER_DIRS = new Set([
  "apps",
  "packages",
  "mobile",
  "app",
  "client",
]);

function normalizeRelPath(rootDir, targetPath) {
  return path.relative(rootDir, targetPath).replace(/\\/g, "/");
}

function dirVisitKey(realPath) {
  return process.platform === "win32" ? realPath.toLowerCase() : realPath;
}

function isInsideRoot(realRoot, candidateRealPath) {
  const rel = path.relative(realRoot, candidateRealPath);
  return (
    rel === "" ||
    (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))
  );
}

/**
 * Inspects a path inside realRoot segment-by-segment so even an intermediate
 * symlinked directory pointing outside realRoot is caught before any leaf access.
 */
function inspectPath(realRoot, targetPath) {
  const rel = path.relative(realRoot, targetPath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return {
      exists: true,
      isSymlink: false,
      insideRoot: false,
      accessible: false,
      reason: "symlink-outside-root",
    };
  }

  const segments = rel === "" ? [] : rel.split(path.sep).filter(Boolean);
  let current = realRoot;

  for (let i = 0; i < segments.length; i += 1) {
    current = path.join(current, segments[i]);
    let lstat;
    try {
      lstat = lstatSync(current);
    } catch (error) {
      if (error && (error.code === "ENOENT" || error.code === "ENOTDIR")) {
        return { exists: false, reason: "not-found" };
      }
      return {
        exists: true,
        insideRoot: true,
        accessible: false,
        reason: "unreadable",
        errorCode: error?.code ?? "UNKNOWN",
      };
    }

    if (lstat.isSymbolicLink()) {
      let resolved;
      try {
        resolved = realpathSync(current);
      } catch {
        return {
          exists: true,
          isSymlink: true,
          insideRoot: false,
          accessible: false,
          reason: "broken-or-unreadable-symlink",
        };
      }
      if (!isInsideRoot(realRoot, resolved)) {
        return {
          exists: true,
          isSymlink: true,
          insideRoot: false,
          accessible: false,
          reason: "symlink-outside-root",
        };
      }
      current = resolved;
    }

    if (i === segments.length - 1) {
      let finalStat;
      try {
        finalStat = statSync(current);
      } catch (error) {
        return {
          exists: true,
          insideRoot: true,
          accessible: false,
          reason: "unreadable",
          errorCode: error?.code ?? "UNKNOWN",
        };
      }
      return {
        exists: true,
        isSymlink: lstat.isSymbolicLink(),
        insideRoot: true,
        accessible: true,
        realPath: current,
        isFile: finalStat.isFile(),
        isDirectory: finalStat.isDirectory(),
        size: finalStat.size,
      };
    }
  }

  // rel === "" (realRoot itself)
  let rootStat;
  try {
    rootStat = statSync(realRoot);
  } catch (error) {
    return {
      exists: true,
      insideRoot: true,
      accessible: false,
      reason: "unreadable",
      errorCode: error?.code ?? "UNKNOWN",
    };
  }
  return {
    exists: true,
    isSymlink: false,
    insideRoot: true,
    accessible: true,
    realPath: realRoot,
    isFile: rootStat.isFile(),
    isDirectory: rootStat.isDirectory(),
    size: rootStat.size,
  };
}

function isAccessibleFile(info) {
  return Boolean(info.exists && info.insideRoot && info.accessible && info.isFile);
}

function isAccessibleDir(info) {
  return Boolean(info.exists && info.insideRoot && info.accessible && info.isDirectory);
}

function safeReadText(realRoot, targetPath, maxBytes = MAX_TEXT_FILE_BYTES) {
  const info = inspectPath(realRoot, targetPath);
  if (!info.exists) {
    return { ok: false, reason: "not-found" };
  }
  if (!info.accessible) {
    return { ok: false, reason: info.reason };
  }
  if (!info.isFile) {
    return { ok: false, reason: "not-a-file" };
  }
  if (info.size > maxBytes) {
    return { ok: false, reason: "too-large", size: info.size };
  }
  try {
    return { ok: true, content: readFileSync(info.realPath, "utf8") };
  } catch {
    return { ok: false, reason: "unreadable" };
  }
}

function safeReadJson(realRoot, targetPath, maxBytes = MAX_TEXT_FILE_BYTES) {
  const res = safeReadText(realRoot, targetPath, maxBytes);
  if (!res.ok) return res;
  try {
    const data = JSON.parse(res.content);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return { ok: false, reason: "malformed-json" };
    }
    return { ok: true, data };
  } catch {
    return { ok: false, reason: "malformed-json" };
  }
}

function formatReadFailure(label, reason) {
  switch (reason) {
    case "symlink-outside-root":
      return `${label} resolves via a symlink outside the audit root and was not read.`;
    case "broken-or-unreadable-symlink":
      return `${label} is a broken or unreadable symlink.`;
    case "too-large":
      return `${label} exceeds the ${MAX_TEXT_FILE_BYTES} byte static inspection limit and was skipped.`;
    case "malformed-json":
      return `${label} could not be parsed as valid JSON.`;
    case "not-a-file":
      return `${label} exists but is not a regular file.`;
    default:
      return `${label} could not be read due to permissions or I/O restrictions.`;
  }
}

function check(id, category, status, message, recommendation = "") {
  return { id, category, status, message, recommendation };
}

/**
 * Bounded, symlink-safe traversal for potential secret/keystore filenames.
 * Never reads file contents.
 */
function scanRepositoryTree(realRoot, options = {}) {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;

  const sensitiveFiles = [];
  const skippedSymlinksOutsideRoot = [];
  const unreadableEntries = [];
  const visitedRealDirs = new Set([dirVisitKey(realRoot)]);
  let visitedCount = 0;
  let truncatedReason = null;

  function walk(currentDir, depth) {
    if (truncatedReason) return;
    if (depth > maxDepth) {
      truncatedReason = "max-depth";
      return;
    }

    let entries;
    try {
      entries = readdirSync(currentDir, { withFileTypes: true });
    } catch {
      const rel = normalizeRelPath(realRoot, currentDir) || ".";
      unreadableEntries.push(rel);
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      visitedCount += 1;
      if (visitedCount > maxEntries) {
        truncatedReason = "max-entries";
        return;
      }

      const fullPath = path.join(currentDir, entry.name);
      const relPath = normalizeRelPath(realRoot, fullPath);

      if (entry.isSymbolicLink()) {
        const info = inspectPath(realRoot, fullPath);
        if (!info.insideRoot) {
          skippedSymlinksOutsideRoot.push(relPath);
          continue;
        }
        if (!info.accessible) {
          unreadableEntries.push(relPath);
          continue;
        }
        if (info.isDirectory) {
          const visitKey = dirVisitKey(info.realPath);
          if (IGNORED_DIRS.has(entry.name) || visitedRealDirs.has(visitKey)) {
            continue;
          }
          visitedRealDirs.add(visitKey);
          walk(info.realPath, depth + 1);
          continue;
        }
        if (info.isFile) {
          if (
            !ENV_TEMPLATE_FILE_RE.test(entry.name) &&
            SECRET_FILE_PATTERNS.some((re) => re.test(entry.name))
          ) {
            sensitiveFiles.push(relPath);
          }
        }
        continue;
      }

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        let realSubdir = fullPath;
        try {
          realSubdir = realpathSync(fullPath);
        } catch {
          unreadableEntries.push(relPath);
          continue;
        }
        if (!isInsideRoot(realRoot, realSubdir)) {
          skippedSymlinksOutsideRoot.push(relPath);
          continue;
        }
        const visitKey = dirVisitKey(realSubdir);
        if (visitedRealDirs.has(visitKey)) continue;
        visitedRealDirs.add(visitKey);
        walk(fullPath, depth + 1);
        continue;
      }

      if (entry.isFile()) {
        if (ENV_TEMPLATE_FILE_RE.test(entry.name)) continue;
        if (SECRET_FILE_PATTERNS.some((re) => re.test(entry.name))) {
          sensitiveFiles.push(relPath);
        }
      }
    }
  }

  walk(realRoot, 0);

  return {
    sensitiveFiles: [...new Set(sensitiveFiles)].sort(),
    skippedSymlinksOutsideRoot: [...new Set(skippedSymlinksOutsideRoot)].sort(),
    unreadableEntries: [...new Set(unreadableEntries)].sort(),
    truncatedReason,
    visitedCount,
  };
}

function inspectStackAtDir(realRoot, dirPath) {
  const pkgPath = path.join(dirPath, "package.json");
  const pkgResult = safeReadJson(realRoot, pkgPath);
  const pkg = pkgResult.ok ? pkgResult.data : null;

  const pubspecInfo = inspectPath(realRoot, path.join(dirPath, "pubspec.yaml"));
  const hasPubspec = isAccessibleFile(pubspecInfo);

  const deps = {
    ...(pkg?.dependencies && typeof pkg.dependencies === "object"
      ? pkg.dependencies
      : {}),
    ...(pkg?.devDependencies && typeof pkg.devDependencies === "object"
      ? pkg.devDependencies
      : {}),
  };

  const hasReactNative = Boolean(deps["react-native"]);
  const hasExpo = Boolean(deps.expo);

  const stacks = [];
  if (hasPubspec) stacks.push("flutter");
  if (hasReactNative || hasExpo) {
    stacks.push(hasExpo ? "react-native-expo" : "react-native");
  }

  return {
    stacks,
    packageJson: pkg,
    packageJsonResult: pkgResult,
    pubspecInfo,
    hasPubspec,
    hasExpo,
    hasReactNative,
  };
}

function discoverMonorepoApps(realRoot) {
  const discovered = [];
  const monorepoIssues = [];
  let topEntries;
  try {
    topEntries = readdirSync(realRoot, { withFileTypes: true });
  } catch {
    return { discovered, monorepoIssues };
  }

  const candidateDirs = [];
  for (const entry of topEntries) {
    if (IGNORED_DIRS.has(entry.name) || !MONOREPO_CONTAINER_DIRS.has(entry.name)) {
      continue;
    }
    const containerPath = path.join(realRoot, entry.name);
    const containerInfo = inspectPath(realRoot, containerPath);
    if (!isAccessibleDir(containerInfo)) {
      if (containerInfo.exists && !containerInfo.insideRoot) {
        monorepoIssues.push({ path: entry.name, reason: containerInfo.reason });
      }
      continue;
    }

    candidateDirs.push(containerPath);
    try {
      const subEntries = readdirSync(containerInfo.realPath, {
        withFileTypes: true,
      });
      for (const sub of subEntries) {
        if (IGNORED_DIRS.has(sub.name)) continue;
        const subPath = path.join(containerPath, sub.name);
        const subInfo = inspectPath(realRoot, subPath);
        if (isAccessibleDir(subInfo)) {
          candidateDirs.push(subPath);
        } else if (subInfo.exists && !subInfo.insideRoot) {
          monorepoIssues.push({
            path: `${entry.name}/${sub.name}`,
            reason: subInfo.reason,
          });
        }
      }
    } catch {
      monorepoIssues.push({ path: entry.name, reason: "unreadable" });
    }
  }

  for (const dir of candidateDirs) {
    const relDir = normalizeRelPath(realRoot, dir);
    const info = inspectStackAtDir(realRoot, dir);
    if (!info.packageJsonResult.ok && info.packageJsonResult.reason !== "not-found") {
      monorepoIssues.push({
        path: `${relDir}/package.json`,
        reason: info.packageJsonResult.reason,
      });
    }
    if (info.stacks.length > 0) {
      discovered.push({
        path: relDir,
        stacks: info.stacks,
      });
    }
  }

  return {
    discovered: discovered.sort((a, b) => a.path.localeCompare(b.path)),
    monorepoIssues,
  };
}

export function detectMobileStack(targetDir) {
  if (typeof targetDir !== "string" || !targetDir.trim()) {
    throw new Error("Target directory path must be a non-empty string.");
  }
  const rootPath = path.resolve(targetDir);
  let realRoot;
  try {
    const st = statSync(rootPath);
    if (!st.isDirectory()) {
      throw new Error(`Target path is not a directory: ${rootPath}`);
    }
    realRoot = realpathSync(rootPath);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Target path is not a directory")) {
      throw error;
    }
    throw new Error(`Target directory does not exist or cannot be accessed: ${rootPath}`);
  }
  return inspectStackAtDir(realRoot, realRoot);
}

export function auditMobileRepository(targetDir, options = {}) {
  if (typeof targetDir !== "string" || !targetDir.trim()) {
    throw new Error("Target directory path must be a non-empty string.");
  }

  const resolvedInput = path.resolve(targetDir);
  let realRoot;
  try {
    const inputStat = statSync(resolvedInput);
    if (!inputStat.isDirectory()) {
      throw new Error(`Target path is not a directory: ${resolvedInput}`);
    }
    realRoot = realpathSync(resolvedInput);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Target path is not a directory")) {
      throw error;
    }
    throw new Error(`Target directory does not exist or cannot be accessed: ${resolvedInput}`);
  }

  const stackInfo = inspectStackAtDir(realRoot, realRoot);
  const checks = [];
  const boundaryIssues = [];

  if (!stackInfo.packageJsonResult.ok && stackInfo.packageJsonResult.reason !== "not-found") {
    const pkgReason = stackInfo.packageJsonResult.reason;
    if (pkgReason === "symlink-outside-root" || pkgReason === "broken-or-unreadable-symlink") {
      boundaryIssues.push("package.json");
    }
    checks.push(
      check(
        "package-json-read",
        "topology",
        "unknown",
        formatReadFailure("package.json", pkgReason),
        "Ensure package.json is a readable, valid JSON file within the repository root.",
      ),
    );
  }

  const pubspecUnreadable =
    stackInfo.pubspecInfo.exists && !isAccessibleFile(stackInfo.pubspecInfo);
  if (pubspecUnreadable) {
    const pubReason = stackInfo.pubspecInfo.accessible
      ? "not-a-file"
      : stackInfo.pubspecInfo.reason;
    if (pubReason === "symlink-outside-root" || pubReason === "broken-or-unreadable-symlink") {
      boundaryIssues.push("pubspec.yaml");
    }
    checks.push(
      check(
        "pubspec-read",
        "topology",
        "unknown",
        formatReadFailure("pubspec.yaml", pubReason),
        "Ensure pubspec.yaml is a readable regular file inside the repository root.",
      ),
    );
  }

  const isWorkspaceRoot =
    Boolean(stackInfo.packageJson?.workspaces) ||
    isAccessibleFile(inspectPath(realRoot, path.join(realRoot, "pnpm-workspace.yaml"))) ||
    isAccessibleFile(inspectPath(realRoot, path.join(realRoot, "melos.yaml")));

  const monorepoScan =
    stackInfo.stacks.length === 0 || isWorkspaceRoot
      ? discoverMonorepoApps(realRoot)
      : { discovered: [], monorepoIssues: [] };
  const monorepoApps = monorepoScan.discovered;

  for (const issue of monorepoScan.monorepoIssues) {
    if (issue.reason === "symlink-outside-root" || issue.reason === "broken-or-unreadable-symlink") {
      boundaryIssues.push(issue.path);
    }
    checks.push(
      check(
        "monorepo-layout",
        "topology",
        "unknown",
        formatReadFailure(issue.path, issue.reason),
        "Verify workspace manifests inside monorepo subdirectories.",
      ),
    );
  }

  if (stackInfo.stacks.length > 0) {
    checks.push(
      check(
        "stack-detection",
        "topology",
        "pass",
        `Detected mobile stack(s): ${stackInfo.stacks.join(", ")}.`,
      ),
    );
    if (monorepoApps.length > 0) {
      checks.push(
        check(
          "monorepo-layout",
          "topology",
          "pass",
          `Monorepo workspace markers present; additional mobile package(s): ${monorepoApps.map((a) => `${a.path} (${a.stacks.join("+")})`).join(", ")}.`,
          "Run mobile-handover-audit --dir <package-path> on each mobile app workspace if checks differ per app.",
        ),
      );
    }
  } else if (monorepoApps.length > 0) {
    checks.push(
      check(
        "stack-detection",
        "topology",
        "warn",
        `No mobile manifest at repository root, but detected monorepo mobile package(s): ${monorepoApps.map((a) => `${a.path} (${a.stacks.join("+")})`).join(", ")}.`,
        `Re-run against each mobile package directly (for example: mobile-handover-audit --dir ${monorepoApps[0].path}).`,
      ),
    );
  } else if (
    (!stackInfo.packageJsonResult.ok && stackInfo.packageJsonResult.reason !== "not-found") ||
    pubspecUnreadable
  ) {
    checks.push(
      check(
        "stack-detection",
        "topology",
        "unknown",
        "Could not determine mobile stack because root manifest was unreadable, invalid, or outside the root boundary.",
        "Fix or validate package.json / pubspec.yaml and re-run the audit.",
      ),
    );
  } else {
    checks.push(
      check(
        "stack-detection",
        "topology",
        "fail",
        "No pubspec.yaml or React Native/Expo package.json detected in target directory.",
        "Run the audit against the mobile application repository root (or mobile package directory in a monorepo).",
      ),
    );
  }

  // 1. README & Onboarding Documentation
  const readmeCandidate = ["README.md", "readme.md"]
    .map((name) => ({
      name,
      info: inspectPath(realRoot, path.join(realRoot, name)),
      path: path.join(realRoot, name),
    }))
    .find((entry) => entry.info.exists);

  if (!readmeCandidate) {
    checks.push(
      check(
        "docs-readme",
        "documentation",
        "fail",
        "Missing README.md at repository root.",
        "Add setup instructions, pinned toolchain versions, build commands, and keystore custody notes.",
      ),
    );
  } else {
    const readmeRead = safeReadText(realRoot, readmeCandidate.path);
    if (!readmeRead.ok) {
      if (readmeRead.reason === "symlink-outside-root" || readmeRead.reason === "broken-or-unreadable-symlink") {
        boundaryIssues.push(readmeCandidate.name);
      }
      checks.push(
        check(
          "docs-readme",
          "documentation",
          "unknown",
          formatReadFailure(readmeCandidate.name, readmeRead.reason),
          "Ensure README.md is readable inside the repository root.",
        ),
      );
    } else {
      const readmeText = readmeRead.content;
      const hasRunOrBuild = /\b(install|setup|run|build|flutter|pod install|expo|gradle)\b/i.test(
        readmeText,
      );
      const hasCustodyOrEnv =
        /(?:^|[\s`'"])\.env\b|\b(environment|keystore|signing|credentials|secrets)\b/i.test(
          readmeText,
        );
      checks.push(
        hasRunOrBuild
          ? check("docs-setup", "documentation", "pass", "README mentions build or setup steps.")
          : check(
              "docs-setup",
              "documentation",
              "warn",
              "README exists but lacks clear setup/build commands.",
              "Document exact clone-to-simulator setup commands.",
            ),
      );
      checks.push(
        hasCustodyOrEnv
          ? check(
              "docs-env-custody",
              "documentation",
              "pass",
              "README references environment configuration or signing custody.",
            )
          : check(
              "docs-env-custody",
              "documentation",
              "warn",
              "README does not reference .env templates or release keystore custody.",
              "Document where secret templates and Android/iOS signing credentials are stored.",
            ),
      );
    }
  }

  // 2. Environment template & gitignore hygiene (never reads .env values)
  const envTemplateEntries = [".env.example", ".env.sample", ".env.template"].map((name) => ({
    name,
    info: inspectPath(realRoot, path.join(realRoot, name)),
  }));
  const invalidEnvTemplate = envTemplateEntries.find(
    (entry) => entry.info.exists && !isAccessibleFile(entry.info),
  );
  for (const entry of envTemplateEntries) {
    if (entry.info.exists && !entry.info.insideRoot) {
      boundaryIssues.push(entry.name);
    }
  }
  const hasEnvExample = envTemplateEntries.some((entry) => isAccessibleFile(entry.info));
  if (hasEnvExample) {
    checks.push(check("env-template", "secrets", "pass", "Environment variable template file present."));
  } else if (invalidEnvTemplate) {
    const reason = invalidEnvTemplate.info.accessible
      ? "not-a-file"
      : invalidEnvTemplate.info.reason;
    checks.push(
      check(
        "env-template",
        "secrets",
        "unknown",
        formatReadFailure(invalidEnvTemplate.name, reason),
      ),
    );
  } else {
    checks.push(
      check(
        "env-template",
        "secrets",
        "warn",
        "No .env.example / .env.sample / .env.template found at root (ignore if app uses no runtime env files).",
        "If the app relies on environment variables, commit a non-secret .env.example documenting required keys.",
      ),
    );
  }

  const gitignorePath = path.join(realRoot, ".gitignore");
  const gitignoreRead = safeReadText(realRoot, gitignorePath);
  if (!gitignoreRead.ok) {
    if (gitignoreRead.reason === "not-found") {
      checks.push(
        check(
          "gitignore-env",
          "secrets",
          "fail",
          "Missing .gitignore; .env files are not explicitly excluded.",
          "Add a .gitignore excluding .env, .env*.local, and local build/key artifacts.",
        ),
      );
    } else {
      if (gitignoreRead.reason === "symlink-outside-root" || gitignoreRead.reason === "broken-or-unreadable-symlink") {
        boundaryIssues.push(".gitignore");
      }
      checks.push(
        check(
          "gitignore-env",
          "secrets",
          "unknown",
          formatReadFailure(".gitignore", gitignoreRead.reason),
          "Ensure .gitignore is readable inside the repository root.",
        ),
      );
    }
  } else {
    // Do NOT match negation rules like `!.env`, comments, or `.env.example`-only lines
    const ignoresEnv =
      /(?:^|\r?\n)\s*\/?\.env(?:\*|\.local|\.\*)*(?=\s*(?:#.*)?(?:\r?\n|$))/m.test(
        gitignoreRead.content,
      );
    checks.push(
      ignoresEnv
        ? check("gitignore-env", "secrets", "pass", ".gitignore includes .env exclusion rule.")
        : check(
            "gitignore-env",
            "secrets",
            "fail",
            ".gitignore does not explicitly exclude .env files.",
            "Add `.env` and `.env*.local` patterns to .gitignore before adding credentials.",
          ),
    );
  }

  // Bounded tree scan for potential secret/keystore filenames & symlink boundary issues
  const treeScan = scanRepositoryTree(realRoot, options);

  // 3. Flutter-specific checks
  if (stackInfo.hasPubspec) {
    const pubspecRead = safeReadText(realRoot, path.join(realRoot, "pubspec.yaml"));
    const pubspecLockInfo = inspectPath(realRoot, path.join(realRoot, "pubspec.lock"));

    if (isAccessibleFile(pubspecLockInfo)) {
      checks.push(check("flutter-lockfile", "toolchain", "pass", "pubspec.lock present."));
    } else if (pubspecLockInfo.exists) {
      if (!pubspecLockInfo.insideRoot) boundaryIssues.push("pubspec.lock");
      checks.push(
        check(
          "flutter-lockfile",
          "toolchain",
          "unknown",
          formatReadFailure("pubspec.lock", pubspecLockInfo.accessible ? "not-a-file" : pubspecLockInfo.reason),
        ),
      );
    } else {
      checks.push(
        check(
          "flutter-lockfile",
          "toolchain",
          "warn",
          "pubspec.lock missing; dependency resolution is non-deterministic.",
          "Commit pubspec.lock for production applications.",
        ),
      );
    }

    const fvmrcInfo = inspectPath(realRoot, path.join(realRoot, ".fvmrc"));
    const fvmLegacyInfo = inspectPath(realRoot, path.join(realRoot, ".fvm", "fvm_config.json"));
    if (isAccessibleFile(fvmrcInfo) || isAccessibleFile(fvmLegacyInfo)) {
      checks.push(check("flutter-fvm", "toolchain", "pass", "Flutter SDK version pinned via FVM config."));
    } else if (fvmrcInfo.exists || fvmLegacyInfo.exists) {
      const target = fvmrcInfo.exists ? fvmrcInfo : fvmLegacyInfo;
      const label = fvmrcInfo.exists ? ".fvmrc" : ".fvm/fvm_config.json";
      if (!target.insideRoot) boundaryIssues.push(label);
      checks.push(
        check(
          "flutter-fvm",
          "toolchain",
          "unknown",
          formatReadFailure(label, target.accessible ? "not-a-file" : target.reason),
        ),
      );
    } else {
      checks.push(
        check(
          "flutter-fvm",
          "toolchain",
          "warn",
          "No .fvmrc or .fvm/fvm_config.json found (optional if Flutter SDK is pinned via CI/asdf/mise).",
          "Consider pinning the tested Flutter version with FVM (`fvm use <version>`) for incoming maintainers.",
        ),
      );
    }

    if (!pubspecRead.ok) {
      checks.push(
        check(
          "flutter-dart-sdk",
          "toolchain",
          "unknown",
          formatReadFailure("pubspec.yaml", pubspecRead.reason),
        ),
      );
    } else if (/sdk:\s*["']?[^"'\r\n]+/m.test(pubspecRead.content)) {
      checks.push(
        check("flutter-dart-sdk", "toolchain", "pass", "Dart SDK constraint declared in pubspec.yaml."),
      );
    } else {
      checks.push(
        check(
          "flutter-dart-sdk",
          "toolchain",
          "warn",
          "pubspec.yaml does not declare an environment.sdk constraint.",
          "Declare an explicit Dart SDK range under environment.sdk in pubspec.yaml.",
        ),
      );
    }
  }

  // 4. React Native / Expo-specific checks
  if (stackInfo.hasReactNative || stackInfo.hasExpo) {
    const lockfileCandidates = [
      "pnpm-lock.yaml",
      "package-lock.json",
      "yarn.lock",
      "bun.lockb",
      "bun.lock",
    ].map((fileName) => ({
      fileName,
      info: inspectPath(realRoot, path.join(realRoot, fileName)),
    }));

    const lockfiles = lockfileCandidates
      .filter((c) => isAccessibleFile(c.info))
      .map((c) => c.fileName);
    const brokenLockfile = lockfileCandidates.find(
      (c) => c.info.exists && !isAccessibleFile(c.info),
    );
    if (brokenLockfile && !brokenLockfile.info.insideRoot) {
      boundaryIssues.push(brokenLockfile.fileName);
    }

    checks.push(
      lockfiles.length === 1
        ? check("js-lockfile", "toolchain", "pass", `Single JS lockfile present (${lockfiles[0]}).`)
        : lockfiles.length === 0
          ? brokenLockfile
            ? check(
                "js-lockfile",
                "toolchain",
                "unknown",
                formatReadFailure(
                  brokenLockfile.fileName,
                  brokenLockfile.info.accessible ? "not-a-file" : brokenLockfile.info.reason,
                ),
              )
            : check(
                "js-lockfile",
                "toolchain",
                "fail",
                "No JavaScript lockfile found.",
                "Commit exactly one lockfile (package-lock.json, yarn.lock, or pnpm-lock.yaml).",
              )
          : check(
              "js-lockfile",
              "toolchain",
              "warn",
              `Multiple lockfiles detected (${lockfiles.join(", ")}); risk of inconsistent installs.`,
              "Retain only the package manager lockfile used in CI.",
            ),
    );

    const nodePinEntries = [".nvmrc", ".node-version"].map((name) => ({
      name,
      info: inspectPath(realRoot, path.join(realRoot, name)),
    }));
    const hasValidNodeFile = nodePinEntries.some((entry) => isAccessibleFile(entry.info));
    const invalidNodeFile = nodePinEntries.find(
      (entry) => entry.info.exists && !isAccessibleFile(entry.info),
    );
    if (invalidNodeFile && !invalidNodeFile.info.insideRoot) {
      boundaryIssues.push(invalidNodeFile.name);
    }
    const hasNodePin = hasValidNodeFile || Boolean(stackInfo.packageJson?.engines?.node);

    checks.push(
      hasNodePin
        ? check("node-version-pin", "toolchain", "pass", "Node.js version expectation is documented.")
        : invalidNodeFile
          ? check(
              "node-version-pin",
              "toolchain",
              "unknown",
              formatReadFailure(
                invalidNodeFile.name,
                invalidNodeFile.info.accessible ? "not-a-file" : invalidNodeFile.info.reason,
              ),
            )
          : check(
              "node-version-pin",
              "toolchain",
              "warn",
              "No .nvmrc, .node-version, or package.json engines.node pin found.",
              "Add .nvmrc or engines.node matching CI and local release environments.",
            ),
    );

    if (stackInfo.hasExpo) {
      const hasAndroid = isAccessibleDir(inspectPath(realRoot, path.join(realRoot, "android")));
      const hasIos = isAccessibleDir(inspectPath(realRoot, path.join(realRoot, "ios")));
      const hasCommittedNative = hasAndroid || hasIos;

      const expoConfigCandidates = ["app.json", "app.config.js", "app.config.ts"].map((file) => ({
        file,
        info: inspectPath(realRoot, path.join(realRoot, file)),
      }));
      const hasExpoConfig = expoConfigCandidates.some((c) => isAccessibleFile(c.info));
      const invalidExpoConfig = expoConfigCandidates.find(
        (c) => c.info.exists && !isAccessibleFile(c.info),
      );
      if (invalidExpoConfig && !invalidExpoConfig.info.insideRoot) {
        boundaryIssues.push(invalidExpoConfig.file);
      }

      checks.push(
        hasExpoConfig
          ? check("expo-config", "native", "pass", "Expo configuration file (app.json / app.config.*) present.")
          : invalidExpoConfig
            ? check(
                "expo-config",
                "native",
                "unknown",
                formatReadFailure(
                  invalidExpoConfig.file,
                  invalidExpoConfig.info.accessible ? "not-a-file" : invalidExpoConfig.info.reason,
                ),
              )
            : check(
                "expo-config",
                "native",
                "warn",
                "Expo dependency detected without root app.json or app.config.{js,ts}.",
                "Verify where Expo app configuration and Config Plugins are defined.",
              ),
      );

      checks.push(
        check(
          "expo-workflow-clarity",
          "native",
          "pass",
          hasCommittedNative
            ? "Expo dependencies present alongside native android/ios directories (verify whether managed CNG or custom bare diffs apply before running `npx expo prebuild --clean`)."
            : "Expo dependencies present with generated native workflow (no committed android/ios folders detected).",
        ),
      );
    }
  }

  // 5. Android & iOS Native Build Inspection (only when native dirs exist inside root)
  const androidDirInfo = inspectPath(realRoot, path.join(realRoot, "android"));
  if (androidDirInfo.exists && !androidDirInfo.insideRoot) {
    boundaryIssues.push("android");
  } else if (isAccessibleDir(androidDirInfo)) {
    const gradleWrapperPath = path.join(
      realRoot,
      "android",
      "gradle",
      "wrapper",
      "gradle-wrapper.properties",
    );
    const wrapperRead = safeReadText(realRoot, gradleWrapperPath);
    if (!wrapperRead.ok) {
      if (wrapperRead.reason === "not-found") {
        checks.push(
          check(
            "android-gradle-wrapper",
            "native",
            "warn",
            "android/ directory present without gradle-wrapper.properties.",
            "Confirm pinned Gradle wrapper version in android/gradle/wrapper/gradle-wrapper.properties.",
          ),
        );
      } else {
        if (wrapperRead.reason === "symlink-outside-root" || wrapperRead.reason === "broken-or-unreadable-symlink") {
          boundaryIssues.push("android/gradle/wrapper/gradle-wrapper.properties");
        }
        checks.push(
          check(
            "android-gradle-wrapper",
            "native",
            "unknown",
            formatReadFailure("android/gradle/wrapper/gradle-wrapper.properties", wrapperRead.reason),
          ),
        );
      }
    } else if (/distributionUrl\s*=/.test(wrapperRead.content)) {
      checks.push(
        check(
          "android-gradle-wrapper",
          "native",
          "pass",
          "Android gradle-wrapper.properties specifies Gradle distributionUrl.",
        ),
      );
    } else {
      checks.push(
        check(
          "android-gradle-wrapper",
          "native",
          "warn",
          "gradle-wrapper.properties present without a distributionUrl entry.",
          "Verify distributionUrl in android/gradle/wrapper/gradle-wrapper.properties.",
        ),
      );
    }
  }

  const iosDirInfo = inspectPath(realRoot, path.join(realRoot, "ios"));
  if (iosDirInfo.exists && !iosDirInfo.insideRoot) {
    boundaryIssues.push("ios");
  } else if (isAccessibleDir(iosDirInfo)) {
    const podfileInfo = inspectPath(realRoot, path.join(realRoot, "ios", "Podfile"));
    const podfileLockInfo = inspectPath(realRoot, path.join(realRoot, "ios", "Podfile.lock"));
    const podfileInvalid = podfileInfo.exists && !isAccessibleFile(podfileInfo);
    const podfileLockInvalid = podfileLockInfo.exists && !isAccessibleFile(podfileLockInfo);

    if (podfileInvalid || podfileLockInvalid) {
      if (podfileInvalid && !podfileInfo.insideRoot) boundaryIssues.push("ios/Podfile");
      if (podfileLockInvalid && !podfileLockInfo.insideRoot) boundaryIssues.push("ios/Podfile.lock");
      const badLabel = podfileInvalid ? "ios/Podfile" : "ios/Podfile.lock";
      const badInfo = podfileInvalid ? podfileInfo : podfileLockInfo;
      checks.push(
        check(
          "ios-podfile-lock",
          "native",
          "unknown",
          formatReadFailure(badLabel, badInfo.accessible ? "not-a-file" : badInfo.reason),
        ),
      );
    } else if (isAccessibleFile(podfileInfo) && !podfileLockInfo.exists) {
      checks.push(
        check(
          "ios-podfile-lock",
          "native",
          "warn",
          "ios/Podfile exists without ios/Podfile.lock.",
          "Commit Podfile.lock for bare/custom iOS workspaces so CocoaPods resolution stays reproducible.",
        ),
      );
    } else if (isAccessibleFile(podfileInfo) && isAccessibleFile(podfileLockInfo)) {
      checks.push(
        check("ios-podfile-lock", "native", "pass", "ios/Podfile and Podfile.lock both present."),
      );
    }
  }

  // Emit unified security boundary and traversal status checks
  const allOutsideSymlinks = [
    ...new Set([...boundaryIssues, ...treeScan.skippedSymlinksOutsideRoot]),
  ].sort();

  if (allOutsideSymlinks.length > 0) {
    checks.push(
      check(
        "symlink-boundary",
        "security",
        "unknown",
        `Skipped ${allOutsideSymlinks.length} symlink(s) resolving outside the repository root or broken: ${allOutsideSymlinks.join(", ")}.`,
        "Inspect why symbolic links resolve outside the repository boundary before handover.",
      ),
    );
  }

  if (treeScan.unreadableEntries.length > 0 || treeScan.truncatedReason) {
    const details = [];
    if (treeScan.truncatedReason) {
      details.push(`traversal stopped at ${treeScan.truncatedReason} safety cap`);
    }
    if (treeScan.unreadableEntries.length > 0) {
      details.push(
        `${treeScan.unreadableEntries.length} unreadable path(s): ${treeScan.unreadableEntries.slice(0, 5).join(", ")}`,
      );
    }
    checks.push(
      check(
        "traversal-bounds",
        "security",
        "unknown",
        `Incomplete tree inspection (${details.join("; ")}).`,
        "Verify file permissions or inspect targeted subdirectories directly with --dir.",
      ),
    );
  }

  if (treeScan.sensitiveFiles.length > 0) {
    checks.push(
      check(
        "sensitive-artifacts",
        "secrets",
        "warn",
        `Detected ${treeScan.sensitiveFiles.length} potential secret or signing filename match(es) (contents not read): ${treeScan.sensitiveFiles.join(", ")}.`,
        "A filename match is not proof of a leaked credential; confirm none are tracked in git history (git ls-files) and verify keystore custody before handover.",
      ),
    );
  } else if (treeScan.truncatedReason || treeScan.unreadableEntries.length > 0) {
    checks.push(
      check(
        "sensitive-artifacts",
        "secrets",
        "unknown",
        "No secret/keystore filenames found in scanned paths, but full tree scan was incomplete.",
        "Resolve unreadable paths or run --dir on targeted subdirectories to complete inspection.",
      ),
    );
  } else {
    checks.push(
      check(
        "sensitive-artifacts",
        "secrets",
        "pass",
        "No raw .env or signing keystore filenames found in inspected source tree.",
      ),
    );
  }

  const summary = {
    pass: checks.filter((c) => c.status === "pass").length,
    warn: checks.filter((c) => c.status === "warn").length,
    fail: checks.filter((c) => c.status === "fail").length,
    unknown: checks.filter((c) => c.status === "unknown").length,
  };

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    disclaimer: DISCLAIMER,
    targetDir: realRoot,
    detectedStacks: stackInfo.stacks,
    monorepoApps,
    summary,
    checks,
  };
}
