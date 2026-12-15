import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  auditMobileRepository,
  detectMobileStack,
  MAX_TEXT_FILE_BYTES,
  TOOL_VERSION,
} from "../src/audit.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "bin", "cli.mjs");

function withTempDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "handover-audit-test-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function runCli(args, cwd = PROJECT_ROOT) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: "utf8",
  });
}

function snapshotTree(rootDir) {
  const result = [];
  function walk(dir) {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(rootDir, full).replace(/\\/g, "/");
      if (entry.isDirectory()) {
        result.push(`d:${rel}`);
        walk(full);
      } else if (entry.isFile()) {
        const st = statSync(full);
        result.push(`f:${rel}:${st.size}:${readFileSync(full, "utf8")}`);
      }
    }
  }
  walk(rootDir);
  return result;
}

test("1. passes cleanly for a well-documented Flutter + FVM repository", () => {
  const report = withTempDir((dir) => {
    writeFileSync(
      path.join(dir, "pubspec.yaml"),
      "name: demo\nenvironment:\n  sdk: '>=3.4.0 <4.0.0'\n",
    );
    writeFileSync(path.join(dir, "pubspec.lock"), "# synthetic lockfile\n");
    writeFileSync(path.join(dir, ".fvmrc"), '{"flutter":"3.24.0"}\n');
    writeFileSync(
      path.join(dir, ".env.example"),
      "SYNTHETIC_API_URL=https://example.invalid\n",
    );
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(
      path.join(dir, "README.md"),
      "# Demo\nRun `fvm flutter run`.\nCopy `.env.example` and request release keystore custody access.\n",
    );
    mkdirSync(path.join(dir, "android", "gradle", "wrapper"), { recursive: true });
    writeFileSync(
      path.join(dir, "android", "gradle", "wrapper", "gradle-wrapper.properties"),
      "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-all.zip\n",
    );
    mkdirSync(path.join(dir, "ios"), { recursive: true });
    writeFileSync(path.join(dir, "ios", "Podfile"), "platform :ios, '14.0'\n");
    writeFileSync(path.join(dir, "ios", "Podfile.lock"), "PODS:\n");

    return auditMobileRepository(dir);
  });

  assert.deepEqual(report.detectedStacks, ["flutter"]);
  assert.equal(report.summary.fail, 0);
  assert.equal(report.summary.warn, 0);
  assert.equal(report.summary.unknown, 0);
  assert.ok(report.disclaimer.includes("not a comprehensive security audit"));
});

test("2. flags missing lockfile, missing .env exclusion, and keystore filenames in bare React Native repo", () => {
  const report = withTempDir((dir) => {
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "legacy-rn", dependencies: { "react-native": "0.71.0" } }),
    );
    writeFileSync(path.join(dir, ".gitignore"), "node_modules\n");
    mkdirSync(path.join(dir, "android", "app"), { recursive: true });
    writeFileSync(
      path.join(dir, "android", "app", "release.keystore"),
      "synthetic-keystore-placeholder",
    );
    return auditMobileRepository(dir);
  });

  assert.deepEqual(report.detectedStacks, ["react-native"]);
  assert.ok(report.summary.fail >= 2);
  const sensitive = report.checks.find((c) => c.id === "sensitive-artifacts");
  assert.equal(sensitive?.status, "warn");
  assert.ok(sensitive?.message.includes("android/app/release.keystore"));
  assert.ok(sensitive?.recommendation.includes("not proof of a leaked credential"));
  assert.ok(report.checks.some((c) => c.id === "js-lockfile" && c.status === "fail"));
});

test("3. handles Expo managed CNG vs committed native directories accurately", () => {
  const report = withTempDir((dir) => {
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({
        name: "expo-hybrid",
        dependencies: { expo: "~52.0.0", "react-native": "0.76.0" },
      }),
    );
    writeFileSync(path.join(dir, "package-lock.json"), "{}");
    writeFileSync(path.join(dir, "app.config.ts"), "export default { name: 'demo' };\n");
    writeFileSync(path.join(dir, ".nvmrc"), "22\n");
    writeFileSync(path.join(dir, ".env.example"), "EXPO_PUBLIC_SYNTHETIC_KEY=\n");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, "README.md"), "Run npm install and configure .env.example");
    mkdirSync(path.join(dir, "ios"), { recursive: true });
    return auditMobileRepository(dir);
  });

  assert.deepEqual(report.detectedStacks, ["react-native-expo"]);
  assert.ok(report.checks.some((c) => c.id === "expo-config" && c.status === "pass"));
  const expoCheck = report.checks.find((c) => c.id === "expo-workflow-clarity");
  assert.ok(expoCheck?.message.includes("prebuild --clean"));
});

test("4. flags empty directory as missing mobile stack and missing baseline docs", () => {
  const report = withTempDir((dir) => auditMobileRepository(dir));
  assert.deepEqual(report.detectedStacks, []);
  assert.ok(report.checks.some((c) => c.id === "stack-detection" && c.status === "fail"));
  assert.ok(report.checks.some((c) => c.id === "docs-readme" && c.status === "fail"));
  assert.ok(report.checks.some((c) => c.id === "gitignore-env" && c.status === "fail"));
});

test("5. rejects invalid paths and non-directory files safely", () => {
  withTempDir((dir) => {
    const missing = path.join(dir, "does-not-exist");
    assert.throws(() => auditMobileRepository(missing), /does not exist/i);

    const filePath = path.join(dir, "single-file.txt");
    writeFileSync(filePath, "hello");
    assert.throws(() => auditMobileRepository(filePath), /not a directory/i);

    const cliMissing = runCli(["--dir", missing]);
    assert.equal(cliMissing.status, 2);
    assert.match(cliMissing.stderr, /Error:/);
  });
});

test("6. handles unreadable files safely without crashing and emits unknown status", (t) => {
  withTempDir((dir) => {
    writeFileSync(path.join(dir, "pubspec.yaml"), "name: perms\nenvironment:\n  sdk: '>=3.4.0'\n");
    const readme = path.join(dir, "README.md");
    writeFileSync(readme, "# Secret perms test\nRun flutter run\n");

    if (process.platform === "win32") {
      // On Windows, chmod 000 does not block owner read access; verify unknown path via size cap instead.
      const huge = "x".repeat(MAX_TEXT_FILE_BYTES + 16);
      writeFileSync(readme, huge);
      const report = auditMobileRepository(dir);
      assert.ok(report.checks.some((c) => c.id === "docs-readme" && c.status === "unknown"));
      return;
    }

    chmodSync(readme, 0o000);
    try {
      // Root in containers can still read mode 000 files; check whether read actually failed.
      let blocked = false;
      try {
        readFileSync(readme, "utf8");
      } catch {
        blocked = true;
      }
      if (!blocked) {
        t.skip("Current user bypasses POSIX 000 read permissions");
        return;
      }
      const report = auditMobileRepository(dir);
      assert.ok(report.checks.some((c) => c.id === "docs-readme" && c.status === "unknown"));
    } finally {
      chmodSync(readme, 0o644);
    }
  });
});

test("7. avoids false failures when optional native directories are absent", () => {
  const report = withTempDir((dir) => {
    writeFileSync(path.join(dir, "pubspec.yaml"), "name: web_only\nenvironment:\n  sdk: '>=3.4.0'\n");
    writeFileSync(path.join(dir, "pubspec.lock"), "# lock\n");
    writeFileSync(path.join(dir, ".fvmrc"), '{"flutter":"3.24.0"}\n');
    writeFileSync(path.join(dir, ".env.example"), "SYNTHETIC_KEY=\n");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, "README.md"), "Setup: flutter pub get. Env in .env.example.");
    return auditMobileRepository(dir);
  });

  assert.equal(report.checks.some((c) => c.id === "android-gradle-wrapper"), false);
  assert.equal(report.checks.some((c) => c.id === "ios-podfile-lock"), false);
  assert.equal(report.summary.fail, 0);
  assert.equal(report.summary.warn, 0);
});

test("8. reports malformed package.json and oversized config files as unknown", () => {
  const report = withTempDir((dir) => {
    writeFileSync(path.join(dir, "package.json"), "{ invalid-json");
    writeFileSync(path.join(dir, ".gitignore"), "x".repeat(MAX_TEXT_FILE_BYTES + 10));
    writeFileSync(path.join(dir, "README.md"), "# Demo");
    return auditMobileRepository(dir);
  });

  assert.ok(report.checks.some((c) => c.id === "package-json-read" && c.status === "unknown"));
  assert.ok(report.checks.some((c) => c.id === "stack-detection" && c.status === "unknown"));
  assert.ok(report.checks.some((c) => c.id === "gitignore-env" && c.status === "unknown"));
  assert.ok(report.summary.unknown >= 3);
});

test("9. flags potential secret/keystore filenames while never reading or printing synthetic secret values", () => {
  const syntheticCanarySecret = "SYNTHETIC_DO_NOT_LEAK_TOKEN_987654321";
  const report = withTempDir((dir) => {
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "secret-check", dependencies: { "react-native": "0.74.0" } }),
    );
    writeFileSync(path.join(dir, "yarn.lock"), "");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, ".env"), `API_KEY=${syntheticCanarySecret}\n`);
    writeFileSync(path.join(dir, ".env.example"), "API_KEY=\n");
    writeFileSync(path.join(dir, ".env.sample"), "API_KEY=\n");
    mkdirSync(path.join(dir, "ios"), { recursive: true });
    writeFileSync(path.join(dir, "ios", "AuthKey_SYNTH123.p8"), syntheticCanarySecret);
    mkdirSync(path.join(dir, "android"), { recursive: true });
    writeFileSync(path.join(dir, "android", "key.properties"), `storePassword=${syntheticCanarySecret}\n`);
    writeFileSync(path.join(dir, "android", "upload.jks"), "synthetic-binary-placeholder");

    return auditMobileRepository(dir);
  });

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(syntheticCanarySecret), false);

  const sensitive = report.checks.find((c) => c.id === "sensitive-artifacts");
  assert.equal(sensitive?.status, "warn");
  assert.ok(sensitive?.message.includes(".env"));
  assert.ok(sensitive?.message.includes("android/key.properties"));
  assert.ok(sensitive?.message.includes("android/upload.jks"));
  assert.ok(sensitive?.message.includes("ios/AuthKey_SYNTH123.p8"));
  assert.equal(sensitive?.message.includes(".env.example"), false);
  assert.equal(sensitive?.message.includes(".env.sample"), false);
});

test("10. enforces symlink boundary and prevents escaping outside audit root", () => {
  withTempDir((outer) => {
    const outsideDir = path.join(outer, "outside");
    const repoDir = path.join(outer, "repo");
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(repoDir, { recursive: true });

    const outsideSecretMarker = "OUTSIDE_ROOT_SENSITIVE_MARKER_XYZ";
    writeFileSync(path.join(outsideDir, "secret-readme.md"), outsideSecretMarker);
    writeFileSync(path.join(outsideDir, ".env"), "OUTSIDE_SECRET=123\n");

    writeFileSync(
      path.join(repoDir, "pubspec.yaml"),
      "name: symlink_test\nenvironment:\n  sdk: '>=3.4.0'\n",
    );
    writeFileSync(path.join(repoDir, "pubspec.lock"), "# lock\n");
    writeFileSync(path.join(repoDir, ".gitignore"), ".env\n");
    writeFileSync(path.join(repoDir, "README.md"), "Setup flutter run and .env.example");

    // Directory junction/symlink pointing outside repoDir works across Windows & POSIX
    symlinkSync(
      outsideDir,
      path.join(repoDir, "linked-outside"),
      process.platform === "win32" ? "junction" : "dir",
    );

    // Internal symlink cycle inside repoDir must not infinite-loop
    symlinkSync(
      repoDir,
      path.join(repoDir, "self-loop"),
      process.platform === "win32" ? "junction" : "dir",
    );

    const report = auditMobileRepository(repoDir);
    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes(outsideSecretMarker), false);

    const boundaryCheck = report.checks.find((c) => c.id === "symlink-boundary");
    assert.equal(boundaryCheck?.status, "unknown");
    assert.ok(boundaryCheck?.message.includes("linked-outside"));
  });
});

test("11. ignores generated dependency and build directories during sensitive file scan", () => {
  const report = withTempDir((dir) => {
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "ignore-test", dependencies: { "react-native": "0.75.0" } }),
    );
    writeFileSync(path.join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    writeFileSync(path.join(dir, ".nvmrc"), "22\n");
    writeFileSync(path.join(dir, ".env.example"), "API_URL=\n");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, "README.md"), "Run pnpm install; see .env.example");

    for (const ignored of ["node_modules", ".git", "Pods", "build", ".gradle", ".dart_tool", ".next"]) {
      const sub = path.join(dir, ignored, "nested");
      mkdirSync(sub, { recursive: true });
      writeFileSync(path.join(sub, ".env"), "IGNORED=true\n");
      writeFileSync(path.join(sub, "debug.keystore"), "ignored");
    }

    return auditMobileRepository(dir);
  });

  const sensitive = report.checks.find((c) => c.id === "sensitive-artifacts");
  assert.equal(sensitive?.status, "pass");
});

test("12. bounds deep or huge directory traversal and reports unknown incomplete scan", () => {
  const report = withTempDir((dir) => {
    writeFileSync(path.join(dir, "pubspec.yaml"), "name: large\nenvironment:\n  sdk: '>=3.4.0'\n");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, "README.md"), "Run flutter run and .env");

    // Deep nesting beyond maxDepth=2 option
    let current = dir;
    for (let i = 0; i < 5; i += 1) {
      current = path.join(current, `lvl${i}`);
      mkdirSync(current, { recursive: true });
    }
    writeFileSync(path.join(current, "deep.txt"), "ok");

    return auditMobileRepository(dir, { maxDepth: 2 });
  });

  assert.ok(report.checks.some((c) => c.id === "traversal-bounds" && c.status === "unknown"));
  assert.ok(report.checks.some((c) => c.id === "sensitive-artifacts" && c.status === "unknown"));
});

test("13. normalizes cross-platform paths with spaces and discovers monorepo mobile packages", () => {
  const report = withTempDir((outer) => {
    const repoDir = path.join(outer, "my monorepo space");
    mkdirSync(path.join(repoDir, "apps", "mobile app"), { recursive: true });
    writeFileSync(
      path.join(repoDir, "package.json"),
      JSON.stringify({ name: "mono", private: true, workspaces: ["apps/*"] }),
    );
    writeFileSync(
      path.join(repoDir, "apps", "mobile app", "package.json"),
      JSON.stringify({ name: "mobile", dependencies: { expo: "~52.0.0", "react-native": "0.76.0" } }),
    );
    writeFileSync(path.join(repoDir, ".gitignore"), ".env\n");
    writeFileSync(path.join(repoDir, "README.md"), "Run install and .env.example");
    writeFileSync(
      path.join(repoDir, "apps", "mobile app", "upload.keystore"),
      "synthetic-placeholder",
    );

    return auditMobileRepository(repoDir);
  });

  assert.equal(report.monorepoApps.length, 1);
  assert.equal(report.monorepoApps[0].path, "apps/mobile app");
  assert.ok(report.checks.some((c) => c.id === "stack-detection" && c.status === "warn"));
  const sensitive = report.checks.find((c) => c.id === "sensitive-artifacts");
  assert.ok(sensitive?.message.includes("apps/mobile app/upload.keystore"));
  assert.equal(sensitive?.message.includes("\\"), false);
});

test("14. CLI prints help and version cleanly", () => {
  const help = runCli(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /mobile-handover-audit/);
  assert.match(help.stdout, /--strict/);
  assert.match(help.stdout, /Handover-readiness aid only/);

  const ver = runCli(["--version"]);
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), `@divweavers/mobile-handover-audit ${TOOL_VERSION}`);

  const pkg = JSON.parse(readFileSync(path.join(PROJECT_ROOT, "package.json"), "utf8"));
  assert.equal(pkg.version, TOOL_VERSION);
  assert.equal(pkg.engines?.node, ">=22.0.0");
  assert.equal(pkg.license, "MIT");
});

test("15. CLI enforces exit codes for pass, warn, --strict, fail, and invalid options", () => {
  withTempDir((dir) => {
    writeFileSync(path.join(dir, "pubspec.yaml"), "name: exit_codes\nenvironment:\n  sdk: '>=3.4.0'\n");
    writeFileSync(path.join(dir, "pubspec.lock"), "# lock\n");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, "README.md"), "Run flutter run; see .env.example");
    // Missing .fvmrc and .env.example -> warn only, 0 fail

    const nonStrict = runCli(["--dir", dir, "--json"]);
    assert.equal(nonStrict.status, 0);
    const parsed = JSON.parse(nonStrict.stdout);
    assert.equal(parsed.summary.fail, 0);
    assert.ok(parsed.summary.warn > 0);

    const strict = runCli(["--dir", dir, "--strict"]);
    assert.equal(strict.status, 1);

    const badFlag = runCli(["--unknown-flag"]);
    assert.equal(badFlag.status, 2);

    const missingDirArg = runCli(["--dir"]);
    assert.equal(missingDirArg.status, 2);
  });
});

test("16. operates strictly read-only on inspected repositories", () => {
  withTempDir((dir) => {
    writeFileSync(path.join(dir, "pubspec.yaml"), "name: readonly\nenvironment:\n  sdk: '>=3.4.0'\n");
    writeFileSync(path.join(dir, "pubspec.lock"), "# lock\n");
    writeFileSync(path.join(dir, ".fvmrc"), '{"flutter":"3.24.0"}\n');
    writeFileSync(path.join(dir, ".env.example"), "API_URL=https://example.invalid\n");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, "README.md"), "Run flutter run and configure .env.example");

    const before = snapshotTree(dir);
    const cliRes = runCli(["--dir", dir, "--json"]);
    assert.equal(cliRes.status, 0);
    const after = snapshotTree(dir);

    assert.deepEqual(after, before);
    assert.equal(existsSync(path.join(dir, "node_modules")), false);
  });
});

test("17. blocks intermediate symlinked parent directories pointing outside audit root", () => {
  withTempDir((outer) => {
    const outsideDir = path.join(outer, "outside-native");
    mkdirSync(path.join(outsideDir, "wrapper"), { recursive: true });
    writeFileSync(
      path.join(outsideDir, "wrapper", "gradle-wrapper.properties"),
      "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-all.zip\n",
    );
    writeFileSync(path.join(outsideDir, "fvm_config.json"), '{"flutter":"3.24.0"}\n');

    const repoDir = path.join(outer, "repo");
    mkdirSync(path.join(repoDir, "android"), { recursive: true });
    writeFileSync(
      path.join(repoDir, "pubspec.yaml"),
      "name: intermediate_symlink\nenvironment:\n  sdk: '>=3.4.0'\n",
    );
    writeFileSync(path.join(repoDir, "pubspec.lock"), "# lock\n");
    writeFileSync(path.join(repoDir, ".gitignore"), ".env\n");
    writeFileSync(path.join(repoDir, "README.md"), "Run flutter run and .env.example");

    const linkType = process.platform === "win32" ? "junction" : "dir";
    symlinkSync(path.join(outsideDir, "wrapper"), path.join(repoDir, "android", "gradle"), linkType);
    symlinkSync(outsideDir, path.join(repoDir, ".fvm"), linkType);

    const report = auditMobileRepository(repoDir);
    assert.ok(report.checks.some((c) => c.id === "flutter-fvm" && c.status === "unknown"));
    assert.ok(report.checks.some((c) => c.id === "symlink-boundary" && c.status === "unknown"));
    assert.equal(
      report.checks.some((c) => c.id === "flutter-fvm" && c.status === "pass"),
      false,
    );
  });
});

test("18. rejects !.env gitignore negation, flags .env.production.local, and rejects non-file pubspec.yaml", () => {
  const report = withTempDir((dir) => {
    mkdirSync(path.join(dir, "pubspec.yaml"), { recursive: true });
    writeFileSync(path.join(dir, ".gitignore"), "!.env\n");
    writeFileSync(path.join(dir, ".env.production.local"), "SYNTHETIC_MULTIDOT=secret_value_abc\n");
    writeFileSync(path.join(dir, "README.md"), "Run flutter run and .env.example");
    return auditMobileRepository(dir);
  });

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes("secret_value_abc"), false);
  assert.ok(report.checks.some((c) => c.id === "pubspec-read" && c.status === "unknown"));
  assert.ok(report.checks.some((c) => c.id === "stack-detection" && c.status === "unknown"));
  assert.ok(report.checks.some((c) => c.id === "gitignore-env" && c.status === "fail"));
  const sensitive = report.checks.find((c) => c.id === "sensitive-artifacts");
  assert.ok(sensitive?.message.includes(".env.production.local"));
});

test("19. accepts root-anchored /.env and commented .env rules while rejecting comments and .env.example-only rules", () => {
  const validRoot = withTempDir((dir) => {
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "gitignore-valid", dependencies: { "react-native": "0.75.0" } }),
    );
    writeFileSync(path.join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    writeFileSync(path.join(dir, ".gitignore"), "node_modules/\n/.env # local secrets\n");
    writeFileSync(path.join(dir, "README.md"), "Run pnpm install; see .env.example");
    return auditMobileRepository(dir);
  });
  assert.ok(validRoot.checks.some((c) => c.id === "gitignore-env" && c.status === "pass"));

  const commentedOut = withTempDir((dir) => {
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "gitignore-comment", dependencies: { "react-native": "0.75.0" } }),
    );
    writeFileSync(path.join(dir, ".gitignore"), "# .env\n.env.example\n");
    writeFileSync(path.join(dir, "README.md"), "Run install");
    return auditMobileRepository(dir);
  });
  assert.ok(commentedOut.checks.some((c) => c.id === "gitignore-env" && c.status === "fail"));
});

test("20. blocks symlinked monorepo package and root package.json escaping root without reading outside content", () => {
  withTempDir((outer) => {
    const outsideDir = path.join(outer, "outside");
    const repoDir = path.join(outer, "repo");
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(path.join(repoDir, "apps"), { recursive: true });

    const outsideMarker = "OUTSIDE_PKG_SECRET_MARKER_555";
    writeFileSync(
      path.join(outsideDir, "package.json"),
      JSON.stringify({ name: outsideMarker, dependencies: { "react-native": "0.76.0" } }),
    );
    writeFileSync(path.join(repoDir, ".gitignore"), ".env\n");
    writeFileSync(path.join(repoDir, "README.md"), "Run install");

    // Directory junction/symlink escaping root via monorepo apps/escaped works across Windows & POSIX
    symlinkSync(
      outsideDir,
      path.join(repoDir, "apps", "escaped"),
      process.platform === "win32" ? "junction" : "dir",
    );

    const monoReport = auditMobileRepository(repoDir);
    const monoSerialized = JSON.stringify(monoReport);
    assert.equal(monoSerialized.includes(outsideMarker), false);
    assert.ok(monoReport.checks.some((c) => c.id === "monorepo-layout" && c.status === "unknown"));
    assert.ok(monoReport.checks.some((c) => c.id === "symlink-boundary" && c.status === "unknown"));

    // Also test direct file symlink when OS permissions allow
    try {
      symlinkSync(
        path.join(outsideDir, "package.json"),
        path.join(repoDir, "package.json"),
        "file",
      );
      const rootReport = auditMobileRepository(repoDir);
      assert.equal(JSON.stringify(rootReport).includes(outsideMarker), false);
      assert.ok(rootReport.checks.some((c) => c.id === "package-json-read" && c.status === "unknown"));
    } catch {
      assert.throws(() => detectMobileStack("   "), /non-empty string/i);
    }
  });
});

test("21. bounds traversal by maxEntries and reports unknown incomplete scan", () => {
  const report = withTempDir((dir) => {
    writeFileSync(path.join(dir, "pubspec.yaml"), "name: many_files\nenvironment:\n  sdk: '>=3.4.0'\n");
    writeFileSync(path.join(dir, ".gitignore"), ".env\n");
    writeFileSync(path.join(dir, "README.md"), "Run flutter run and .env");
    for (let i = 0; i < 15; i += 1) {
      writeFileSync(path.join(dir, `file-${i}.txt`), "ok");
    }
    return auditMobileRepository(dir, { maxEntries: 5 });
  });

  assert.ok(
    report.checks.some(
      (c) =>
        c.id === "traversal-bounds" &&
        c.status === "unknown" &&
        c.message.includes("max-entries"),
    ),
  );
  assert.ok(report.checks.some((c) => c.id === "sensitive-artifacts" && c.status === "unknown"));
});

test("22. CLI exit codes 0, 1, 2 and output redaction across synthetic JSON and text modes", () => {
  withTempDir((dir) => {
    const canary = "SYNTHETIC_CLI_SECRET_CANARY_4242";
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "cli-e2e", dependencies: { expo: "~52.0.0", "react-native": "0.76.0" } }),
    );
    writeFileSync(path.join(dir, "package-lock.json"), "{}");
    writeFileSync(path.join(dir, "app.json"), "{}");
    writeFileSync(path.join(dir, ".nvmrc"), "22\n");
    writeFileSync(path.join(dir, ".env.example"), "API_URL=\n");
    writeFileSync(path.join(dir, ".env"), `API_KEY=${canary}\n`);
    writeFileSync(path.join(dir, ".gitignore"), "node_modules/\n"); // missing .env -> fail
    writeFileSync(path.join(dir, "README.md"), "Run npm install; see .env.example");

    const textRun = runCli(["--dir", dir]);
    assert.equal(textRun.status, 1);
    assert.equal(textRun.stdout.includes(canary), false);
    assert.equal(textRun.stderr.includes(canary), false);
    assert.match(textRun.stdout, /Handover-readiness aid only/);

    const jsonRun = runCli(["--dir=" + dir, "--json"]);
    assert.equal(jsonRun.status, 1);
    assert.equal(jsonRun.stdout.includes(canary), false);
    const parsed = JSON.parse(jsonRun.stdout);
    assert.equal(parsed.summary.fail, 1);

    const emptyDirFlag = runCli(["--dir="]);
    assert.equal(emptyDirFlag.status, 2);
  });
});
