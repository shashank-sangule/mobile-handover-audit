# `@divweavers/mobile-handover-audit`

Read-only Node.js CLI audit tool for inspecting Flutter, React Native, and Expo repositories for **engineering handover readiness** before transferring ownership between contractors, agencies, and internal teams.

> **Important Scope Notice:** This tool is a **handover-readiness aid**, not a comprehensive security audit, deep secret scanner, or native build verification.
>
> **Companion Guides:** Built by [DivWeavers](https://www.divweavers.com/) alongside [How to Prepare a Mobile Codebase for a Developer or Agency Handover](https://www.divweavers.com/insights/how-to-prepare-a-mobile-codebase-for-a-developer-or-agency-handover), [Mobile App Rescue & Maintenance](https://www.divweavers.com/services/app-rescue), and [Agency Partner Engineering](https://www.divweavers.com/agency-partners).

---

## Why This Exists

Mobile codebase transitions often stall on environment omissions rather than application logic: missing `.env.example` keys, multiple conflicting JS lockfiles, unpinned Flutter or Node SDKs, committed keystore artifacts, or unclear native `ios/` and `android/` workflows.

This utility checks repository structure statically without modifying files, running builds, installing packages, or inspecting secret values.

---

## Requirements & Installation

- **Node.js:** `>= 22.0.0` (zero external runtime dependencies; CI-verified on **Node.js 22 and 24** across Linux, macOS, and Windows).
  - *Why Node.js 22+:* Node.js 20 reached upstream end-of-life in April 2026 (no longer receiving upstream security updates) and lacks cross-shell glob support for `node --test tests/*.test.mjs` in Windows shells.
- **Availability Notice:** This package is **not published to the npm registry**. Do not rely on `npx @divweavers/mobile-handover-audit`; clone the GitHub repository or run it from a local checkout.

Clone or copy the repository locally and run directly with Node.js:

```bash
git clone https://github.com/shashank-sangule/mobile-handover-audit.git
cd mobile-handover-audit
node ./bin/cli.mjs --dir /path/to/your/mobile-repo
```

Or link the binary locally for repeated use across repositories:

```bash
npm link
mobile-handover-audit --dir /path/to/your/mobile-repo
```

You can also import the static analyzer programmatically from `./src/audit.mjs` (or package entry `.`):

```js
import { auditMobileRepository } from "./src/audit.mjs";

const report = auditMobileRepository("/path/to/your/mobile-repo");
console.log(report.summary);
```

### CLI Options

| Flag | Description |
|---|---|
| `--dir <path>` / `--dir=<path>` | Target mobile repository root (defaults to `process.cwd()`) |
| `--json` | Output structured JSON report |
| `--strict` | Exit with code `1` on `warn` or `unknown` findings in addition to `fail` |
| `-v`, `--version` | Print tool name and version |
| `-h`, `--help` | Print CLI usage help |

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Audit completed with zero `fail` findings (and zero `warn`/`unknown` when `--strict` is used) |
| `1` | One or more `fail` findings detected (or `warn`/`unknown` under `--strict`) |
| `2` | Invalid CLI flag or inaccessible/non-directory target path |

---

## Example Output (Synthetic Fixture)

```text
$ node ./bin/cli.mjs --dir ./sample-rn-app

Mobile Handover Audit (v0.2.0) — /path/to/sample-rn-app
Notice: Handover-readiness aid only; not a comprehensive security audit, secret scanner, or native build verification.
Detected Stack(s): react-native-expo
Summary: 6 pass, 2 warn, 1 fail, 0 unknown

[PASS   ] (topology) Detected mobile stack(s): react-native-expo.
[PASS   ] (documentation) README mentions build or setup steps.
[WARN   ] (documentation) README does not reference .env templates or release keystore custody.
          -> Document where secret templates and Android/iOS signing credentials are stored.
[PASS   ] (secrets) Environment variable template file present.
[FAIL   ] (secrets) .gitignore does not explicitly exclude .env files.
          -> Add `.env` and `.env*.local` patterns to .gitignore before adding credentials.
[PASS   ] (toolchain) Single JS lockfile present (pnpm-lock.yaml).
[WARN   ] (toolchain) No .nvmrc, .node-version, or package.json engines.node pin found.
          -> Add .nvmrc or engines.node matching CI and local release environments.
[PASS   ] (native) Expo configuration file (app.json / app.config.*) present.
[PASS   ] (native) Expo dependencies present alongside native android/ios directories (verify whether managed CNG or custom bare diffs apply before running `npx expo prebuild --clean`).
[PASS   ] (secrets) No raw .env or signing keystore filenames found in inspected source tree.
```

---

## Checks & Finding Statuses

Each check reports one of four statuses:

- `pass` — Expected handover artifact or boundary check satisfied.
- `warn` — Recommended handover artifact missing or ambiguous (may be optional depending on project setup).
- `fail` — Missing fundamental requirement (for example, no mobile manifest at target or missing `.gitignore` `.env` exclusion).
- `unknown` — File could not be read safely (permissions, malformed JSON, size cap > 1 MiB, traversal bound hit, or symlink outside root). **Unknown results are never silently collapsed into `pass` or `fail`.**

| Category | Check ID | What It Inspects |
|---|---|---|
| Topology | `stack-detection`, `monorepo-layout`, `package-json-read` | Detects Flutter (`pubspec.yaml`), bare React Native, or Expo workflows and discovers common monorepo packages (`apps/*`, `packages/*`, `mobile/`, `app/`) |
| Documentation | `docs-readme`, `docs-setup`, `docs-env-custody` | Verifies `README.md` presence, setup/build commands, and `.env` / signing custody notes |
| Secret & Signing Hygiene | `env-template`, `gitignore-env`, `sensitive-artifacts` | Checks `.env.example` / `.env.sample` / `.env.template`, `.gitignore` `.env` rules, and local `.env` or `*.keystore` / `*.jks` / `*.p12` / `*.mobileprovision` / `key.properties` / `AuthKey_*.p8` **filenames only** |
| Security Boundaries | `symlink-boundary`, `traversal-bounds` | Flags symlinks resolving outside the audit root, unreadable directories, or traversal cap (`depth > 6` or `> 10,000` entries) |
| Toolchain Pinning | `flutter-lockfile`, `flutter-fvm`, `flutter-dart-sdk`, `js-lockfile`, `node-version-pin` | Checks `pubspec.lock`, `.fvmrc` / `.fvm/fvm_config.json`, `environment.sdk`, single JS lockfile consistency, and `.nvmrc` / `.node-version` / `engines.node` |
| Native Config | `expo-config`, `expo-workflow-clarity`, `android-gradle-wrapper`, `ios-podfile-lock` | Checks Expo config (`app.json`/`app.config.*`), Expo CNG vs. committed `android/`/`ios/` notice, `gradle-wrapper.properties`, and `ios/Podfile.lock` |

---

## Supported Layouts, Limitations & Unsupported Configurations

- **Supported stacks:** Flutter (`pubspec.yaml`), bare React Native (`dependencies["react-native"]`), and Expo (`dependencies.expo`), plus single-level monorepo discovery under `apps/`, `packages/`, `mobile/`, `app/`, and `client/`.
- **Not a build verifier:** Does not invoke `flutter doctor`, `expo-doctor`, Gradle, CocoaPods, or Xcode, and cannot verify native compilation, signing key validity, or store credentials.
- **Not a deep secret scanner:** Never parses `.env` or keystore contents and does not scan git commit history (`git log`) or source-code hardcoded tokens. Filename matches are flagged as `warn` for human verification (`git ls-files`), not proof of a leak.
- **Unsupported / partial layouts:** Deeply nested custom monorepo paths beyond `apps/*` / `packages/*` should be audited directly with `--dir <subpath>`. Native-only Swift/Kotlin projects without Flutter or React Native are outside scope.
- **Traversal and file-size caps:** Skips generated directories (`.git`, `node_modules`, `.dart_tool`, `build`, `Pods`, `.gradle`, `.next`, `.expo`, `dist`, `coverage`, `.turbo`, `.cache`, `vendor`, `DerivedData`, `.cxx`, `intermediates`), caps individual text/JSON reads at `1 MiB`, and caps tree traversal at depth `6` and `10,000` entries.

---

## Security Guarantees & Reporting

- Strictly **read-only** filesystem inspection.
- **Zero network requests** and **zero child-process execution**.
- **Symlink boundary enforcement:** Symlinks resolving outside the audit root are neither read nor traversed and are surfaced under `symlink-boundary`.
- See [SECURITY.md](./SECURITY.md) for vulnerability reporting instructions (`hello@divweavers.com`).

---

## Running Tests

```bash
node --test tests/*.test.mjs
```

All tests run offline against isolated synthetic temporary directories containing no real credentials.

---

## Changelog & License

- See [CHANGELOG.md](./CHANGELOG.md) for version history.
- Licensed under the [MIT License](./LICENSE). Copyright (c) 2026 Shashank Sangule.
