# Changelog

All notable changes to `@divweavers/mobile-handover-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-15

### Added
- Segment-by-segment symlink boundary verification (`inspectPath`) blocking intermediate symlinked directories and leaf symlinks pointing outside the audit root.
- Explicit `unknown` check status and `summary.unknown` count for unreadable files, malformed JSON, oversized configs (`> 1 MiB`), broken/outside symlinks, and bounded traversal caps (`maxDepth: 6`, `maxEntries: 10000`).
- Monorepo discovery under `apps/*`, `packages/*`, `mobile/`, `app/`, and `client/`.
- Expo `app.json` / `app.config.{js,ts}` check (`expo-config`) and CNG vs. committed native directory clarity check (`expo-workflow-clarity`).
- Multi-dot `.env.*` filename detection (such as `.env.production.local`) while excluding `.env.example`, `.env.sample`, `.env.template`, and `.env.schema`.
- Package `exports` entry (`"." -> "./src/audit.mjs"`), `SECURITY.md`, `CHANGELOG.md`, and cross-platform GitHub Actions CI workflow definition (Linux, macOS, Windows on Node.js 22 and 24).

### Changed
- Raised `engines.node` to `>=22.0.0` and dropped Node.js 20 support (Node.js 20 reached upstream EOL in April 2026 and lacks cross-shell glob expansion for `node --test tests/*.test.mjs` in Windows shells).

### Fixed
- Rejected `.gitignore` negation rules (`!.env`) and comment lines (`# .env`) from satisfying `gitignore-env`, while supporting root-anchored `/.env` rules.
- Fixed Windows drive-letter casing in `visitedRealDirs` cycle tracking and guarded `statSync`/`realpathSync` filesystem errors.
- Fixed `isInsideRoot` path-prefix check for directory names starting with `..` inside the root.

## [0.1.0] - 2026-12-14

### Added
- Initial read-only prototype CLI for Flutter, React Native, and Expo handover-readiness checks.
