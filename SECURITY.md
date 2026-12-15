# Security Policy

## Scope and Design Guarantees

`@divweavers/mobile-handover-audit` is a **handover-readiness aid**, not a comprehensive security audit, secret scanner, or build verification tool.

By design, the CLI:

- Operates strictly **read-only** against the inspected directory.
- **Never** executes project scripts, package managers, Gradle, CocoaPods, Flutter, or Expo commands.
- **Never** transmits inspected repository metadata or file paths over the network.
- **Never** reads `.env` files, keystores (`*.keystore`, `*.jks`, `*.p12`, `*.p8`, `*.mobileprovision`), or credential contents—only filenames are checked.
- Enforces symlink boundary checks so symbolic links pointing outside the audit root are neither traversed nor read.
- Enforces file-size and traversal bounds to avoid unbounded memory or CPU use on large trees.

## Supported Runtime Guidance

While `package.json` declares `engines.node >= 20.0.0` for broad environment compatibility, Node.js 20 reached upstream end-of-life in April 2026. Run this CLI on an actively maintained Node.js LTS runtime (**Node.js 22 or 24+**) to receive upstream runtime security updates.

## Reporting a Vulnerability

If you discover a security issue in this tool (such as path-traversal handling, symlink boundary bypass, or unintended file reads), please report it privately before opening a public issue:

- **Email:** `hello@divweavers.com`
- **Subject:** `[Security] mobile-handover-audit: <short description>`

Include reproduction steps, Node.js version, OS platform, and affected file/line if known. We will acknowledge receipt and coordinate a fix before public disclosure.
