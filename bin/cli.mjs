#!/usr/bin/env node
import { auditMobileRepository, TOOL_NAME, TOOL_VERSION } from "../src/audit.mjs";

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.log(`mobile-handover-audit (v${TOOL_VERSION}) — Read-only handover readiness audit for Flutter, React Native, and Expo repos

Usage:
  mobile-handover-audit [--dir <path>] [--json] [--strict] [--version] [-h | --help]

Options:
  --dir <path>   Repository directory to inspect (defaults to current working directory)
  --json         Print structured JSON report
  --strict       Exit with code 1 on warnings or unknown results in addition to failures
  -v, --version  Print version
  -h, --help     Show help

Exit codes:
  0  Audit completed with zero failures (and zero warn/unknown when --strict is set)
  1  Audit reported one or more failures (or warn/unknown under --strict)
  2  Invalid CLI usage or inaccessible target directory

Notice:
  Handover-readiness aid only; not a comprehensive security audit or native build verification.

Reference: https://www.divweavers.com/insights/how-to-prepare-a-mobile-codebase-for-a-developer-or-agency-handover`);
  process.exit(0);
}

if (args.includes("--version") || args.includes("-v")) {
  console.log(`${TOOL_NAME} ${TOOL_VERSION}`);
  process.exit(0);
}

let targetDir = process.cwd();
let asJson = false;
let strict = false;

for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === "--json") {
    asJson = true;
  } else if (arg === "--strict") {
    strict = true;
  } else if (arg === "--dir") {
    const next = args[i + 1];
    if (!next || next.startsWith("-")) {
      console.error("Error: --dir requires a directory path argument.");
      process.exit(2);
    }
    targetDir = next;
    i += 1;
  } else if (arg.startsWith("--dir=")) {
    const val = arg.slice("--dir=".length);
    if (!val) {
      console.error("Error: --dir= requires a non-empty directory path.");
      process.exit(2);
    }
    targetDir = val;
  } else {
    console.error(`Error: Unknown option "${arg}". Run with --help for usage.`);
    process.exit(2);
  }
}

let report;
try {
  report = auditMobileRepository(targetDir);
} catch (error) {
  console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(2);
}

if (asJson) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`\nMobile Handover Audit (v${report.version}) — ${report.targetDir}`);
  console.log(`Notice: ${report.disclaimer}`);
  console.log(`Detected Stack(s): ${report.detectedStacks.join(", ") || "none"}`);
  if (report.monorepoApps.length > 0) {
    console.log(
      `Monorepo Mobile Packages: ${report.monorepoApps.map((a) => `${a.path} (${a.stacks.join("+")})`).join(", ")}`,
    );
  }
  console.log(
    `Summary: ${report.summary.pass} pass, ${report.summary.warn} warn, ${report.summary.fail} fail, ${report.summary.unknown} unknown\n`,
  );
  for (const item of report.checks) {
    const badge = item.status.toUpperCase().padEnd(7);
    console.log(`[${badge}] (${item.category}) ${item.message}`);
    if (item.recommendation) {
      console.log(`          -> ${item.recommendation}`);
    }
  }
}

if (
  report.summary.fail > 0 ||
  (strict && (report.summary.warn > 0 || report.summary.unknown > 0))
) {
  process.exit(1);
}
