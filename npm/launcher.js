#!/usr/bin/env node
// Runs the native binary for this platform. Harness hooks call that binary directly, not this file.
const { spawnSync } = require("node:child_process");

let binary;
try {
  binary = require.resolve(`clipboard-guard-${process.platform}-${process.arch}/bin/clipboard-guard`);
} catch {
  console.error(`clipboard-guard has no binary for ${process.platform}-${process.arch}`);
  process.exit(1);
}
const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (result.error) console.error(result.error.message);
process.exit(result.status ?? 1);
