// Builds and publishes the npm packages from release archives: node npm/publish.mjs <version> <dir> [--dry-run]
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const [version, dist, flag] = process.argv.slice(2);
if (!version || !dist) throw new Error("usage: publish.mjs <version> <dir> [--dry-run]");

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "platforms");
const targets = {
  "darwin-arm64": "aarch64-apple-darwin",
  "darwin-x64": "x86_64-apple-darwin",
  "linux-x64": "x86_64-unknown-linux-musl",
  "linux-arm64": "aarch64-unknown-linux-musl",
};
const common = {
  version,
  license: "MIT",
  repository: { type: "git", url: "git+https://github.com/SagarMarthandan/Clipboard-Guard.git" },
};

function publish(dir) {
  // A re-run after a partial failure must not stop at what is already there.
  const { name } = JSON.parse(readFileSync(join(dir, "package.json")));
  try {
    if (execFileSync("npm", ["view", `${name}@${version}`, "version"], { stdio: "pipe" }).toString().trim()) return;
  } catch {
    // Not published yet.
  }
  execFileSync("npm", ["publish", "--access", "public", ...(flag ? [flag] : [])], { cwd: dir, stdio: "inherit" });
}

function write(dir, manifest) {
  writeFileSync(join(dir, "package.json"), JSON.stringify(manifest, null, 2) + "\n");
  copyFileSync(join(here, "..", "LICENSE"), join(dir, "LICENSE"));
  copyFileSync(join(here, "..", "README.md"), join(dir, "README.md"));
}

rmSync(out, { recursive: true, force: true });
for (const [platform, target] of Object.entries(targets)) {
  const dir = join(out, platform);
  mkdirSync(join(dir, "bin"), { recursive: true });
  execFileSync("tar", ["-xzf", resolve(dist, `clipboard-guard-${target}.tar.gz`), "-C", join(dir, "bin")]);
  chmodSync(join(dir, "bin/clipboard-guard"), 0o755);
  const [os, cpu] = platform.split("-");
  write(dir, {
    ...common,
    name: `clipboard-guard-${platform}`,
    description: `clipboard-guard binary for ${platform}`,
    os: [os],
    cpu: [cpu],
    files: ["bin"],
  });
  publish(dir);
}

const main = join(out, "main");
mkdirSync(join(main, "bin"), { recursive: true });
copyFileSync(join(here, "launcher.js"), join(main, "bin/clipboard-guard.js"));
write(main, {
  ...common,
  name: "clipboard-guard",
  description: "Keeps secrets and personal data out of AI coding harnesses",
  bin: { "clipboard-guard": "bin/clipboard-guard.js" },
  files: ["bin"],
  os: ["darwin", "linux"],
  optionalDependencies: Object.fromEntries(Object.keys(targets).map((p) => [`clipboard-guard-${p}`, version])),
});
publish(main);
