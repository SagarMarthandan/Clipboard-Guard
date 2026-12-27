// Drives the pi/omp extension with a fake host. Run after `cargo build --release`.
import assert from "node:assert";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "cg-"));
process.env.CLIPBOARD_GUARD_HOME = dir;

async function load(binary, file) {
  const source = readFileSync(join(root, "adapters/pi.ts"), "utf8").replace("__CLIPBOARD_GUARD_BIN__", binary);
  writeFileSync(join(dir, file), source);
  const handlers = {};
  (await import(pathToFileURL(join(dir, file)).href)).default({ on: (name, handler) => (handlers[name] = handler) });
  return handlers;
}

const key = "AKIA" + "ABCDEFGH12345678";
const marker = "[REDACTED by clipboard-guard: AWS access key]";
const ctx = { ui: { notify: () => {} } };
const on = await load(join(root, "target/release/clipboard-guard"), "ok.ts");

assert.deepEqual(await on.input({ text: "hello" }, ctx), { action: "continue" });
assert.equal((await on.input({ text: `use ${key}` }, ctx)).handled, true);

const assistant = { role: "assistant", content: [{ type: "text", text: key }] };
const messages = [{ role: "user", content: `k ${key}` }, assistant, { role: "fileMention", files: [{ content: key }] }];
const out = (await on.context({ messages }, ctx)).messages;
assert.equal(out[0].content, `k ${marker}`);
assert.equal(out[1], assistant);
assert.equal(out[2].files[0].content, marker);
assert.deepEqual((await on.context({ messages }, ctx)).messages, out, "cached result is the same");
assert.equal(await on.context({ messages: [{ role: "user", content: "clean" }] }, ctx), undefined);

const result = await on.tool_result({ toolName: "bash", content: [{ type: "text", text: key }] }, ctx);
assert.equal(result.content[0].text, marker);
assert.equal(await on.tool_result({ toolName: "bash", content: [{ type: "text", text: "clean" }] }, ctx), undefined);
assert.equal((await on.tool_call({ toolName: "write", input: { content: marker } })).block, true);
assert.equal(await on.tool_call({ toolName: "write", input: { content: "fine" } }), undefined);

// If the binary cannot run, nothing gets through.
const broken = await load("/nonexistent", "broken.ts");
assert.equal((await broken.input({ text: "hello" }, ctx)).handled, true);
const held = (await broken.context({ messages: [{ role: "user", content: key }] }, ctx)).messages;
assert.ok(!JSON.stringify(held).includes(key));
assert.equal(held[0].role, "user");
const failed = await broken.tool_result({ toolName: "bash", content: [{ type: "text", text: key }] }, ctx);
assert.ok(!JSON.stringify(failed).includes(key));
console.log("adapter: all checks passed");

// The "Protect AI Tools" switch. Off: everything passes, and nothing seen then is remembered as clean.
const secret = { messages: [{ role: "user", content: `switched ${key}` }] };
writeFileSync(join(dir, "protection.json"), '{"on":false}');
assert.equal((await on.input({ text: `use ${key}` }, ctx)).handled, true, "off counts only while an icon runs");
// What a running icon holds.
const holder = spawn("python3", ["-c", "import fcntl,sys; f=open(sys.argv[1],'w'); fcntl.flock(f,fcntl.LOCK_EX); print('held',flush=True); sys.stdin.read()", join(dir, "watcher.lock")]);
await new Promise((resolve) => holder.stdout.once("data", resolve));
assert.deepEqual(await on.input({ text: `use ${key}` }, ctx), { action: "continue" });
assert.equal(await on.context(secret, ctx), undefined);
assert.equal(await on.tool_result({ toolName: "bash", content: [{ type: "text", text: key }] }, ctx), undefined);
assert.equal((await on.tool_call({ toolName: "write", input: { content: marker } })).block, true, "markers still guarded");
writeFileSync(join(dir, "protection.json"), '{"on":true}');
assert.equal((await on.context(secret, ctx)).messages[0].content, `switched ${marker}`);
holder.stdin.end();
console.log("adapter: protection switch passed");
