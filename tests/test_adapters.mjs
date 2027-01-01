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

// opencode: one file, both plugin APIs.
async function opencode(binary, file) {
  const source = readFileSync(join(root, "adapters/opencode.js"), "utf8").replace("__CLIPBOARD_GUARD_BIN__", binary);
  writeFileSync(join(dir, file), source);
  const plugin = (await import(pathToFileURL(join(dir, file)).href)).default;
  const hooks = {};
  const register = (domain) => ({ hook: async (name, handler) => (hooks[`${domain}.${name}`] = handler) });
  await plugin.setup({ session: register("session"), tool: register("tool") });
  return { v2: hooks, v1: await plugin.server() };
}

const real = await opencode(join(root, "target/release/clipboard-guard"), "ok.mjs");

// opencode 2
const prompt = { prompt: { text: `use ${key}`, files: [] } };
await real.v2["session.prompt"](prompt);
assert.equal(prompt.prompt.text, `use ${marker}`);
const request = { system: [{ type: "text", text: key }], messages: [
  { role: "user", content: [{ type: "text", text: key }] },
  { role: "assistant", content: [{ type: "text", text: key }] },
] };
const answer = request.messages[1];
await real.v2["session.context"](request);
assert.equal(request.messages[0].content[0].text, marker);
assert.equal(request.messages[1], answer, "assistant messages are left alone");
assert.equal(request.system[0].text, marker);
const done = { status: "completed", result: { content: [{ type: "text", text: key }], output: { text: key } } };
await real.v2["tool.execute.after"](done);
assert.ok(!JSON.stringify(done).includes(key));
assert.throws(() => real.v2["tool.execute.before"]({ tool: "write", input: { content: marker } }), /redaction marker/);
assert.throws(() => real.v2["tool.execute.before"]({ tool: "patch", input: { patchText: `+${marker}` } }), /redaction marker/);
real.v2["tool.execute.before"]({ tool: "patch", input: { patchText: ` ${marker}` } });

// opencode 1: its lists and objects are changed in place.
const part = { type: "text", text: `use ${key}` };
const parts = [part];
await real.v1["chat.message"]({}, { parts });
assert.equal(part.text, `use ${marker}`);
const history = { messages: [{ info: { role: "user" }, parts: [{ type: "file", content: key }] }] };
await real.v1["experimental.chat.messages.transform"]({}, history);
assert.equal(history.messages[0].parts[0].content, marker);
const output = { title: "t", output: key, metadata: { output: key } };
await real.v1["tool.execute.after"]({}, output);
assert.deepEqual(output, { title: "t", output: marker, metadata: { output: marker } });
await assert.rejects(real.v1["tool.execute.before"]({ tool: "edit" }, { args: { newString: marker } }), /redaction marker/);

// If the binary cannot run, nothing gets through.
const down = await opencode("/nonexistent", "broken.mjs");
const held2 = { system: [], messages: [{ role: "user", content: [{ type: "text", text: key }] }] };
await down.v2["session.context"](held2);
assert.ok(!JSON.stringify(held2).includes(key));
assert.equal(held2.messages[0].content[0].type, "text", "the request keeps its shape");
const heldPart = { type: "text", text: key };
await down.v1["chat.message"]({}, { parts: [heldPart] });
assert.ok(!heldPart.text.includes(key));
// Tool calls live on assistant messages; the rest of such a message is signed and stays as it is.
const text = { type: "text", text: key };
const old = { info: { role: "assistant" }, parts: [text, { type: "tool", state: { status: "error", input: {}, error: key } }] };
await real.v1["experimental.chat.messages.transform"]({}, { messages: [old] });
assert.equal(old.parts[1].state.error, marker);
assert.equal(text.text, key);
const provider = { system: [], messages: [{ role: "assistant", content: [{ ...text }, { type: "tool-result", result: { type: "text", value: key } }] }] };
await real.v2["session.context"](provider);
assert.equal(provider.messages[0].content[1].result.value, marker);
assert.equal(provider.messages[0].content[0].text, key);

// Errors and URLs keep their text where Object.keys does not look.
class ToolError extends Error {}
const errored = { status: "error", error: new ToolError(`bad ${key}`, { cause: new Error(key) }) };
await real.v2["tool.execute.after"](errored);
assert.ok(errored.error instanceof ToolError);
for (const seen of [errored.error.message, errored.error.stack, errored.error.cause.message]) assert.ok(!seen.includes(key));
const linked = { status: "completed", result: { metadata: { url: new URL(`https://x.test/?k=${key}`) } } };
await real.v2["tool.execute.after"](linked);
assert.ok(!String(linked.result.metadata.url).includes(key));

// Without a scanner, data is withheld whatever its key is called.
const hidden = { status: "completed", result: { metadata: { name: key, id: key, type: key } } };
await down.v2["tool.execute.after"](hidden);
assert.ok(!JSON.stringify(hidden).includes(key));
const odd = { status: "completed", result: { output: { [key]: 1, card: 4111111111111111 }, metadata: { url: new URL("https://x.test") },
  content: [{ type: "text", text: key }] } };
await down.v2["tool.execute.after"](odd);
assert.ok(!/AKIA|4111/.test(JSON.stringify(odd)));
assert.equal(odd.result.content[0].type, "text");
console.log("adapter: opencode checks passed");
