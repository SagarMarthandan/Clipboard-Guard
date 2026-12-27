// Drives pi's paste-guard extension with a fake pi. Run after ./install.sh.
import assert from "node:assert";
import { homedir } from "node:os";

const extension = await import(`${homedir()}/.pi/agent/extensions/paste-guard.ts`);
const handlers = {};
extension.default({ on: (name, handler) => (handlers[name] = handler) });

const notes = [];
const ctx = { ui: { notify: (message, level) => notes.push([level, message]) } };
const github = "gh" + "p_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAbcd";
const aws = "AKIA" + "ABCDEFGH12345678";
const email = "jane.doe" + "@" + "company.de";

const input = (text) => handlers.input({ text }, ctx);
assert.equal((await input("hello")).action, "continue");
assert.equal((await input(`use ${github}`)).action, "handled");
assert.equal((await input(`use ${aws}`)).action, "handled");
assert.equal((await input(`mail ${email}`)).action, "continue");
assert.equal(notes.at(-1)[0], "warning");

const result = await handlers.tool_result({
  toolName: "bash",
  content: [{ type: "text", text: `😀 a=${github} b=${aws} c=${email}` }, { type: "image", data: aws }],
  details: { output: github },
}, ctx);
assert.equal(result.content[0].text,
  `😀 a=[REDACTED by paste-guard: GitHub token] b=[REDACTED by paste-guard: AWS access key] c=${email}`);
assert.equal(result.content[1].data, aws);
assert.equal(result.details.output, "[REDACTED by paste-guard: GitHub token]");
assert.equal(await handlers.tool_result({ toolName: "bash", content: [{ type: "text", text: "clean" }] }, ctx), undefined);
assert.equal(await handlers.tool_result({ toolName: "bash", parentToolCallId: "x", content: [aws] }, ctx), undefined);

const write = (content) => handlers.tool_call({ toolName: "write", input: { content } }, ctx);
assert.equal((await write("x [REDACTED by paste-guard: GitHub token]")).block, true);
assert.equal((await write("x [REDACTED by paste-guard: AWS access key]")).block, true);
assert.equal(await write("`[REDACTED by paste-guard: ${name}]`"), undefined);

// Without the binary, the built-in patterns still work.
process.env.CLIPGUARD_BIN = "/nonexistent";
const fallback = await import(`${homedir()}/.pi/agent/extensions/paste-guard.ts?fallback`);
const found = new Set();
assert.equal(await fallback.redactAll(`${aws} ${github}`, found), `[REDACTED by paste-guard: AWS access key] ${github}`);
console.log("paste-guard: all checks passed");
