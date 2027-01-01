// clipboard-guard plugin for opencode. Written by `clipboard-guard install`; edits are overwritten.
// One default export serves both plugin APIs: opencode 2 calls setup(), 1.18.29 and later server().
import { execFile } from "node:child_process";

// Fixed at install time: an environment variable must not be able to swap the scanner.
const BINARY = "__CLIPBOARD_GUARD_BIN__";
const MARKER = /\[REDACTED by clipboard-guard: [A-Za-z][^\]$\n]*\]/;
const UNSCANNED = "[withheld: clipboard-guard could not scan this]";
const FILE_TOOLS = ["write", "edit", "multiedit", "patch", "apply_patch"];
// Kept when content is withheld, so that the request still has a valid shape.
const SHAPE = new Set(["type", "role", "id", "sessionID", "messageID", "callID", "name", "mime", "mediaType", "status", "tool"]);
// Below these keys is data rather than shape, and nothing is kept.
const DATA = new Set(["input", "output", "metadata", "value", "args"]);

function scan(value) {
  return new Promise((resolve) => {
    const options = { timeout: 10_000, maxBuffer: 256 * 1024 * 1024 };
    const child = execFile(BINARY, ["redact", "--switch"], options, (error, stdout) => {
      try {
        resolve(error ? undefined : JSON.parse(stdout));
      } catch {
        resolve(undefined);
      }
    });
    child.stdin?.on("error", () => {});
    child.stdin?.end(JSON.stringify(value));
  });
}

const isObject = (value) => value !== null && typeof value === "object" && !ArrayBuffer.isView(value);

/** The keys that hold an object's content. An Error keeps its own message where Object.keys misses it. */
function keysOf(value) {
  const keys = Object.keys(value);
  if (value instanceof Error) keys.push(...["name", "message", "stack", "cause"].filter((k) => !keys.includes(k)));
  return keys.filter((key) => value[key] !== undefined && typeof value[key] !== "function");
}

/** What is sent to the scanner: exactly the content that merge() walks. */
function plain(value) {
  if (ArrayBuffer.isView(value)) return null;
  if (!isObject(value)) return value;
  if (Array.isArray(value)) return value.map(plain);
  const keys = keysOf(value);
  // A URL or a Date has no keys of its own, only a text form.
  if (!keys.length && typeof value.toJSON === "function") return value.toJSON();
  return Object.fromEntries(keys.map((key) => [key, plain(value[key])]));
}

/** `original` with the changed strings of `clean`. Returns `original` itself if nothing changed. */
function merge(original, clean) {
  if (!isObject(original)) {
    const text = typeof original === "string" || typeof original === "number";
    return text && clean !== undefined && clean !== original ? clean : original;
  }
  const array = Array.isArray(original);
  const keys = array ? Object.keys(original) : keysOf(original);
  if (!keys.length && typeof original.toJSON === "function") return clean === original.toJSON() ? original : clean;
  if (!isObject(clean)) return original;
  // A key that holds a secret is renamed by the scanner, so pair keys by position.
  const cleanKeys = Object.keys(clean);
  const renamed = !array && keys.length === cleanKeys.length && keys.some((k) => !Object.hasOwn(clean, k));
  let out = original;
  const copy = () => {
    if (out !== original) return;
    // Descriptors keep the class of the object, and an Error's hidden message and stack.
    out = array
      ? [...original]
      : Object.create(Object.getPrototypeOf(original), Object.getOwnPropertyDescriptors(original));
  };
  keys.forEach((key, i) => {
    const cleanKey = renamed ? cleanKeys[i] : key;
    const next = merge(original[key], clean[cleanKey]);
    if (next === original[key] && cleanKey === key) return;
    copy();
    if (cleanKey !== key) delete out[key];
    Object.defineProperty(out, cleanKey, { value: next, writable: true, enumerable: true, configurable: true });
  });
  return out;
}

/** `value` with every string withheld, for when scanning fails. */
function withhold(value, key, data = false) {
  if (typeof value === "string") return !data && SHAPE.has(key) ? value : UNSCANNED;
  if (typeof value === "number") return data ? 0 : value;
  if (!isObject(value)) return value;
  // Data is emptied: its keys and numbers can be secrets too.
  if (data) return Array.isArray(value) ? [] : {};
  if (Array.isArray(value)) return value.map((item) => withhold(item, key));
  const keys = keysOf(value);
  // A URL or a Date: a copy without its insides would break when saved.
  if (!keys.length && typeof value.toJSON === "function") return UNSCANNED;
  const out = Object.create(Object.getPrototypeOf(value), Object.getOwnPropertyDescriptors(value));
  for (const k of keys) {
    const item = withhold(value[k], k, DATA.has(k));
    Object.defineProperty(out, k, { value: item, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/** A redacted copy of `value`, and the names of what was found. */
async function redact(value) {
  const result = await scan(plain(value));
  if (!result) return { value: withhold(value), high: [], failed: true };
  return { value: merge(value, result.value), high: result.high };
}

/**
 * Redacts a list in place. What the assistant wrote carries signed reasoning, which must not be
 * altered, so of its messages only the tool calls and their results are redacted.
 */
async function redactMessages(messages) {
  if (!Array.isArray(messages)) return;
  const targets = [];
  messages.forEach((message, i) => {
    if ((message.info ?? message).role !== "assistant") return targets.push([messages, i]);
    // opencode 1 keeps a tool call in `state`, opencode 2 returns some results as content parts.
    (message.parts ?? []).forEach((part) => part.type === "tool" && part.state && targets.push([part, "state"]));
    if (!Array.isArray(message.content)) return;
    message.content.forEach((part, n) => part.type === "tool-result" && targets.push([message.content, n]));
  });
  if (!targets.length) return;
  const { value } = await redact(targets.map(([holder, key]) => holder[key]));
  targets.forEach(([holder, key], n) => (holder[key] = value[n]));
}

/**
 * Redacts a new message before it is saved. It is not refused: opencode shows a refusal only as
 * "UnexpectedStatus: 500", while the marker in your own message says what happened.
 */
async function redactPrompt(holder, key) {
  holder[key] = (await redact(holder[key])).value;
}

/** The model only sees the marker, so writing it back would destroy the real secret. */
function guardWrite(tool, input) {
  if (!FILE_TOOLS.includes(tool) || !input) return;
  const written = [input.content, input.newString, ...(input.edits ?? []).map((edit) => edit.newString)];
  // In a patch only added lines count.
  written.push(...String(input.patchText ?? input.patch ?? "").split("\n").filter((line) => line.startsWith("+")));
  if (written.some((text) => typeof text === "string" && MARKER.test(text))) {
    throw new Error(
      "Blocked by clipboard-guard: this would write a redaction marker over a real secret. " +
        "Edit only the lines around the secret, or ask the user to make this change.",
    );
  }
}

/** opencode 2 */
async function setup(ctx) {
  await ctx.session.hook("prompt", (event) => redactPrompt(event, "prompt"));
  // The last check before each model request, whatever it is for.
  for (const kind of ["context", "compaction", "generate", "title"]) {
    await ctx.session.hook(kind, async (event) => {
      await redactMessages(event.messages);
      if (event.system?.length) event.system = (await redact(event.system)).value;
    });
  }
  await ctx.tool.hook("execute.before", (event) => guardWrite(event.tool, event.input));
  // Also redact as results arrive, so secrets stay out of the saved session.
  await ctx.tool.hook("execute.after", async (event) => {
    const key = event.status === "error" ? "error" : "result";
    const original = event[key];
    const { value } = await redact(original);
    if (value !== original) event[key] = value;
  });
}

/** opencode 1 */
async function server() {
  return {
    "chat.message": async (_input, output) => {
      // opencode keeps its own reference to this list, so change the parts themselves.
      const { value } = await redact(output.parts);
      value.forEach((part, i) => Object.assign(output.parts[i], part));
    },
    "experimental.chat.messages.transform": async (_input, output) => {
      await redactMessages(output.messages);
    },
    "experimental.chat.system.transform": async (_input, output) => {
      const { value } = await redact(output.system);
      value.forEach((text, i) => (output.system[i] = text));
    },
    "tool.execute.before": async (input, output) => guardWrite(input.tool, output.args),
    "tool.execute.after": async (_input, output) => {
      const { value } = await redact({ ...output });
      Object.assign(output, value);
    },
  };
}

export default { id: "clipboard-guard", setup, server };
