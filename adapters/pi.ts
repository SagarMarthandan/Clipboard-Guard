// clipboard-guard extension for pi and omp. Written by `clipboard-guard install`; edits are overwritten.
import { execFile } from "node:child_process";

// Fixed at install time: an environment variable must not be able to swap the scanner.
const BINARY = "__CLIPBOARD_GUARD_BIN__";
const MARKER = /\[REDACTED by clipboard-guard: [A-Za-z][^\]$\n]*\]/;
const UNSCANNED = "[withheld: clipboard-guard could not scan this]";

type Scan = { value: any; high: string[]; medium: string[]; off?: boolean };

function scan(value: unknown): Promise<Scan | undefined> {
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

/** Copy of `value` with every string withheld, for when scanning fails. */
function withhold(value: any): any {
  if (typeof value === "string") return UNSCANNED;
  if (Array.isArray(value)) return value.map(withhold);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, key === "type" || key === "role" ? item : withhold(item)]),
    );
  }
  return value;
}

export default function (pi: any) {
  const notify = (ctx: any, message: string, level: string) => ctx?.ui?.notify?.(message, level);
  // pi reads `action`, omp reads `handled`.
  const stop = { action: "handled", handled: true };

  pi.on("input", async (event: any, ctx: any) => {
    const result = await scan(event.text);
    if (!result) {
      notify(ctx, "Not sent: clipboard-guard could not run", "error");
      return stop;
    }
    if (result.high.length) {
      notify(ctx, `Not sent, message contains: ${result.high.join(", ")}`, "error");
      return stop;
    }
    if (result.medium.length) notify(ctx, `Sent, but the message contains: ${result.medium.join(", ")}`, "warning");
    return { action: "continue" };
  });

  // The last check before each model request. It catches what never passes through a tool,
  // such as @file mentions, `!` commands and older history.
  const cache = new Map<string, string>();
  pi.on("context", async (event: any, ctx: any) => {
    const messages: any[] = event.messages ?? [];
    // Assistant messages carry signed reasoning, which must not be altered.
    const keys = messages.map((m) => (m.role === "assistant" ? undefined : JSON.stringify(m)));
    const fresh = [...new Set(keys.filter((k): k is string => k !== undefined && !cache.has(k)))];
    if (fresh.length) {
      const result = await scan(fresh.map((k) => JSON.parse(k)));
      if (!result) return { messages: messages.map((m, i) => (keys[i] === undefined ? m : withhold(m))) };
      // Nothing is remembered while protection is switched off, so it is checked once it is on again.
      if (!result.off) fresh.forEach((key, i) => cache.set(key, JSON.stringify(result.value[i])));
      if (result.high.length) notify(ctx, `Redacted before sending: ${result.high.join(", ")}`, "warning");
    }
    let changed = false;
    const out = messages.map((message, i) => {
      const key = keys[i];
      const checked = key === undefined ? undefined : cache.get(key);
      if (checked === undefined || checked === key) return message;
      changed = true;
      return JSON.parse(checked);
    });
    return changed ? { messages: out } : undefined;
  });

  // Also redact as results arrive, so secrets stay out of the saved session.
  pi.on("tool_result", async (event: any, ctx: any) => {
    // Calls made by another tool (codemode) don't reach the model; the outer result is scanned.
    if (event.parentToolCallId) return;
    const original = { content: event.content, details: event.details, structuredContent: event.structuredContent };
    const result = await scan(original);
    if (!result) return { content: [{ type: "text", text: UNSCANNED }], details: {}, structuredContent: null, isError: true };
    if (!result.high.length) return;
    notify(ctx, `Redacted from ${event.toolName} result: ${result.high.join(", ")}`, "warning");
    return result.value;
  });

  // The model only sees the marker, so writing it back would destroy the real secret.
  pi.on("tool_call", async (event: any) => {
    const input = event.input ?? {};
    const written =
      event.toolName === "write"
        ? [input.content]
        : event.toolName === "edit"
          ? [input.newText, input.new_string, input.input, ...(input.edits ?? []).map((e: any) => e.newText ?? e.new_string)]
          : [];
    if (written.some((text) => typeof text === "string" && MARKER.test(text))) {
      return {
        block: true,
        reason:
          "Blocked by clipboard-guard: this would write a redaction marker over a real secret. " +
          "Edit only the lines around the secret, or ask the user to make this change.",
      };
    }
  });
}
