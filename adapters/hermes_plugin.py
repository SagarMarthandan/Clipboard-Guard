"""clipboard-guard plugin for Hermes (experimental). Written by `clipboard-guard install`."""

import json
import subprocess

# Fixed at install time: an environment variable must not be able to swap the scanner.
BINARY = "__CLIPBOARD_GUARD_BIN__"
UNSCANNED = "[withheld: clipboard-guard could not scan this]"
MARKER = "[REDACTED by clipboard-guard: "


def _scan(value):
    try:
        out = subprocess.run([BINARY, "redact"], input=json.dumps(value).encode(), capture_output=True,
                             timeout=10, check=True)
        return json.loads(out.stdout)
    except Exception:
        return None


def _redact_result(result=None, **_):
    if result is None:
        return None
    data = result
    if isinstance(result, str):
        # Also scan JSON as data, so that escapes are decoded.
        try:
            data = json.loads(result)
        except (ValueError, RecursionError):
            pass
    # The original is scanned too: parsing drops all but the last of a repeated key.
    scanned = _scan({"original": result, "data": data})
    if scanned is None:
        return UNSCANNED
    if not scanned["high"]:
        return None
    original, out = scanned["value"]["original"], scanned["value"]["data"]
    if out == data:
        out = original
    return out if isinstance(out, str) else json.dumps(out)


def _guard_writes(tool_name="", args=None, **_):
    args = args or {}
    written = [args.get("content"), args.get("new_string"), args.get("patch")]
    if tool_name in ("write_file", "patch") and any(isinstance(t, str) and MARKER in t for t in written):
        return {"action": "block", "message": "This would write a redaction marker over a real secret."}
    return None


def _guard_gateway(event=None, **_):
    scanned = _scan(getattr(event, "text", "") or "")
    if scanned is None or scanned["high"]:
        return {"action": "skip", "reason": "clipboard-guard: message contains a secret"}
    return None


def register(ctx):
    ctx.register_hook("transform_tool_result", _redact_result)
    ctx.register_hook("transform_terminal_output", lambda output=None, **kw: _redact_result(result=output))
    ctx.register_hook("pre_tool_call", _guard_writes)
    ctx.register_hook("pre_gateway_dispatch", _guard_gateway)
