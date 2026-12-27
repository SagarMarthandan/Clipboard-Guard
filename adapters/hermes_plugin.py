"""clipboard-guard plugin for Hermes (experimental). Written by `clipboard-guard install`."""

import json
import subprocess

# Fixed at install time: an environment variable must not be able to swap the scanner.
BINARY = "__CLIPBOARD_GUARD_BIN__"
UNSCANNED = "[withheld: clipboard-guard could not scan this]"
MARKER = "[REDACTED by clipboard-guard: "


def _scan(value):
    try:
        out = subprocess.run([BINARY, "redact", "--switch"], input=json.dumps(value).encode(), capture_output=True,
                             timeout=10, check=True)
        return json.loads(out.stdout)
    except Exception:
        return None


def _parse(text):
    """The object, list or string that a JSON text holds, or None."""
    if not isinstance(text, str):
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, (dict, list, str)) else None


def _redact_result(result=None, **_):
    if result is None:
        return None
    # First as it is: parsing drops all but the last of a repeated key.
    first = _scan(result)
    if first is None:
        return UNSCANNED
    out, found = first["value"], bool(first["high"])
    # Then JSON as data, so that escapes are decoded.
    data = _parse(out)
    if data is not None:
        second = _scan(data)
        if second is None:
            return UNSCANNED
        if second["high"] or found:
            out, found = json.dumps(second["value"]), True
    elif found and _parse(result) is not None:
        return UNSCANNED
    if not found:
        return None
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
