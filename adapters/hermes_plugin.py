"""clipboard-guard plugin for Hermes (experimental). Written by `clipboard-guard install`."""

import json
import os
import subprocess

BINARY = os.environ.get("CLIPBOARD_GUARD_BIN", "__CLIPBOARD_GUARD_BIN__")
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
    if not isinstance(result, str):
        return None
    scanned = _scan(result)
    if scanned is None:
        return UNSCANNED
    return scanned["value"] if scanned["high"] else None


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
