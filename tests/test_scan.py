#!/usr/bin/env python3
"""Rule tests. Fake secrets are assembled at runtime so no file holds a token-shaped string."""
import fcntl
import json
import os
import subprocess
import tempfile
import time
import unittest

BINARY = os.path.join(os.path.dirname(__file__), "..", "target", "release", "clipboard-guard")
HOME = tempfile.mkdtemp()
ENV = {**os.environ, "CLIPBOARD_GUARD_HOME": HOME}


def scan(text):
    out = subprocess.run([BINARY, "scan"], input=text.encode(), capture_output=True, check=True, env=ENV)
    return json.loads(out.stdout)


def j(*parts):
    return "".join(parts)


A = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"  # 32 characters
B64 = "eyJ" + A[:12]

# rule: (level, must match, near misses)
CASES = {
    "private-key": ("high", [j("-----BEGIN ", "PRIVATE KEY-----\n", A), j("-----BEGIN RSA ", "PRIVATE KEY-----\nx\n-----END RSA ", "PRIVATE KEY-----")],
                    [j("-----BEGIN ", "PUBLIC KEY-----"), "keep your private key safe"]),
    "jwt": ("high", [j(B64, ".", B64, ".", A)], [j(B64, ".", B64), "eyJ.eyJ.abc"]),
    "apple-token": ("high", [j("a", "0123456789abcdef" * 2, ".0.abc.", A)], ["a1234.0.abc.def"]),
    "apple-user-id": ("high", [j("001234.", "0123456789abcdef" * 2, ".1234")], ["001234.abcdef.1234"]),
    "aws-access-key": ("high", [j("AKIA", "ABCDEFGH12345678"), j("ASIA", "ABCDEFGH12345678")], [j("AKIA", "ABC"), "ASIAN MARKETS"]),
    "github-token": ("high", [j("gh", "p_", A, "abcd"), j("github_", "pat_", A)], [j("gh", "p_short"), "ghp_ prefix"]),
    "gitlab-token": ("high", [j("gl", "pat-", A[:20])], ["glpat-short"]),
    "slack-token": ("high", [j("xo", "xb-1234567890-", A), j("https://hooks.slack", ".com/services/T000AAAA/B000BBBB/", A)], ["xoxo-hugs"]),
    "stripe-key": ("high", [j("sk_", "live_", A), j("wh", "sec_", A)], [j("pk_", "live_", A), "task_test_runner"]),
    "anthropic-key": ("high", [j("sk-", "ant-api03-", A)], ["sk-ant-short"]),
    "openai-key": ("high", [j("sk-", "proj-", A, A), j("sk-", A)], ["sk-this-is-a-long-css-class-name-for-a-skeleton", "task-" + A]),
    "google-key": ("high", [j("AI", "za", A, "abc"), j("ya", "29.", A), j("GOC", "SPX-", A)], ["AIzaShort"]),
    "url-password": ("high", [j("postgres://admin:", "s3cr3tpw", "@db.internal/app"), j("mysql://root:", "secretX9(a)", "@10.0.0.5/db")],
                     ["postgres://user:${DB_PASS}@host/db", "https://example.com:8080/a@b", j("redis://u:", "***", "@h"), j("postgres://u:", "password", "@localhost")]),
    "card-number": ("high", [j("4111 1111 ", "1111 1111"), j("55555555", "55554444"), j("3782-822463-", "10005"), j("4111 1111 ", "1111 1111 2027"), j("4111 1111 ", "1111 1111 12 34")],
                    ["4111 1111 1111 1112", "1700000000000", "0000000000000000", "v4111111111111111", "DE89 3704 0044 0532 0130 01"]),
    "iban": ("high", [j("DE89 3704 0044 ", "0532 0130 00"), j("GB82WEST", "12345698765432")],
             ["DE89 3704 0044 0532 0130 01", "DE89 3704", "XX89370400440532013000"]),
    "assignment": ("medium", [j("password=", "hunter2!"), j('"api_key": "', "abcdefgh", '"'), j("DB_PASSWORD: ", "Tr0ub4dor&3")],
                   ["password=changeme", "token=${TOKEN}", "const token = getToken()", "password: string", "secret = process.env.SECRET",
                    "token: event.token", "password=********", "max_tokens: 4096"]),
    "aws-secret-key": ("high", [j("aws_secret_access_key = ", A, "abcdEFGH")], [j("commit ", A, "abcdEFGH")]),
    "password-hash": ("medium", [j("$2b", "$12$", A, A[:21])], ["$2b$12$short", "$20 and $2"]),
    "email": ("medium", [j("jane.doe", "@", "company.de")], ["git@github.com:a/b.git", "a@example.com", "icon@2x.png", "@Override"]),
    "phone": ("medium", [j("+49 170 ", "1234567"), j("+49170", "1234567"), j("+49 (0)170 ", "1234567"), j("+1 (415) ", "555-0132"), j("0170 ", "1234567"), j("(415) ", "555-0132")],
              ["+1 -1", "2026-12-27", "192.168.178.100", "+12345"]),
    "german-tax-id": ("medium", [j("8609574", "2719"), j("86 095 ", "742 719")], ["86095742718", "12345678901"]),
}


class Rules(unittest.TestCase):
    def test_must_match(self):
        for rule, (level, hits, _) in CASES.items():
            for text in hits:
                with self.subTest(rule=rule, text=text):
                    self.assertIn((rule, level), [(f["rule"], f["level"]) for f in scan(f"before {text}\n")])

    def test_near_misses(self):
        for rule, (_, _, misses) in CASES.items():
            for text in misses:
                with self.subTest(rule=rule, text=text):
                    self.assertNotIn(rule, [f["rule"] for f in scan(text)])

    def test_plain_hashes_and_uuids_are_quiet(self):
        self.assertEqual(scan("d41d8cd98f00b204e9800998ecf8427e\n4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
                              "550e8400-e29b-41d4-a716-446655440000\n"), [])

    def test_offsets_are_characters_and_value_is_never_output(self):
        key = j("AKIA", "ABCDEFGH12345678")
        out = scan("😀 " + key)
        self.assertEqual([(f["start"], f["end"]) for f in out], [(2, 22)])
        self.assertNotIn(key, json.dumps(out))

    def test_overlaps_merge(self):
        found = scan(j("token=", "gh", "p_", A, "abcd"))
        self.assertEqual([(f["rule"], f["level"]) for f in found], [("github-token", "high")])

    def test_redact_nested_json(self):
        key = j("AKIA", "ABCDEFGH12345678")
        image = "iVBORw0KGgo" + "AKIA" * 80
        value = {"a": [f"😀 {key}!", {"type": "image", "data": image}], "n": 1, "ok": True}
        out = subprocess.run([BINARY, "redact"], input=json.dumps(value).encode(), capture_output=True, check=True, env=ENV)
        out = json.loads(out.stdout)
        self.assertEqual(out["value"], {"a": ["😀 [REDACTED by clipboard-guard: AWS access key]!",
                                             {"type": "image", "data": image}], "n": 1, "ok": True})
        self.assertEqual(out["high"], ["AWS access key"])

    def test_one_megabyte_is_fast(self):
        lines = ["let value = compute(input, 42) // see https://host/path at 12:30 +1 sk- ASIA @ 01 (x)",
                 "2026-12-27T10:11:12Z INFO request id=4821 took 13ms user=anon status=200"]
        text = ("\n".join(lines) + "\n") * (1_048_576 // 170 + 1)
        text = text[:1_048_576]
        best = min(self.timed(text) for _ in range(3))
        print(f"\n1 MB scan: {best * 1000:.0f} ms")
        self.assertLess(best, 1.0)

    def test_hostile_input_stays_fast(self):
        # A scan that outlasts the hook timeout would let the text through.
        units = ["eyJ", "eyJaaaaaaaa.eyJ", "1", "1 ", "+1", "+1(1)", "a.", "a@a.", "a://:", "token=",
                 "-----BEGIN ", "xoxb-", "sk-", "r0123456789abcdef0123.", " ", "curl ", "curl -u a:", "--password ",
                 "Cookie: sid=", "sid=Zq8Lm2Np5Rs7Tv9Wx3Yb ", "--token \""]
        for unit in units:
            for prefix in ("", "+1", "password:", "eyJ"):
                text = prefix + unit * (200_000 // len(unit)) + "a"
                with self.subTest(unit=unit, prefix=prefix):
                    self.assertLess(self.timed(text), 5.0)

    def test_failed_tool_call_warns(self):
        key = j("AKIA", "ABCDEFGH12345678")
        reply = hook("PostToolUseFailure", error="Exit code 1\n" + key)
        self.assertIn("AWS access key", reply["systemMessage"])
        self.assertNotIn(key, json.dumps(reply))
        self.assertIsNone(hook("PostToolUseFailure", error="Exit code 1"))

    def timed(self, text):
        start = time.perf_counter()
        scan(text)
        return time.perf_counter() - start


def hook(event, dialect="claude", **fields):
    out = subprocess.run([BINARY, "hook", dialect], input=json.dumps({"hook_event_name": event, **fields}).encode(),
                         capture_output=True, check=True, env=ENV)
    return json.loads(out.stdout) if out.stdout else None


class Hooks(unittest.TestCase):
    key = j("AKIA", "ABCDEFGH12345678")

    def test_prompt(self):
        self.assertIsNone(hook("UserPromptSubmit", prompt="hello"))
        blocked = hook("UserPromptSubmit", prompt=self.key)
        self.assertEqual(blocked["decision"], "block")
        self.assertNotIn(self.key, json.dumps(blocked))
        warned = hook("UserPromptSubmit", prompt=j("jane.doe", "@", "company.de"))
        self.assertNotIn("decision", warned)

    def test_tool_output_keeps_its_shape(self):
        response = {"stdout": "k=" + self.key, "stderr": "", "interrupted": False, "isImage": False}
        out = hook("PostToolUse", tool_name="Bash", tool_response=response)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(out, {**response, "stdout": "k=[REDACTED by clipboard-guard: AWS access key]"})
        self.assertIs(out["interrupted"], False)
        self.assertIsNone(hook("PostToolUse", tool_response={"stdout": "clean"}))

    def test_codex_replaces_output_with_a_block_message(self):
        for dialect in ("codex", "deepseek"):
            reply = hook("PostToolUse", dialect, tool_response={"output": "k=" + self.key})
            self.assertEqual(reply["decision"], "block")
            self.assertIn("[REDACTED by clipboard-guard: AWS access key]", reply["reason"])
            self.assertNotIn(self.key, json.dumps(reply))

    def test_patch_cannot_add_a_marker(self):
        marker = "[REDACTED by clipboard-guard: AWS access key]"
        for line, denied in (("+key=" + marker, True), (" key=" + marker, False)):
            patch = f"*** Begin Patch\n*** Update File: a\n{line}\n*** End Patch"
            self.assertEqual(hook("PreToolUse", "codex", tool_input={"command": patch}) is not None, denied)

    def test_markers_are_not_written_back(self):
        text = "[REDACTED by clipboard-guard: AWS access key]"
        for tool_input in ({"content": text}, {"new_string": text}, {"edits": [{"new_string": text}]}):
            reply = hook("PreToolUse", tool_input=tool_input)
            self.assertEqual(reply["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIsNone(hook("PreToolUse", tool_input={"content": "fine"}))


class Bypasses(unittest.TestCase):
    """Ways a secret got past an earlier version."""

    key = j("AKIA", "ABCDEFGH12345678")
    github = j("gh", "p_", A, "abcd")

    def test_after_escapes_and_colour_codes(self):
        for prefix in ("line\\n", "a\\t", "x\\u000a", "q%3D", "\x1b[32m", "\\u001b[1;31m", "\\x1b[0m"):
            for secret in (self.key, self.github, j("4111", "1111" * 3)):
                with self.subTest(prefix=prefix, secret=secret[:4]):
                    self.assertTrue(scan(prefix + secret))

    def test_still_not_inside_a_word(self):
        for text in ("x" + self.key, "my" + self.github, "task-" + A, "]m" + "x" + self.key):
            self.assertEqual(scan(text), [], text)

    def test_neighbouring_cards_and_ibans(self):
        card, other = j("4111 1111 ", "1111 1111"), j("5555 5555 ", "5555 4444")
        self.assertEqual(len(scan(f"{card} {other}")), 2)
        iban = j("DE89 3704 0044 ", "0532 0130 00")
        self.assertEqual(len(scan(f"{iban} {iban}")), 2)

    def test_after_non_latin_letters(self):
        iban = j("DE89370400440532", "013000")
        for secret in (self.key, self.github, iban, j("4111", "1111" * 3)):
            for text in ("密钥是" + secret, "é" + secret, secret + "です"):
                with self.subTest(text=text[:3]):
                    self.assertTrue(scan(text))

    def test_lists_are_not_mistaken_for_images(self):
        for item in (j("4111", "1111" * 3), self.key, j("DE89370400440532", "013000")):
            for newline in ("\n", "\r\n"):
                listing = newline.join([item] * 20)
                out = hook("PostToolUse", tool_response={"stdout": listing})
                self.assertNotIn(item, json.dumps(out))

    def test_long_and_split_card_layouts(self):
        for text in (j("622202 ", "1234567890128"), j("41111111 ", "11111111"), j("411111 ", "1111111111")):
            with self.subTest(text=text[:6]):
                self.assertIn("card-number", [f["rule"] for f in scan(text)])

    def test_coordinate_lists_are_not_cards(self):
        for text in ("41 11 11 11 11 11 11 11", "4111 11111111 1111", j("4111 1111-", "1111 1111")):
            self.assertEqual(scan(text), [], text)

    def test_cards_in_context(self):
        card = j("4111", "1111" * 3)
        for text in ("7 " + card, "No." + card, card + "-123"):
            with self.subTest(text=text[:4]):
                self.assertTrue(scan(text))

    def test_url_passwords_starting_with_symbols(self):
        for password in ("%40dm1nPass", "$ecretPa55", "{x9!kQz2", "<notclosed9", "*star99x", "%(Kd93xks", "$84629175"):
            with self.subTest(password=password[:2]):
                self.assertTrue(scan(j("postgres://u:", password, "@host/db")))

    def test_secret_in_a_data_url_header(self):
        for header in ("image/" + self.key, "image/png;name=" + self.github):
            value = "data:" + header + ";base64," + "A" * 300
            out = hook("PostToolUse", tool_response={"stdout": value})
            self.assertNotIn(header.split("/")[-1][-20:], json.dumps(out))

    def test_secret_named_by_its_json_key(self):
        secret = j(A, "abcdEFGH")
        value = {"AccessKeyId": self.key, "SecretAccessKey": secret}
        out = hook("PostToolUse", tool_response=value)
        self.assertNotIn(secret, json.dumps(out))
        self.assertNotIn(self.key, json.dumps(out))

    def test_url_templates_stay_quiet(self):
        for password in ("$password", "$DB_PASS2", "%(password)s", "${DB_PASS}"):
            with self.subTest(password=password):
                self.assertEqual(scan(j("postgres://user:", password, "@host/db")), [])

    def test_keys_numbers_and_fake_image_blocks(self):
        for value in ({self.key: 1}, {"type": "image", "text": self.key}, {"data": self.key},
                      {"n": int(j("4111", "1111" * 3))}):
            out = subprocess.run([BINARY, "redact"], input=json.dumps(value).encode(), capture_output=True, check=True, env=ENV)
            self.assertNotIn(j("ABCDEFGH", "12345678"), json.dumps(json.loads(out.stdout)["value"]))
            self.assertTrue(json.loads(out.stdout)["high"], value)

    def test_hostile_hook_input_is_not_passed_on(self):
        head = '{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":'
        surrogate = head + '{"stdout":"' + self.key + ' \\ud83d"}}'
        nested = head + "[" * 500 + '"' + self.key + '"' + "]" * 500 + "}"
        for payload in (surrogate, nested):
            out = subprocess.run([BINARY, "hook", "claude"], input=payload.encode(), capture_output=True, env=ENV)
            self.assertEqual(out.returncode, 0)
            self.assertIn("REDACTED by clipboard-guard", out.stdout.decode())
            self.assertNotIn(self.key, out.stdout.decode())
        for dialect, field in (("claude", "continue"), ("codex", "decision")):
            out = subprocess.run([BINARY, "hook", dialect], input=(head + "[" * 100_000).encode(), capture_output=True, env=ENV)
            self.assertIn(field, json.loads(out.stdout))

    def test_prompt_of_unknown_shape_is_blocked(self):
        self.assertEqual(hook("UserPromptSubmit")["decision"], "block")


class HermesPlugin(unittest.TestCase):
    """Drives the experimental Hermes plugin with a fake host."""

    def load(self, binary):
        with open(os.path.join(os.path.dirname(__file__), "..", "adapters", "hermes_plugin.py")) as file:
            source = file.read()
        scope = {}
        exec(compile(source.replace("__CLIPBOARD_GUARD_BIN__", binary), "plugin", "exec"), scope)
        hooks = {}
        scope["register"](type("Ctx", (), {"register_hook": lambda _, name, fn: hooks.update({name: fn})})())
        return hooks

    def test_hooks(self):
        os.environ["CLIPBOARD_GUARD_HOME"] = HOME
        key = j("AKIA", "ABCDEFGH12345678")
        on = self.load(os.path.abspath(BINARY))
        self.assertNotIn(key, on["transform_tool_result"](result=json.dumps({"out": key})))
        self.assertIsNone(on["transform_tool_result"](result="clean"))
        self.assertNotIn(key, on["transform_terminal_output"](output=key))
        marker = "[REDACTED by clipboard-guard: AWS access key]"
        self.assertEqual(on["pre_tool_call"](tool_name="write_file", args={"content": marker})["action"], "block")
        aws = json.dumps({"AccessKeyId": key, "SecretAccessKey": A + "abcdEFGH"})
        redacted = on["transform_tool_result"](result=aws)
        self.assertNotIn(key, redacted)
        self.assertNotIn(A, redacted)
        escaped = '"\\u0041' + key[1:] + '"'
        self.assertNotIn(key[1:], on["transform_tool_result"](result=escaped))
        repeated = '{"a": "%s", "a": "x"}' % key
        self.assertNotIn(key, on["transform_tool_result"](result=repeated))
        self.assertNotIn(key, on["transform_tool_result"](result="[" * 100_000 + key))
        self.assertIn("withheld", self.load("/nonexistent")["transform_tool_result"](result=key))


class Structured(unittest.TestCase):
    """Secrets that are only recognisable from the JSON around them."""

    def test_lists_keep_their_name(self):
        key = j("Zq8Lm2Np5Rs7", "Tv9Wx3Yb")
        value = {"set-cookie": [j("sid=", key, "; Path=/")], "args": ["--api-key", key, "--name", key[:8]]}
        out = subprocess.run([BINARY, "redact"], input=json.dumps(value).encode(), capture_output=True, check=True, env=ENV)
        self.assertNotIn(key, out.stdout.decode())
        self.assertIn("--api-key", out.stdout.decode())

    def test_nothing_of_a_whole_value_is_left(self):
        password = j("Zq8Lm2Np5Rs7Tv9W", ";x3Yb |Qq")
        value = {"password": password, "args": ["--password", password]}
        out = subprocess.run([BINARY, "redact"], input=json.dumps(value).encode(), capture_output=True, check=True, env=ENV)
        self.assertNotIn("x3Yb", out.stdout.decode())


class Switch(unittest.TestCase):
    """The "Protect AI Tools" switch, which only the menu writes."""

    def hook(self, event, home):
        env = {**os.environ, "CLIPBOARD_GUARD_HOME": home}
        out = subprocess.run([BINARY, "hook", "claude"], input=json.dumps(event).encode(), capture_output=True, check=True, env=env)
        return out.stdout

    def test_off_and_on(self):
        key = j("AKIA", "ABCDEFGH12345678")
        prompt = {"hook_event_name": "UserPromptSubmit", "prompt": key}
        result = {"hook_event_name": "PostToolUse", "tool_response": {"stdout": key}}
        write = {"hook_event_name": "PreToolUse", "tool_input": {"content": "[REDACTED by clipboard-guard: AWS access key]"}}
        with tempfile.TemporaryDirectory() as home, open(os.path.join(home, "watcher.lock"), "w") as lock:
            # Without a running icon, "off" counts for nothing.
            with open(os.path.join(home, "protection.json"), "w") as file:
                json.dump({"on": False}, file)
            self.assertTrue(self.hook(prompt, home))
            fcntl.flock(lock, fcntl.LOCK_EX)  # what a running icon holds
            for on in (True, False, True):
                with open(os.path.join(home, "protection.json"), "w") as file:
                    json.dump({"on": on}, file)
                self.assertEqual(bool(self.hook(prompt, home)), on)
                self.assertEqual(bool(self.hook(result, home)), on)
                self.assertTrue(self.hook(write, home), "a marker never overwrites a secret")
                # Older adapters call `redact` without `--switch` and must keep redacting.
                env = {**os.environ, "CLIPBOARD_GUARD_HOME": home}
                old = subprocess.run([BINARY, "redact"], input=json.dumps(key).encode(), capture_output=True, check=True, env=env)
                self.assertTrue(json.loads(old.stdout)["high"])


if __name__ == "__main__":
    unittest.main()
