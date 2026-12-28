#!/usr/bin/env python3
"""Generated secrets and look-alikes, all fake. Usage: corpus.py [path to clipboard-guard]

A secret counts as caught when a high-level finding covers it, because only those are blocked."""
import base64, json, os, random, string, subprocess, sys, tempfile, uuid

BINARY = sys.argv[1] if len(sys.argv) > 1 else "target/release/clipboard-guard"
R = random.Random(2000)
AN = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
pick = lambda n, chars=AN: "".join(R.choice(chars) for _ in range(n))


def mixed(n):
    """Random enough to hold a letter and a digit, as real keys do."""
    while True:
        value = pick(n)
        if any(c.isdigit() for c in value) and any(c.isalpha() for c in value):
            return value


# (kind, secret, text around it)
def positives():
    for _ in range(20):
        aws = "AK" + "IA" + pick(16, string.ascii_uppercase + string.digits)
        gh = "gh" + "p_" + pick(36)
        yield "vendor, already covered", aws, "key " + aws
        yield "vendor, already covered", gh, "GITHUB_TOKEN=" + gh
        for token in [
            "np" + "m_" + pick(36), "h" + "f_" + pick(34), "S" + "G." + pick(22) + "." + pick(43),
            "shp" + "at_" + pick(32, HEX), "do" + "p_v1_" + pick(64, HEX), "gs" + "k_" + pick(52),
            "sk-or-" + "v1-" + pick(64, HEX), "lin_" + "api_" + pick(40), "sb_" + "secret_" + pick(31),
            "dap" + "i" + pick(32, HEX), str(R.randint(10**8, 10**10 - 1)) + ":AA" + pick(33),
        ]:
            yield "vendor, new", token, "use " + token + " here"
        B32 = string.ascii_uppercase + string.digits
        for token in [
            "pp" + "lx-" + pick(48), "tv" + "ly-" + pick(32), "tv" + "ly-dev-" + pick(32), "AB" + "SK" + pick(128),
            "fig" + "d_" + pick(40), "pa" + "t" + pick(14) + "." + pick(64, HEX), "ATA" + "TT3" + pick(186),
            "dck" + "r_pat_" + pick(27), "hv" + "s." + pick(95), pick(14) + ".atlas" + "v1." + pick(67),
            "pu" + "l-" + pick(40, HEX), "pscale_" + "tkn_" + pick(43), "nf" + "p_" + pick(36),
            "AGE-SECRET-" + "KEY-1" + pick(58, B32), "sntr" + "ys_eyJpYXQiO" + pick(80) + "_" + pick(43),
            "NR" + "AK-" + pick(27, B32), "r" + "e_" + pick(8) + "_" + pick(24), "EA" + "AA" + mixed(60),
            "sq0" + "csp-" + pick(43), "bedrock-api-" + "key-YmVkcm9jay5hbWF6b25hd3MuY29t" + pick(200),
            "1//" + "0" + pick(99),
            "xa" + "pp-1-A" + pick(10, B32) + "-" + pick(13, string.digits) + "-" + pick(64, HEX),
        ]:
            yield "vendor, 2.2", token, "use " + token + " here"
        chimp = pick(32, HEX) + "-us" + str(R.randint(1, 21))
        yield "vendor, 2.2", chimp, "mailchimp uses " + chimp
        mailgun = "ke" + "y-" + pick(32, HEX)
        yield "vendor, 2.2", mailgun, "mailgun uses " + mailgun
        for text in [
            "docker login --password {} registry", "tool --token '{}'", "tool --api-key {}",
            "curl -u admin:{} https://host", "curl -s --user deploy:{} https://host",
            "Cookie: theme=dark; session={}", "Set-Cookie: connect.sid={}; HttpOnly",
        ]:
            value = mixed(32)
            yield "no equals sign", value, text.format(value)
        login = base64.b64encode(("bot:" + mixed(24)).encode()).decode()
        yield "no equals sign", login, '{"auths": {"r.io": {"auth": "' + login + '"}}}'
        hook = "discord.com/api/web" + "hooks/" + pick(18, string.digits) + "/" + pick(68)
        yield "vendor, new", hook, "https://" + hook
        azure = pick(86) + "=="
        yield "vendor, new", azure, "AccountName=x;AccountKey=" + azure + ";Endpoint"
        for text in ['password = "{}"', "API_KEY={}", "client_secret: {}", "SECRET_KEY='{}'",
                     '"access_token": "{}"', "private_key={}"]:
            value = mixed(32)
            yield "generic random value", value, text.format(value)
        bearer = mixed(40)
        yield "Authorization header", bearer, "Authorization: Bearer " + bearer
        yield "invisible characters", "\u200b".join([aws[:6], aws[6:]]), "key " + "\u200b".join([aws[:6], aws[6:]])
        wide = "".join(chr(ord(c) + 0xFEE0) for c in gh)
        yield "full-width letters", wide, "token " + wide
        look = gh.replace("p", "\u0440", 1)
        yield "look-alike letter", look, "token " + look
        encoded = base64.b64encode(("GITHUB_TOKEN=" + gh).encode()).decode()
        yield "Base64", encoded, "data: " + encoded


def negatives():
    words = ["get", "User", "Token", "from", "Store", "config", "value", "request", "session", "default"]
    for _ in range(40):
        yield "look-alike prefix", "re_" + "compile_pattern_for_" + pick(8, HEX)
        yield "look-alike prefix", "cache-key-" + pick(32, HEX)
        yield "look-alike prefix", "monkey-" + pick(32, HEX)
        yield "look-alike prefix", "data: " + "EAAA" + "A" * 60
        yield "look-alike prefix", "fig_width = figure_size; pat.match(x); pul-request hvs.client"
        yield "look-alike prefix", "s3://cache/" + pick(32, HEX) + "-us2.tar.gz"
        yield "look-alike prefix", "GET key-" + pick(32, HEX)
        yield "look-alike prefix", "hvs.setHorizontalScrollBarEnabled(false)"
        yield "look-alike prefix", "nfp_donations_by_region_and_quarter_2024_total"
        for text in [
            "mysql -p 3306", "tool --token $SERVICE_TOKEN_V2", 'tool --password "$PW"', "tool --password <password>",
            "tool --token-file ./secrets/token-2026.json", "tool --token ./config/token-2026.json",
            'curl -u "$USER:$PASSWORD" https://host', "curl -u admin:password https://host", "curl -u https://host",
            "Cookie: theme=dark; session=abc", "session=" + mixed(8), "tool --next-token " + mixed(32),
            '{"auth": "' + base64.b64encode(b"username:password").decode() + '"}', '{"auth": ""}',
            "userSessionId=getSessionFromStore2(request)", "sessionid=" + mixed(32),
        ]:
            yield "look-alike command", text
        yield "git hash", "commit " + pick(40, HEX)
        yield "UUID", "request_id: " + str(uuid.UUID(int=R.getrandbits(128)))
        yield "pagination cursor", '"NextToken": "' + mixed(48) + '"'
        yield "pagination cursor", "next_page_token=" + mixed(48)
        yield "UUID as token", "token = " + str(uuid.UUID(int=R.getrandbits(128)))
        name = "".join(R.choice(words) for _ in range(4))
        yield "code", "const token = " + name + "2(request);"
        yield "code", "password: self." + name + "V2,"
        yield "code", 'token = "' + name + '2"'
        yield "path", "secret: /run/secrets/service-" + str(R.randint(1, 99)) + "/key.pem"
        yield "variable", "API_KEY=${SERVICE_API_KEY_V2}"
        yield "placeholder", 'api_key = "your-api-key-' + str(R.randint(1, 9)) + 'xxxxxxxx"'
        yield "Base64 of prose", base64.b64encode(("The meeting is on day " + pick(3, string.digits) + " in room four.").encode()).decode()
        yield "Base64 binary", base64.b64encode(bytes(R.getrandbits(8) for _ in range(200))).decode()
        yield "integrity hash", "integrity sha512-" + base64.b64encode(bytes(R.getrandbits(8) for _ in range(64))).decode()
        yield "prose", "Пароль не нужен, ask the Ｔｅａｍ about token budgets " + str(R.randint(100, 999))


def main():
    home = tempfile.mkdtemp()
    env = {**os.environ, "CLIPBOARD_GUARD_HOME": home}

    def high(text):
        out = subprocess.run([BINARY, "scan"], input=text.encode(), capture_output=True, env=env, check=True)
        return [f for f in json.loads(out.stdout) if f["level"] == "high"]

    caught, total, noisy, clean = {}, {}, {}, {}
    for kind, secret, text in positives():
        start = text.index(secret)
        total[kind] = total.get(kind, 0) + 1
        # Every character of the secret has to be inside a finding.
        covered = set()
        for f in high(text):
            covered.update(range(f["start"], f["end"]))
        caught[kind] = caught.get(kind, 0) + set(range(start, start + len(secret))).issubset(covered)
    for kind, text in negatives():
        clean[kind] = clean.get(kind, 0) + 1
        noisy[kind] = noisy.get(kind, 0) + bool(high(text))
    print("caught (higher is better)")
    for kind, n in total.items():
        print(f"  {kind:26} {caught[kind]}/{n}")
    print("blocked although harmless (lower is better)")
    for kind, n in clean.items():
        print(f"  {kind:26} {noisy[kind]}/{n}")
    ok = sum(caught.values()) == sum(total.values()) and sum(noisy.values()) == 0
    print(f"total: caught {sum(caught.values())}/{sum(total.values())}, false blocks {sum(noisy.values())}/{sum(clean.values())}")
    sys.exit(0 if ok else 1)


main()
