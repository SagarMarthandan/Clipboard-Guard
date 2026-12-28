//! Detection rules. The `regex` crate has no backtracking, so a scan is linear in the input.
use crate::state::Allowlist;
use crate::views;
use regex::{Captures, Regex};
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    High,
    Medium,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::High => "high",
            Level::Medium => "medium",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub rule: &'static str,
    pub name: &'static str,
    pub level: Level,
    /// Byte offsets.
    pub start: usize,
    pub end: usize,
}

/// Returns the sensitive length, counted from the start of the captured group, or None to reject.
type Accept = fn(&str, &Captures, usize, usize) -> Option<usize>;

struct Rule {
    id: &'static str,
    name: &'static str,
    level: Level,
    /// The regex only runs if the text contains one of these. Empty means always run.
    anchors: &'static [&'static str],
    regex: Regex,
    /// Which capture group is the sensitive part.
    group: usize,
    accept: Accept,
    /// After a rejection, try again one character further on. Only for bounded patterns.
    retry: bool,
    /// The match must not be the tail of a longer word.
    token: bool,
    /// The pattern finds only the start of an unquoted value.
    query: bool,
}

fn any(_: &str, _: &Captures, start: usize, end: usize) -> Option<usize> {
    Some(end - start)
}

fn rule(id: &'static str, name: &'static str, level: Level, anchors: &'static [&'static str], pattern: &str) -> Rule {
    let regex = Regex::new(pattern).expect("built-in pattern");
    Rule { id, name, level, anchors, regex, group: 0, accept: any, retry: false, token: false, query: false }
}

impl Rule {
    fn new_assignment(id: &'static str, name: &'static str, level: Level, value: &str) -> Rule {
        let mut new = rule(id, name, level, &[], &format!("{NAMES}{value}")).group(2);
        new.query = value == UNQUOTED;
        new
    }
    fn group(mut self, group: usize) -> Rule {
        self.group = group;
        self
    }
    fn accept(mut self, accept: Accept) -> Rule {
        self.accept = accept;
        self
    }
    fn token(mut self) -> Rule {
        self.token = true;
        self
    }
    fn retry(mut self) -> Rule {
        self.retry = true;
        self
    }
}

fn prev(text: &str, at: usize) -> Option<char> {
    text[..at].chars().next_back()
}

fn next(text: &str, at: usize) -> Option<char> {
    text[at..].chars().next()
}

/// ASCII only: Chinese and Japanese are written without spaces around a key.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// True if a token may begin at `at`. A letter that only ends an escape sequence or a
/// terminal colour code does not count, as in "line\nAKIA..." inside JSON text.
fn starts_token(text: &str, at: usize) -> bool {
    let Some(last) = prev(text, at) else { return true };
    if !is_word(last) {
        return true;
    }
    let before = &text.as_bytes()[..at];
    let n = before.len();
    let hex = |from: usize| before[from..].iter().all(u8::is_ascii_hexdigit);
    // \n \t ..., \uXXXX, \xHH and URL encoding such as %3D.
    if (n >= 2 && before[n - 2] == b'\\' && b"ntrfbv".contains(&before[n - 1]))
        || (n >= 6 && &before[n - 6..n - 4] == b"\\u" && hex(n - 4))
        || (n >= 4 && &before[n - 4..n - 2] == b"\\x" && hex(n - 2))
        || (n >= 3 && before[n - 3] == b'%' && hex(n - 2))
    {
        return true;
    }
    // Terminal colour: ESC [ 3 2 m, raw or written out.
    if !before[n - 1].is_ascii_alphabetic() {
        return false;
    }
    let mut i = n - 1;
    while i > 0 && (before[i - 1].is_ascii_digit() || before[i - 1] == b';') {
        i -= 1;
    }
    if i == 0 || before[i - 1] != b'[' {
        return false;
    }
    let head = &before[..i - 1];
    [&b"\x1b"[..], b"\\u001b", b"\\x1b", b"\\033", b"\\e"].iter().any(|escape| head.ends_with(escape))
}

/// True if a valid card number ends at the end of `text`.
fn ends_with_card(text: &str) -> bool {
    let mut from = text.len().saturating_sub(23);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let tail = &text[from..];
    tail.char_indices()
        .filter(|(i, c)| c.is_ascii_digit() && starts_token(text, from + i))
        .any(|(i, _)| tail[i..].chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-') && is_card_number(&tail[i..]))
}

/// True if a number ending at `end` continues, as in "1-2", "1x" or "1.5".
fn number_continues(text: &str, end: usize) -> bool {
    let mut rest = text[end..].chars();
    match rest.next() {
        Some('.') => rest.next().is_some_and(|c| c.is_ascii_digit()),
        Some(c) => is_word(c) || c == '-',
        None => false,
    }
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        use Level::{High, Medium};
        let mut all = vec![
            rule("private-key", "private key", High, &["PRIVATE KEY"],
                r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)"),
            rule("jwt", "JWT / identity token", High, &["eyJ"],
                r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            rule("apple-token", "Apple access or refresh token", High, &[],
                r"[ar][0-9a-f]{20,}\.[0-9]+\.[a-z]+\.[A-Za-z0-9_-]{10,}").token(),
            rule("apple-user-id", "Apple user ID", High, &[], r"[0-9]{6}\.[0-9a-f]{32}\.[0-9]{4}(?-u:\b)").token(),
            rule("aws-access-key", "AWS access key", High, &["AKIA", "ASIA"], r"(?:AKIA|ASIA)[A-Z0-9]{16}(?-u:\b)").token(),
            rule("github-token", "GitHub token", High, &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
                r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})").token(),
            rule("gitlab-token", "GitLab token", High, &["glpat-"], r"glpat-[A-Za-z0-9_-]{20,}").token(),
            rule("slack-token", "Slack token or webhook", High, &["xox", "xapp-", "hooks.slack.com"],
                r"xox[abposr]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]{20,}|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}").token(),
            rule("stripe-key", "Stripe key", High, &["sk_", "rk_", "whsec_"],
                r"(?:(?:sk|rk)_(?:live|test)_|whsec_)[A-Za-z0-9]{16,}").token(),
            rule("anthropic-key", "Anthropic key", High, &["sk-ant-"], r"sk-ant-[A-Za-z0-9_-]{20,}").token(),
            rule("openai-key", "OpenAI key", High, &["sk-"],
                r"sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{30,}|or-v1-[a-f0-9]{64}|[A-Za-z0-9]{32,})").token(),
            rule("google-key", "Google key or token", High, &["AIza", "ya29.", "GOCSPX-"],
                r"AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{30,}|GOCSPX-[A-Za-z0-9_-]{20,}").token(),
            rule("npm-token", "npm token", High, &["npm_"], r"npm_[A-Za-z0-9]{36}").token(),
            rule("pypi-token", "PyPI token", High, &["pypi-"], r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}").token(),
            rule("huggingface-token", "Hugging Face token", High, &["hf_"], r"hf_[A-Za-z0-9]{34,}").token(),
            rule("sendgrid-key", "SendGrid key", High, &["SG."], r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}").token(),
            rule("shopify-token", "Shopify token", High, &["shp"], r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}").token(),
            rule("digitalocean-token", "DigitalOcean token", High, &["_v1_"], r"do[opr]_v1_[a-f0-9]{64}").token(),
            rule("groq-key", "Groq key", High, &["gsk_"], r"gsk_[A-Za-z0-9]{40,}").token(),
            rule("linear-key", "Linear key", High, &["lin_api_"], r"lin_api_[A-Za-z0-9]{40}").token(),
            rule("supabase-key", "Supabase secret key", High, &["sb_secret_"], r"sb_secret_[A-Za-z0-9_-]{20,}").token(),
            rule("databricks-token", "Databricks token", High, &["dapi"], r"dapi[a-f0-9]{32}(?-u:\b)").token(),
            rule("replicate-token", "Replicate token", High, &["r8_"], r"r8_[A-Za-z0-9]{37}").token(),
            rule("xai-key", "xAI key", High, &["xai-"], r"xai-[A-Za-z0-9]{70,}").token(),
            rule("notion-token", "Notion token", High, &["ntn_"], r"ntn_[A-Za-z0-9]{40,}").token(),
            rule("grafana-token", "Grafana token", High, &["glsa_"], r"glsa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}").token(),
            rule("postman-key", "Postman key", High, &["PMAK-"], r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}").token(),
            rule("twilio-key", "Twilio key", High, &["SK"], r"SK[a-f0-9]{32}(?-u:\b)").token(),
            rule("telegram-token", "Telegram bot token", High, &[":AA"], r"[0-9]{8,10}:AA[A-Za-z0-9_-]{33}")
                .accept(|text, _, start, end| (!prev(text, start).is_some_and(|c| c.is_ascii_digit())).then_some(end - start)),
            rule("discord-webhook", "Discord webhook", High, &["/api/webhooks/"],
                r"discord(?:app)?\.com/api/webhooks/[0-9]{16,20}/[A-Za-z0-9_-]{60,}"),
            rule("azure-key", "Azure access key", High, &["AccountKey=", "SharedAccessKey="],
                r"(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{43,86}={1,2})")
                .group(1),
            rule("authorization-header", "Authorization header", High, &[],
                r#"(?i)authorization["']?[ \t]*[:=][ \t]*["']?(?:bearer|basic|token|apikey)[ \t]+([A-Za-z0-9._~+/=-]{16,})"#)
                .group(1)
                .accept(|_, m, start, end| is_random(&m[1]).then_some(end - start)),
            // Shapes checked against gitleaks and TruffleHog, except Tavily and Google refresh tokens.
            rule("perplexity-key", "Perplexity key", High, &["pplx-"], r"pplx-[A-Za-z0-9]{40,}").token(),
            rule("tavily-key", "Tavily key", High, &["tvly-"], r"tvly-(?:(?:dev|prod)-)?[A-Za-z0-9_-]{24,}").token(),
            rule("bedrock-key", "AWS Bedrock key", High, &["ABSK"], r"ABSK[A-Za-z0-9+/]{100,}={0,2}").token(),
            rule("figma-token", "Figma token", High, &["fig"], r"fig(?:d|p|[uo][rh]?)_[A-Za-z0-9_-]{40,}").token(),
            rule("airtable-token", "Airtable token", High, &["pat"], r"pat[A-Za-z0-9]{14}\.[a-f0-9]{64}(?-u:\b)").token(),
            rule("atlassian-token", "Atlassian token", High, &["ATATT3", "ATCTT3"], r"AT[AC]TT3[A-Za-z0-9+/=_-]{40,}").token(),
            rule("docker-token", "Docker token", High, &["dckr_"], r"dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,}").token(),
            rule("vault-token", "Vault token", High, &["hvs.", "hvb."], r"hv[sb]\.([A-Za-z0-9_-]{24,})")
                .token()
                .accept(|_, m, start, end| is_random(&m[1]).then_some(end - start)),
            rule("terraform-token", "Terraform token", High, &[".atlasv1."], r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9=_-]{60,}").token(),
            rule("pulumi-token", "Pulumi token", High, &["pul-"], r"pul-[a-f0-9]{40}(?-u:\b)").token(),
            rule("planetscale-token", "PlanetScale token", High, &["pscale_"], r"pscale_(?:tkn|pw|oauth)_[A-Za-z0-9=_.-]{32,}").token(),
            rule("netlify-token", "Netlify token", High, &["nfp_"], r"nfp_([A-Za-z0-9_]{36,})")
                .token()
                .accept(|_, m, start, end| is_random(&m[1]).then_some(end - start)),
            rule("age-key", "age secret key", High, &["AGE-SECRET-KEY-1"], r"AGE-SECRET-KEY-1[A-Z0-9]{58}").token(),
            rule("sentry-token", "Sentry token", High, &["sntry"],
                r"sntrys_eyJ[A-Za-z0-9+/=_]{40,}|sntryu_[a-f0-9]{64}(?-u:\b)").token(),
            rule("newrelic-key", "New Relic key", High, &["NRAK-"], r"NRAK-[A-Za-z0-9]{27}(?-u:\b)").token(),
            rule("resend-key", "Resend key", High, &["re_"], r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}(?-u:\b)").token(),
            rule("bedrock-short-key", "AWS Bedrock key", High, &["bedrock-api-key-"],
                r"bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/=]*").token(),
            rule("square-secret", "Square secret", High, &["sq0csp-"], r"sq0csp-[A-Za-z0-9_-]{43}").token(),
            // "EAAA" also turns up inside encoded data, so the rest has to look random.
            rule("square-token", "Square token", High, &["EAAA", "sq0atp-"], r"(?:EAAA|sq0atp-)([A-Za-z0-9_-]{22,})")
                .token()
                .accept(|_, m, start, end| {
                    let exact = !m[0].starts_with("EAAA") || m[1].len() == 60;
                    (exact && is_random(&m[1])).then_some(end - start)
                }),
            // "key-<hash>" is also how caches name things, so Mailgun has to be mentioned nearby.
            rule("mailgun-key", "Mailgun key", High, &["key-"], r"key-[a-f0-9]{32}(?-u:\b)")
                .token()
                .accept(|text, _, start, end| mentions(text, start, "mailgun").then_some(end - start)),
            rule("mailchimp-key", "Mailchimp key", High, &["-us"], r"[a-f0-9]{32}-us[0-9]{1,2}(?-u:\b)")
                .token()
                .accept(|text, _, start, end| mentions(text, start, "mailchimp").then_some(end - start)),
            rule("google-refresh-token", "Google refresh token", High, &["1//0"], r"1//0[A-Za-z0-9_-]{40,}").token(),
            // Secrets given without "=" or ":". They have to look random, so that "$TOKEN" and
            // "<password>" pass.
            rule("docker-auth", "registry login", High, &["auth"],
                r#"(?:"_?auth"[ \t\r\n]*:[ \t\r\n]*"|\A_?auth=|_auth[ \t]*=[ \t]*["']?)([A-Za-z0-9+/]{16,}={0,2})"#)
                .group(1)
                .accept(|_, m, start, end| is_login(&m[1]).then_some(end - start)),
            rule("session-cookie", "session cookie", High, &[],
                r#"(?i)(?:sess(?:ion)?(?:[_-]?(?:id|token))?|sid|auth|jwt)="?([A-Za-z0-9%._~+/=-]{16,})"#)
                .group(1)
                .accept(|text, m, start, end| {
                    if !is_random(&text[start..end]) {
                        return None;
                    }
                    // In a Cookie header on the same line, or given to curl as a cookie.
                    let before = before(text, m.get(0)?.start(), 8192).to_ascii_lowercase();
                    let line = before.rsplit('\n').next().unwrap_or_default();
                    let header = ["cookie:", "cookie\":", "cookie':", "--cookie"].iter().any(|h| line.contains(h))
                        || line.starts_with("cookie=") || line.starts_with("set-cookie=")
                        || (before.contains("curl")
                            // -b, also combined as in -sb.
                            && line.split(' ').any(|w| w.len() < 8 && w.starts_with('-') && !w.starts_with("--") && w.ends_with('b')));
                    header.then_some(end - start)
                }),
            rule("url-password", "URL with a password", High, &["://"],
                r#"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@'"]*:([^/\s'"?#]+|[^/\s'"@]+)@"#)
                .group(1)
                .accept(|_, m, start, end| {
                    let port = m[1].split_once(['?', '#']).is_some_and(|(before, _)| before.bytes().all(|b| b.is_ascii_digit()));
                    (!port && !is_url_placeholder(&m[1])).then_some(end - start)
                }),
            rule("card-number", "card number", High, &[], r"[0-9](?:[ -]?[0-9]){12,18}")
                .accept(|text, _, start, end| {
                    let mut before = text[..start].chars().rev();
                    let glued = match before.next() {
                        Some('.') => before.next().is_some_and(|c| c.is_ascii_digit()),
                        // Four or more digits before it, or digits ending a code such as "DE89",
                        // mean we are inside a longer grouped number.
                        Some(' ' | '-') => {
                            let mut before = before.peekable();
                            let mut digits = 0;
                            while before.next_if(char::is_ascii_digit).is_some() {
                                digits += 1;
                            }
                            (digits >= 4 || (digits > 0 && before.peek().is_some_and(char::is_ascii_alphabetic)))
                                && !ends_with_card(&text[..start - 1])
                        }
                        _ => !starts_token(text, start),
                    };
                    if glued {
                        return None;
                    }
                    // The match may have run on into the next number, so also try shorter endings:
                    // before a space, or before a hyphen when the number itself is unbroken.
                    std::iter::once(end)
                        .chain(text[start..end].rmatch_indices([' ', '-']).map(|(i, _)| start + i))
                        .find(|&end| {
                            let number = &text[start..end];
                            let hyphen = text[end..].starts_with('-') && number.bytes().all(|b| b.is_ascii_digit());
                            (hyphen || !number_continues(text, end)) && is_card_number(number)
                        })
                        .map(|end| end - start)
                })
                .retry(),
            rule("iban", "IBAN", High, &[], r"[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}")
                .accept(|text, _, start, end| iban_length(&text[start..end]).filter(|_| starts_token(text, start)))
                .retry(),
            rule("aws-secret-key", "AWS secret key", High, &[],
                r"(?i:aws_?secret_?(?:access_?)?key|secretaccesskey)[^A-Za-z0-9/+]{1,10}([A-Za-z0-9/+]{40})")
                .group(1)
                .accept(|text, _, start, end| {
                    (!next(text, end).is_some_and(|c| c.is_ascii_alphanumeric() || "/+=".contains(c))).then_some(end - start)
                }),
            rule("password-hash", "password hash", Medium, &["$2", "$argon2"],
                r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+"),
            rule("email", "email address", Medium, &["@"],
                r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}(?-u:\b)")
                .accept(|text, _, start, end| {
                    let glued = prev(text, start).is_some_and(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c));
                    (!glued && is_personal_email(&text[start..end])).then_some(end - start)
                }),
            rule("phone", "phone number", Medium, &["+", "01", "("],
                r"\+[1-9][0-9]*(?:[ ./()-]{1,2}[0-9]+){0,6}|01[5-7][0-9][ /-]?[0-9]{3,4}[ -]?[0-9]{3,5}|\([0-9]{3}\) ?[0-9]{3}-[0-9]{4}")
                .accept(|text, _, start, end| {
                    let glued = !starts_token(text, start) || prev(text, start).is_some_and(|c| "+.-".contains(c));
                    let tail = next(text, end).is_some_and(|c| is_word(c) || c == '-');
                    let digits = text[start..end].chars().filter(char::is_ascii_digit).count();
                    (!glued && !tail && (9..=15).contains(&digits)).then_some(end - start)
                }),
            rule("german-tax-id", "German tax ID", Medium, &[], r"[1-9][0-9] ?[0-9]{3} ?[0-9]{3} ?[0-9]{3}")
                .accept(|text, _, start, end| {
                    let glued = !starts_token(text, start) || prev(text, start).is_some_and(|c| "+.-".contains(c));
                    (!glued && !number_continues(text, end) && is_german_tax_id(&text[start..end])).then_some(end - start)
                })
                .retry(),
        ];
        for value in [QUOTED_DOUBLE, QUOTED_SINGLE, UNQUOTED] {
            all.push(
                Rule::new_assignment("assignment", "password or secret assignment", Medium, value)
                    .accept(|text, m, start, end| {
                        let value = &text[start..end];
                        // Unquoted words and dotted names are almost always code, not secrets.
                        let code = m[1].is_empty() && value.chars().all(|c| c.is_ascii_alphabetic() || "_.[]?!|<>-".contains(c));
                        (value.len() >= 6 && !code && !is_placeholder(value)).then_some(end - start)
                    }),
            );
            all.push(
                Rule::new_assignment("secret-value", "random-looking secret", High, value).accept(|text, m, start, end| {
                    // Pagination and sync cursors, such as "NextToken", are not secrets.
                    let before = &text.as_bytes()[..m.get(0).map_or(0, |whole| whole.start())];
                    let before = before.strip_suffix(b"_").or_else(|| before.strip_suffix(b"-")).unwrap_or(before);
                    let cursor = [&b"next"[..], b"page", b"continuation", b"sync"]
                        .iter()
                        .any(|word| before.len() >= word.len() && before[before.len() - word.len()..].eq_ignore_ascii_case(word));
                    (!cursor && is_random(&text[start..end])).then_some(end - start)
                }),
            );
        }
        // `--password X` and the like, in double quotes, single quotes or bare. Also as two items
        // of an argument list: "--token", "X".
        for value in [r#""((?:\\.|[^"\\\r\n]){16,})""#, r"'([^'\r\n]{16,})'", r#"([^\s"';|&<>)`]{16,})"#] {
            let pattern = format!(
                r#"(?:\A|[\s"'])--(?:password|passwd|token|api-?key|secret|secret-key|client-secret|access-token|auth-token|refresh-token)(?:[ \t]+|["'],[ \t\r\n]*){value}"#
            );
            all.push(
                rule("cli-secret", "secret on a command line", High, &["--"], &pattern)
                    .group(1)
                    .accept(|_, m, start, end| (!names_no_secret(&m[1]) && is_random(&m[1])).then_some(end - start)),
            );
        }
        // `curl -u user:X`, with the whole pair or only the password quoted, or bare.
        for pair in [
            r#"(?:"[^\s"':]{0,64}:|[^\s"':]{0,64}:")((?:\\.|[^"\\\r\n]){16,})""#,
            r#"(?:'[^\s"':]{0,64}:|[^\s"':]{0,64}:')([^'\r\n]{16,})'"#,
            r#"[^\s"':]{0,64}:([^\s"']{16,})"#,
        ] {
            let pattern = format!(r#"[ \t\n](?:-[A-Za-z]*u|--user)[ \t=]*{pair}"#);
            all.push(
                rule("curl-password", "password on a curl command", High, &["curl"], &pattern)
                    .group(1)
                    .accept(|text, m, start, end| {
                        (is_random(&m[1]) && before(text, start, 4096).contains("curl")).then_some(end - start)
                    }),
            );
        }
        all
    })
}

/// `name = value` for names that usually hold a secret. Group 1 is the quote, group 2 the value.
const NAMES: &str = concat!(
    r#"(?i)(?:password|passwd|pwd|secret(?:[_-]?(?:access[_-]?)?key)?|token|api[_-]?key|"#,
    r#"access[_-]?key|private[_-]?key|auth[_-]?key|credential)["']?[ \t]*(?::=|=>|[:=])[ \t]*"#
);
/// A quoted value may hold spaces, commas and semicolons: all of it up to the quote is the value.
const QUOTED_DOUBLE: &str = r#"(")([^\s"\\](?:\\.|[^"\\\r\n]){5,})"#;
const QUOTED_SINGLE: &str = r#"(')([^\s'\\](?:\\.|[^'\\\r\n]){5,})"#;
/// Only the first character: `value_end` reads the rest.
const UNQUOTED: &str = r#"()([^\s"',;])"#;

/// Where an unquoted value starting at `start` ends: at a space, quote, comma or semicolon,
/// or where the next URL query parameter starts, as in "1&api_key=...". A lone `&` belongs to it.
fn value_end(text: &str, start: usize) -> usize {
    let parameter = |rest: &str| {
        let name = rest.bytes().take(41).take_while(|b| b.is_ascii_alphanumeric() || b"_.[]-".contains(b)).count();
        (1..=40).contains(&name) && rest.as_bytes().get(name) == Some(&b'=')
    };
    text[start..]
        .char_indices()
        .find(|&(i, c)| c.is_whitespace() || "\"',;".contains(c) || (c == '&' && parameter(&text[start + i + 1..])))
        .map_or(text.len(), |(i, _)| start + i)
}

/// Up to `most` bytes of `text` that come before `at`.
fn before(text: &str, at: usize, most: usize) -> &str {
    let mut from = at.saturating_sub(most);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    &text[from..at]
}

/// True if `word` appears shortly before `at`, in any case.
fn mentions(text: &str, at: usize, word: &str) -> bool {
    before(text, at, 80).to_ascii_lowercase().contains(word)
}

/// Looks random but is not a secret: a BuildKit secret spec, or a 20-byte public address.
fn names_no_secret(value: &str) -> bool {
    value.starts_with("id=")
        || value.strip_prefix("0x").is_some_and(|hex| hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// True for the Base64 of "user:password", as Docker stores a registry login.
fn is_login(encoded: &str) -> bool {
    views::decoded(encoded).is_some_and(|login| {
        let login = login.trim_end();
        login.split_once(':').is_some_and(|(user, password)| {
            !user.is_empty() && password.len() >= 8 && !login.contains(char::is_whitespace) && !is_url_placeholder(password)
        })
    })
}

/// Bits per character (Shannon).
fn entropy(value: &str) -> f64 {
    let mut counts = [0u32; 256];
    value.bytes().for_each(|b| counts[b as usize] += 1);
    let length = value.len() as f64;
    counts.iter().filter(|c| **c > 0).map(|c| f64::from(*c) / length).map(|p| -p * p.log2()).sum()
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() })
}

/// True if most of the value reads as words, as in `getUserToken2` or `my_service_key_v2`.
fn mostly_words(value: &str) -> bool {
    let in_words: usize = value
        .split(|c: char| !c.is_ascii_lowercase())
        .filter(|run| run.len() >= 3 && run.bytes().any(|b| b"aeiouy".contains(&b)))
        .map(str::len)
        .sum();
    in_words * 2 >= value.len()
}

/// Looks like a generated key, not like a name, path, identifier or placeholder.
fn is_random(value: &str) -> bool {
    if value.contains(char::is_whitespace) {
        return !is_placeholder(value) && value.split_whitespace().any(is_random);
    }
    if value.len() < 16 || !value.is_ascii() || is_placeholder(value) || is_uuid(value) || value.contains("://")
        || ["/", "./", "../", "~/"].iter().any(|path| value.starts_with(path))
        || !value.bytes().any(|b| b.is_ascii_digit()) || !value.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    if value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return value.len() >= 32 && entropy(value) >= 3.0;
    }
    let digit_runs = value.split(|c: char| !c.is_ascii_digit()).filter(|run| !run.is_empty()).count();
    entropy(value) >= 3.5 && (digit_runs >= 3 || !mostly_words(value))
}

fn is_placeholder(value: &str) -> bool {
    let v = value.to_lowercase();
    if v.starts_with(['$', '<', '{', '%', '*', '[', '(']) || v.contains('(') || v.contains("${") || v.contains("...")
        || v.contains("redacted") || distinct(&v) <= 2
    {
        return true;
    }
    ["changeme", "change_me", "password", "passwd", "secret", "example", "placeholder", "undefined", "string", "your_",
     "your-", "process.env", "os.environ", "dummy"]
        .iter()
        .any(|word| v.starts_with(word))
}

/// A password inside a URL is rarely code, so only exact placeholders are skipped.
fn is_url_placeholder(value: &str) -> bool {
    let v = value.to_lowercase();
    let wrapped = |open: &str, close: char| v.starts_with(open) && v.ends_with(close);
    // ${NAME}, $NAME, <name>, {{name}} and %s. A real password may start with any of these characters.
    let variable = value.strip_prefix('$').is_some_and(|n| {
        !n.starts_with(|c: char| c.is_ascii_digit())
            && (n.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    });
    let named = v.starts_with("%(") && v.ends_with(")s");
    wrapped("${", '}') || wrapped("<", '>') || wrapped("{", '}') || named || variable || v == "%s" || distinct(&v) <= 2 || v.contains("redacted")
        || ["password", "changeme", "secret", "example", "dummy"].contains(&v.as_str())
}

fn distinct(value: &str) -> usize {
    value.chars().collect::<std::collections::HashSet<_>>().len()
}

fn is_personal_email(value: &str) -> bool {
    let value = value.to_lowercase();
    let Some((user, domain)) = value.split_once('@') else { return false };
    if ["git", "noreply", "no-reply"].contains(&user) {
        return false;
    }
    if ["example.com", "example.org", "example.net", "users.noreply.github.com"].contains(&domain) {
        return false;
    }
    // Asset names such as icon@2x.png.
    !["png", "jpg", "jpeg", "gif", "svg", "webp"].iter().any(|ext| domain.ends_with(&format!(".{ext}")))
}

fn digits(value: &str) -> Vec<u32> {
    value.chars().filter_map(|c| c.to_digit(10)).collect()
}

/// Unbroken, or grouped as printed on cards with one kind of separator. Without this,
/// coordinate lists such as SVG paths are full of "card numbers".
fn has_card_layout(value: &str) -> bool {
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if value.contains(' ') && value.contains('-') {
        return false;
    }
    let groups: Vec<usize> = value.split([' ', '-']).map(str::len).collect();
    // Also 19-digit cards written as 6 and 13, and numbers split in two after the issuer digits.
    matches!(groups.as_slice(), [4, 4, 4, 1..=4] | [4, 4, 4, 4, 1..=3] | [4, 6, 4..=5] | [6, 10 | 13] | [8, 8])
}

fn is_card_number(value: &str) -> bool {
    if !has_card_layout(value) {
        return false;
    }
    let d = digits(value);
    if !(13..=19).contains(&d.len()) || d.iter().all(|x| *x == d[0]) {
        return false;
    }
    // Issuer prefixes in use; keeps timestamps and other long numbers out.
    let two = d[0] * 10 + d[1];
    if !(d[0] == 4 || (22..=27).contains(&two) || (50..=69).contains(&two) || [30, 34, 35, 36, 37, 38].contains(&two)) {
        return false;
    }
    let sum: u32 = d.iter().rev().enumerate()
        .map(|(i, x)| if i % 2 == 1 { if x * 2 > 9 { x * 2 - 9 } else { x * 2 } } else { *x })
        .sum();
    sum.is_multiple_of(10)
}

/// Length of the IBAN at the start of `candidate` (spaces included), or None if it isn't one.
fn iban_length(candidate: &str) -> Option<usize> {
    const LENGTHS: &str = "AT20 BE16 BG22 CH21 CY28 CZ24 DE22 DK18 EE20 ES24 FI18 FR27 GB22 GR27 HR21 HU28 IE22 IS26 \
        IT27 LI21 LT20 LU20 LV21 MT31 NL18 NO15 PL28 PT25 RO24 SE24 SI19 SK24 TR26 AE23 SA24";
    let country = candidate.get(..2)?;
    let length: usize = LENGTHS.split_whitespace().find(|e| e.starts_with(country))?[2..].parse().ok()?;
    let mut compact = String::new();
    let mut used = 0;
    for c in candidate.chars() {
        if compact.len() == length {
            if c != ' ' {
                return None;
            }
            break;
        }
        used += 1;
        if c != ' ' {
            compact.push(c);
        }
    }
    if compact.len() != length {
        return None;
    }
    let mut remainder = 0;
    for c in compact[4..].chars().chain(compact[..4].chars()) {
        let n = c.to_digit(36)?;
        remainder = (remainder * if n > 9 { 100 } else { 10 } + n) % 97;
    }
    (remainder == 1).then_some(used)
}

fn is_german_tax_id(value: &str) -> bool {
    let d = digits(value);
    if d.len() != 11 {
        return false;
    }
    // In the first ten digits exactly one digit repeats, two or three times.
    let mut counts = [0u32; 10];
    d[..10].iter().for_each(|x| counts[*x as usize] += 1);
    let repeats: Vec<u32> = counts.into_iter().filter(|c| *c > 1).collect();
    if repeats.len() != 1 || repeats[0] > 3 {
        return false;
    }
    let mut product = 10;
    for digit in &d[..10] {
        let sum = match (digit + product) % 10 {
            0 => 10,
            s => s,
        };
        product = (sum * 2) % 11;
    }
    (11 - product) % 10 == d[10]
}

/// Findings in order of position, never overlapping.
pub fn scan(text: &str, allow: &Allowlist) -> Vec<Finding> {
    let mut all = matches(text, allow);
    if let Some(view) = views::cleaned(text) {
        all.extend(matches(&view.text, allow).into_iter().map(|f| {
            let (start, end) = view.original(f.start, f.end);
            Finding { start, end, ..f }
        }));
    }
    all.extend(encoded(text, allow));
    merge(all)
}

/// Base64 runs that decode to something high-level. The whole run is the finding.
fn encoded(text: &str, allow: &Allowlist) -> Vec<Finding> {
    static RUN: OnceLock<Regex> = OnceLock::new();
    let run = RUN.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_-]{24,}={0,2}").expect("built-in pattern"));
    run.find_iter(text)
        .filter(|m| m.len() <= 1 << 20)
        .filter(|m| views::decoded(m.as_str()).is_some_and(|d| matches(&d, allow).iter().any(|f| f.level == Level::High)))
        .map(|m| Finding { rule: "encoded-secret", name: "Base64-encoded secret", level: Level::High, start: m.start(), end: m.end() })
        .collect()
}

fn matches(text: &str, allow: &Allowlist) -> Vec<Finding> {
    let mut all = Vec::new();
    for rule in rules() {
        if !rule.anchors.is_empty() && !rule.anchors.iter().any(|a| text.contains(a)) {
            continue;
        }
        let mut at = 0;
        while at <= text.len() {
            let Some(m) = rule.regex.captures_at(text, at) else { break };
            let whole = m.get(0).expect("match");
            let part = m.get(rule.group).unwrap_or(whole);
            let part_end = if rule.query { value_end(text, part.start()) } else { part.end() };
            let length = if rule.token && !starts_token(text, part.start()) {
                None
            } else {
                (rule.accept)(text, &m, part.start(), part_end)
            };
            let found = length.filter(|len| !allow.contains(&text[part.start()..part.start() + len], rule.id));
            if let Some(len) = found {
                all.push(Finding { rule: rule.id, name: rule.name, level: rule.level, start: part.start(), end: part.start() + len });
            }
            at = if rule.query {
                // What follows the value, such as the next parameter, is looked at on its own.
                part_end.max(whole.end())
            } else if let (Some(len), true) = (length, rule.retry) {
                // A second card or IBAN may start inside what the pattern over-matched.
                part.start() + len
            } else if length.is_none() && rule.retry {
                whole.start() + next(text, whole.start()).map_or(1, char::len_utf8)
            } else if whole.end() > at {
                whole.end()
            } else {
                at + next(text, at).map_or(1, char::len_utf8)
            };
        }
    }

    all
}

fn merge(mut all: Vec<Finding>) -> Vec<Finding> {
    // Overlapping findings are merged so that redaction never leaves a tail behind.
    all.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut merged: Vec<Finding> = Vec::new();
    for finding in all {
        match merged.last_mut() {
            Some(last) if finding.start < last.end => {
                let end = last.end.max(finding.end);
                // The higher level wins, and a rule that names the key beats a generic one.
                let generic = |f: &Finding| ["assignment", "secret-value", "authorization-header"].contains(&f.rule);
                if finding.level == Level::High && (last.level == Level::Medium || generic(last) && !generic(&finding)) {
                    *last = Finding { start: last.start, ..finding };
                }
                last.end = end;
            }
            _ => merged.push(finding),
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What redaction would leave of `text`. Secrets are put together here so that no scanner,
    /// this one included, takes the source file for a leak.
    fn redacted(text: &str) -> String {
        let mut out = text.to_string();
        for f in scan(text, &Allowlist::default()).iter().rev().filter(|f| f.level == Level::High) {
            out.replace_range(f.start..f.end, "*");
        }
        out
    }

    #[test]
    fn secrets_without_an_equals_sign() {
        let key = ["Zq8Lm2Np5Rs7", "Tv9Wx3Yb"].concat();
        let cases = [
            (format!("deploy --password {key} now"), "deploy --password * now"),
            (format!("deploy --token \"{key};x y\""), "deploy --token \"*\""),
            (format!("curl -sSu admin:{key} https://h"), "curl -sSu admin:* https://h"),
            (format!("curl https://h \\\n  --user admin:{key}"), "curl https://h \\\n  --user admin:*"),
            (format!("Cookie: theme=dark; session={key}; sid={key}"), "Cookie: theme=dark; session=*; sid=*"),
            (format!("Set-Cookie: PHPSESSID={key}; Path=/"), "Set-Cookie: PHPSESSID=*; Path=/"),
        ];
        for (text, expected) in cases {
            assert_eq!(redacted(&text), expected, "{text}");
        }
        // "bot:" and the key, as in ~/.docker/config.json, also when the JSON was already parsed.
        let login = ["Ym90OlpxOExtMk5wNVJz", "N1R2OVd4M1li"].concat();
        assert_eq!(redacted(&format!("{{\"auth\": \"{login}\"}}")), "{\"auth\": \"*\"}");
        assert_eq!(redacted(&format!("auth={login}")), "auth=*");
        assert_eq!(redacted(&format!("//r.io/:_auth={login}")), "//r.io/:_auth=*");
        let long = "x".repeat(2000);
        for (text, expected) in [
            (format!("Cookie: _ga={long}; session={key}"), format!("Cookie: _ga={long}; session=*")),
            (format!("curl -b \"session={key}\" https://h"), "curl -b \"session=*\" https://h".into()),
            (format!("curl -d '{{\n\"a\": 1\n}}' -u admin:{key}"), "curl -d '{\n\"a\": 1\n}' -u admin:*".into()),
            (format!("curl -u \"admin:{key} x3Yb99\" h"), "curl -u \"admin:*\" h".into()),
            (format!("curl -u admin:'{key}\"tail' h"), "curl -u admin:'*' h".into()),
            (format!("x --password \"{key}\\\"tail\""), "x --password \"*\"".into()),
            (format!("[\"--api-key\", \"{key}\"]"), "[\"--api-key\", \"*\"]".into()),
        ] {
            assert_eq!(redacted(&text), expected, "{text}");
        }
        for (text, expected) in [
            (format!("Set-Cookie: session=\"{key}\""), "Set-Cookie: session=\"*\""),
            (format!("curl -u :{key} https://h"), "curl -u :* https://h"),
            (format!("curl -sb \"session={key}\" h"), "curl -sb \"session=*\" h"),
            (format!("_auth='{login}'"), "_auth='*'"),
        ] {
            assert_eq!(redacted(&text), expected, "{text}");
        }
        for harmless in ["docker build --secret id=s3,env=AWS_KEY_2 .", "x --token 0x1f9840a85d5af5bf1d1762f925bdaddc4201f984"] {
            assert_eq!(redacted(harmless), harmless);
        }
    }

    #[test]
    fn repeated_parameters_are_scanned_in_one_pass() {
        let text = "token=abc123&".repeat(80_000);
        let started = std::time::Instant::now();
        scan(&text, &Allowlist::default());
        assert!(started.elapsed().as_secs() < 3, "{:?}", started.elapsed());
    }

    #[test]
    fn nothing_is_left_of_secrets_in_awkward_places() {
        let key = ["Zq8Lm2Np5Rs7", "Tv9Wx3Yb"].concat();
        let cases = [
            (format!("?page_token=10&api_key={key}"), "?page_token=10&api_key=*".to_string()),
            (format!("token=undefined&password={key}"), "token=undefined&password=*".to_string()),
            (format!("api_key={key}&page=2"), "api_key=*&page=2".to_string()),
            (format!("api_key={key}&x{key}"), "api_key=*".to_string()),
            (format!("API_SECRET=\"{key},Yb7;Hn Q4\""), "API_SECRET=\"*\"".to_string()),
            (format!("bot123456789:{}/getMe", ["AA", &"b7".repeat(16), "c"].concat()), "bot*/getMe".to_string()),
            (format!("postgres://admin:{}@localhost/app", "Pa#ss?9x"), "postgres://admin:*@localhost/app".to_string()),
            ("http://localhost:8080?to=someone@localhost".to_string(), "http://localhost:8080?to=someone@localhost".to_string()),
            (format!("{{\"password\": \"{}\\\"{}\"}}", "Zq8Lm2Np5Rs7", "Tv9Wx3Yb"), "{\"password\": \"*\"}".to_string()),
            ("\"password\": \"Must be 8-64 characters with 1 digit\"".to_string(), "\"password\": \"Must be 8-64 characters with 1 digit\"".to_string()),
            ("token: \"expired on 2026-12-27, please log in again\"".to_string(), "token: \"expired on 2026-12-27, please log in again\"".to_string()),
            (format!("postgres://admin:{}@Secret9@localhost/x", "pw1"), "postgres://admin:*@localhost/x".to_string()),
        ];
        for (text, expected) in cases {
            assert_eq!(redacted(&text), expected, "{text}");
        }
    }
}
