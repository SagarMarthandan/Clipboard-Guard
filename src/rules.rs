//! Detection rules. The `regex` crate has no backtracking, so a scan is linear in the input.
use crate::state::Allowlist;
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
}

fn any(_: &str, _: &Captures, start: usize, end: usize) -> Option<usize> {
    Some(end - start)
}

fn rule(id: &'static str, name: &'static str, level: Level, anchors: &'static [&'static str], pattern: &str) -> Rule {
    let regex = Regex::new(pattern).expect("built-in pattern");
    Rule { id, name, level, anchors, regex, group: 0, accept: any, retry: false }
}

impl Rule {
    fn group(mut self, group: usize) -> Rule {
        self.group = group;
        self
    }
    fn accept(mut self, accept: Accept) -> Rule {
        self.accept = accept;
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

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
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
        vec![
            rule("private-key", "private key", High, &["PRIVATE KEY"],
                r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)"),
            rule("jwt", "JWT / identity token", High, &["eyJ"],
                r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            rule("apple-token", "Apple access or refresh token", High, &[],
                r"(?-u:\b)[ar][0-9a-f]{20,}\.[0-9]+\.[a-z]+\.[A-Za-z0-9_-]{10,}"),
            rule("apple-user-id", "Apple user ID", High, &[], r"(?-u:\b)[0-9]{6}\.[0-9a-f]{32}\.[0-9]{4}(?-u:\b)"),
            rule("aws-access-key", "AWS access key", High, &["AKIA", "ASIA"], r"(?-u:\b)(?:AKIA|ASIA)[A-Z0-9]{16}(?-u:\b)"),
            rule("github-token", "GitHub token", High, &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
                r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
            rule("gitlab-token", "GitLab token", High, &["glpat-"], r"(?-u:\b)glpat-[A-Za-z0-9_-]{20,}"),
            rule("slack-token", "Slack token or webhook", High, &["xox", "hooks.slack.com"],
                r"(?-u:\b)xox[abposr]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
            rule("stripe-key", "Stripe key", High, &["sk_", "rk_", "whsec_"],
                r"(?-u:\b)(?:(?:sk|rk)_(?:live|test)_|whsec_)[A-Za-z0-9]{16,}"),
            rule("anthropic-key", "Anthropic key", High, &["sk-ant-"], r"(?-u:\b)sk-ant-[A-Za-z0-9_-]{20,}"),
            rule("openai-key", "OpenAI key", High, &["sk-"],
                r"(?-u:\b)sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{30,}|[A-Za-z0-9]{32,})"),
            rule("google-key", "Google key or token", High, &["AIza", "ya29.", "GOCSPX-"],
                r"(?-u:\b)AIza[0-9A-Za-z_-]{35}|(?-u:\b)ya29\.[0-9A-Za-z_-]{30,}|(?-u:\b)GOCSPX-[A-Za-z0-9_-]{20,}"),
            rule("url-password", "URL with a password", High, &["://"],
                r#"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@'"]*:([^/\s@'"]+)@"#)
                .group(1)
                .accept(|_, m, start, end| (!is_url_placeholder(&m[1])).then_some(end - start)),
            rule("card-number", "card number", High, &[], r"[0-9](?:[ -]?[0-9]){12,18}")
                .accept(|text, _, start, end| {
                    let mut before = text[..start].chars().rev();
                    let glued = match before.next() {
                        Some(c) if is_word(c) || c == '.' => true,
                        Some(' ' | '-') => before.next().is_some_and(|c| c.is_ascii_digit()),
                        _ => false,
                    };
                    if glued {
                        return None;
                    }
                    // The match may have run on into the next number, so also try ending before each space.
                    std::iter::once(end)
                        .chain(text[start..end].rmatch_indices(' ').map(|(i, _)| start + i))
                        .find(|&end| !number_continues(text, end) && is_card_number(&text[start..end]))
                        .map(|end| end - start)
                })
                .retry(),
            rule("iban", "IBAN", High, &[], r"(?-u:\b)[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}")
                .accept(|text, _, start, end| iban_length(&text[start..end]))
                .retry(),
            rule("assignment", "password or secret assignment", Medium, &[],
                r#"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key)["']?[ \t]*(?::=|=>|[:=])[ \t]*(["']?)([^\s"',;]{6,})"#)
                .group(2)
                .accept(|_, m, start, end| {
                    let value = &m[2];
                    // Unquoted words and dotted names are almost always code, not secrets.
                    let code = m[1].is_empty() && value.chars().all(|c| c.is_ascii_alphabetic() || "_.[]?!|&<>-".contains(c));
                    (!code && !is_placeholder(value)).then_some(end - start)
                }),
            rule("aws-secret-key", "AWS secret key", Medium, &[],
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
                    let glued = prev(text, start).is_some_and(|c| is_word(c) || "+.-".contains(c));
                    let tail = next(text, end).is_some_and(|c| is_word(c) || c == '-');
                    let digits = text[start..end].chars().filter(char::is_ascii_digit).count();
                    (!glued && !tail && (9..=15).contains(&digits)).then_some(end - start)
                }),
            rule("german-tax-id", "German tax ID", Medium, &[], r"[1-9][0-9] ?[0-9]{3} ?[0-9]{3} ?[0-9]{3}")
                .accept(|text, _, start, end| {
                    let glued = prev(text, start).is_some_and(|c| is_word(c) || "+.-".contains(c));
                    (!glued && !number_continues(text, end) && is_german_tax_id(&text[start..end])).then_some(end - start)
                })
                .retry(),
        ]
    })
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
    v.starts_with(['$', '<', '{', '%', '*']) || distinct(&v) <= 2 || v.contains("redacted")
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

fn is_card_number(value: &str) -> bool {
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
            let length = (rule.accept)(text, &m, part.start(), part.end());
            let found = length.filter(|len| !allow.contains(&text[part.start()..part.start() + len], rule.id));
            if let Some(len) = found {
                all.push(Finding { rule: rule.id, name: rule.name, level: rule.level, start: part.start(), end: part.start() + len });
            }
            at = if length.is_none() && rule.retry {
                whole.start() + next(text, whole.start()).map_or(1, char::len_utf8)
            } else if whole.end() > at {
                whole.end()
            } else {
                at + next(text, at).map_or(1, char::len_utf8)
            };
        }
    }

    // Overlapping findings are merged so that redaction never leaves a tail behind.
    all.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut merged: Vec<Finding> = Vec::new();
    for finding in all {
        match merged.last_mut() {
            Some(last) if finding.start < last.end => {
                let end = last.end.max(finding.end);
                if last.level == Level::Medium && finding.level == Level::High {
                    *last = Finding { start: last.start, ..finding };
                }
                last.end = end;
            }
            _ => merged.push(finding),
        }
    }
    merged
}
