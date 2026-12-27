import Foundation

enum Level: String, Encodable {
    case high, medium
}

struct Finding: Encodable {
    let rule: String
    let name: String
    var level: Level
    /// UTF-16 offsets, the same units as JavaScript string indexes.
    var start: Int
    var end: Int
}

private struct Rule {
    let id: String
    let name: String
    let level: Level
    /// The regex only runs if the text contains one of these. Empty means always run.
    let anchors: [String]
    let regex: NSRegularExpression
    /// Which capture group is the sensitive part.
    let group: Int
    let accept: (String, NSTextCheckingResult, NSString) -> Bool

    init(_ id: String, _ name: String, _ level: Level, _ pattern: String, anchors: [String] = [], group: Int = 0,
         accept: @escaping (String, NSTextCheckingResult, NSString) -> Bool = { _, _, _ in true }) {
        self.id = id
        self.name = name
        self.level = level
        self.anchors = anchors
        self.group = group
        self.accept = accept
        regex = try! NSRegularExpression(pattern: pattern)
    }
}

// Names of the first five rules match the built-in ones in pi's paste-guard.
private let rules: [Rule] = [
    Rule("private-key", "private key", .high,
         #"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)"#,
         anchors: ["PRIVATE KEY"]),
    Rule("jwt", "JWT / identity token", .high,
         #"(?<![A-Za-z0-9_-])(?>[A-Za-z0-9_-]*?(?=eyJ))(eyJ[A-Za-z0-9_-]{8,}+\.eyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+)"#,
         anchors: ["eyJ"], group: 1),
    Rule("apple-token", "Apple access or refresh token", .high,
         #"\b[ar][0-9a-f]{20,}\.\d+\.[a-z]+\.[A-Za-z0-9_-]{10,}"#),
    Rule("apple-user-id", "Apple user ID", .high, #"\b\d{6}\.[0-9a-f]{32}\.\d{4}\b"#),
    Rule("aws-access-key", "AWS access key", .high, #"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"#, anchors: ["AKIA", "ASIA"]),
    Rule("github-token", "GitHub token", .high, #"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"#,
         anchors: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
    Rule("gitlab-token", "GitLab token", .high, #"\bglpat-[A-Za-z0-9_-]{20,}"#, anchors: ["glpat-"]),
    Rule("slack-token", "Slack token or webhook", .high,
         #"\bxox[abposr]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"#,
         anchors: ["xox", "hooks.slack.com"]),
    Rule("stripe-key", "Stripe key", .high, #"\b(?:(?:sk|rk)_(?:live|test)_|whsec_)[A-Za-z0-9]{16,}"#,
         anchors: ["sk_", "rk_", "whsec_"]),
    Rule("anthropic-key", "Anthropic key", .high, #"\bsk-ant-[A-Za-z0-9_-]{20,}"#, anchors: ["sk-ant-"]),
    Rule("openai-key", "OpenAI key", .high,
         #"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{30,}|[A-Za-z0-9]{32,})"#, anchors: ["sk-"]),
    Rule("google-key", "Google key or token", .high,
         #"\bAIza[0-9A-Za-z_-]{35}|\bya29\.[0-9A-Za-z_-]{30,}|\bGOCSPX-[A-Za-z0-9_-]{20,}"#,
         anchors: ["AIza", "ya29.", "GOCSPX-"]),
    Rule("url-password", "URL with a password", .high,
         #"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,30}://[^/\s:@'"]*:([^/\s@'"]+)@"#,
         anchors: ["://"], group: 1, accept: { value, _, _ in !isURLPlaceholder(value) }),
    Rule("card-number", "card number", .high, #"(?<![\w.-])(?<!\d[ -])\d(?:[ -]?\d){12,18}(?![\w-]|\.\d)"#,
         accept: { value, _, _ in isCardNumber(value) }),
    Rule("iban", "IBAN", .high, #"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}"#, accept: { _, _, _ in true }),

    Rule("assignment", "password or secret assignment", .medium,
         #"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key)["']?[ \t]*(?::=|=>|[:=])[ \t]*(["']?)([^\s"',;]{6,})"#,
         group: 2, accept: { value, match, text in
             let quoted = match.range(at: 1).length > 0
             // Unquoted words and dotted names are almost always code, not secrets.
             if !quoted && value.range(of: #"^[A-Za-z_.\[\]?!|&<>-]+$"#, options: .regularExpression) != nil { return false }
             return !isPlaceholder(value)
         }),
    Rule("aws-secret-key", "AWS secret key", .medium,
         #"(?i:aws_?secret_?(?:access_?)?key|secretaccesskey)[^A-Za-z0-9/+]{1,10}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"#,
         group: 1),
    Rule("password-hash", "password hash", .medium,
         #"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+"#,
         anchors: ["$2", "$argon2"]),
    Rule("email", "email address", .medium,
         #"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b"#,
         anchors: ["@"], accept: { value, _, _ in isPersonalEmail(value) }),
    Rule("phone", "phone number", .medium,
         #"(?<![\w+.-])(?:\+[1-9]\d*+(?:[ ./()-]{1,2}\d++){0,6}+|01[5-7]\d[ /-]?\d{3,4}[ -]?\d{3,5}|\(\d{3}\) ?\d{3}-\d{4})(?![\w-])"#,
         anchors: ["+", "01", "("], accept: { value, _, _ in (9...15).contains(value.filter(\.isNumber).count) }),
    Rule("german-tax-id", "German tax ID", .medium, #"(?<![\w.+-])[1-9]\d ?\d{3} ?\d{3} ?\d{3}(?![\w-]|\.\d)"#,
         accept: { value, _, _ in isGermanTaxID(value) }),
]

/// A password inside a URL is rarely code, so only exact placeholders are skipped.
private func isURLPlaceholder(_ value: String) -> Bool {
    let v = value.lowercased()
    if let first = v.first, "$<{%*".contains(first) { return true }
    return Set(v).count <= 2 || v.contains("redacted") || ["password", "changeme", "secret", "example", "dummy"].contains(v)
}

private func isPlaceholder(_ value: String) -> Bool {
    let v = value.lowercased()
    if let first = v.first, "$<{%*[(".contains(first) { return true }
    if v.contains("(") || v.contains("${") || v.contains("...") || v.contains("redacted") { return true }
    if Set(v).count <= 2 { return true }
    let words = ["changeme", "change_me", "password", "passwd", "secret", "example", "placeholder", "undefined",
                 "string", "your_", "your-", "process.env", "os.environ", "dummy"]
    return words.contains { v.hasPrefix($0) }
}

private func isPersonalEmail(_ value: String) -> Bool {
    let parts = value.lowercased().split(separator: "@")
    guard parts.count == 2 else { return false }
    let (user, domain) = (parts[0], String(parts[1]))
    if ["git", "noreply", "no-reply"].contains(user) { return false }
    if ["example.com", "example.org", "example.net", "users.noreply.github.com"].contains(domain) { return false }
    // Asset names such as icon@2x.png.
    return !["png", "jpg", "jpeg", "gif", "svg", "webp"].contains { domain.hasSuffix("." + $0) }
}

private func isCardNumber(_ value: String) -> Bool {
    let digits = value.compactMap(\.wholeNumberValue)
    guard (13...19).contains(digits.count), Set(digits).count > 1 else { return false }
    // Issuer prefixes in use; keeps timestamps and other long numbers out.
    let two = digits[0] * 10 + digits[1]
    guard digits[0] == 4 || (22...27).contains(two) || (50...59).contains(two) || (60...69).contains(two)
        || [30, 34, 35, 36, 37, 38].contains(two) else { return false }
    let sum = digits.reversed().enumerated().reduce(0) { total, item in
        let doubled = item.offset % 2 == 1 ? item.element * 2 : item.element
        return total + (doubled > 9 ? doubled - 9 : doubled)
    }
    return sum % 10 == 0
}

private let ibanLengths = [
    "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18,
    "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20,
    "LV": 21, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "SE": 24, "SI": 19, "SK": 24, "TR": 26,
    "AE": 23, "SA": 24,
]

/// Length of the IBAN at the start of `candidate` (spaces included), or nil if it isn't one.
private func ibanMatchLength(_ candidate: String) -> Int? {
    guard let length = ibanLengths[String(candidate.prefix(2))] else { return nil }
    var compact = ""
    var used = 0
    for character in candidate {
        if compact.count == length {
            if character != " " { return nil }
            break
        }
        used += 1
        if character != " " { compact.append(character) }
    }
    guard compact.count == length else { return nil }
    var remainder = 0
    for character in compact.dropFirst(4) + compact.prefix(4) {
        guard let n = Int(String(character), radix: 36) else { return nil }
        remainder = (remainder * (n > 9 ? 100 : 10) + n) % 97
    }
    return remainder == 1 ? used : nil
}

private func isGermanTaxID(_ value: String) -> Bool {
    let digits = value.compactMap(\.wholeNumberValue)
    guard digits.count == 11 else { return false }
    // In the first ten digits exactly one digit repeats, two or three times.
    let repeats = Dictionary(grouping: digits.prefix(10), by: { $0 }).values.map(\.count).filter { $0 > 1 }
    guard repeats.count == 1, repeats[0] <= 3 else { return false }
    var product = 10
    for digit in digits.prefix(10) {
        var sum = (digit + product) % 10
        if sum == 0 { sum = 10 }
        product = (sum * 2) % 11
    }
    return (11 - product) % 10 == digits[10]
}

/// Findings in order of position, never overlapping.
func scan(_ text: String, allow: Allowlist) -> [Finding] {
    let ns = text as NSString
    var results = [[Finding]](repeating: [], count: rules.count)
    let lock = NSLock()

    DispatchQueue.concurrentPerform(iterations: rules.count) { index in
        let rule = rules[index]
        if !rule.anchors.isEmpty && !rule.anchors.contains(where: { ns.range(of: $0, options: .literal).location != NSNotFound }) {
            return
        }
        var found: [Finding] = []
        rule.regex.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) { match, _, _ in
            guard let match else { return }
            var range = match.range(at: rule.group)
            guard range.location != NSNotFound else { return }
            var value = ns.substring(with: range)
            if rule.id == "iban" {
                guard let length = ibanMatchLength(value) else { return }
                range.length = length
                value = ns.substring(with: range)
            }
            guard rule.accept(value, match, ns), !allow.contains(value, rule: rule.id) else { return }
            found.append(Finding(rule: rule.id, name: rule.name, level: rule.level,
                                 start: range.location, end: range.location + range.length))
        }
        lock.lock()
        results[index] = found
        lock.unlock()
    }

    // Overlapping findings are merged so that redaction never leaves a tail behind.
    var merged: [Finding] = []
    for finding in results.joined().sorted(by: { ($0.start, $1.end) < ($1.start, $0.end) }) {
        guard var last = merged.last, finding.start < last.end else {
            merged.append(finding)
            continue
        }
        if last.level == .medium && finding.level == .high {
            last = Finding(rule: finding.rule, name: finding.name, level: .high, start: last.start, end: last.end)
        }
        last.end = max(last.end, finding.end)
        merged[merged.count - 1] = last
    }
    return merged
}
