import CryptoKit
import Foundation

/// Settings and counters. Nothing here ever holds clipboard content.
let stateDirectory: URL = {
    let path = ProcessInfo.processInfo.environment["CLIPGUARD_HOME"]
        ?? NSHomeDirectory() + "/.config/clipguard"
    return URL(fileURLWithPath: path, isDirectory: true)
}()

private func writeState(_ data: Data, to name: String) throws {
    try FileManager.default.createDirectory(at: stateDirectory, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
    let url = stateDirectory.appendingPathComponent(name)
    try data.write(to: url, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
}

private func readState<T: Decodable>(_ name: String, as type: T.Type) -> T? {
    guard let data = try? Data(contentsOf: stateDirectory.appendingPathComponent(name)) else { return nil }
    return try? JSONDecoder().decode(type, from: data)
}

/// Your own email addresses and phone numbers, kept only as salted hashes.
struct Allowlist: Codable {
    var salt: String
    var hashes: Set<String>

    static func load() -> Allowlist {
        readState("allow.json", as: Allowlist.self) ?? Allowlist(salt: UUID().uuidString, hashes: [])
    }

    private func hash(_ value: String) -> String {
        SHA256.hash(data: Data((salt + value).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func normalize(_ value: String, rule: String) -> String {
        rule == "phone" ? value.filter(\.isNumber) : value.lowercased()
    }

    func contains(_ value: String, rule: String) -> Bool {
        !hashes.isEmpty && hashes.contains(hash(normalize(value, rule: rule)))
    }

    mutating func add(_ value: String) throws {
        let rule = value.contains("@") ? "email" : "phone"
        hashes.insert(hash(normalize(value, rule: rule)))
        try writeState(JSONEncoder().encode(self), to: "allow.json")
    }
}

func pausedUntil() -> Date {
    Date(timeIntervalSince1970: readState("pause.json", as: Double.self) ?? 0)
}

func pause(seconds: Double) throws {
    try writeState(JSONEncoder().encode(Date().timeIntervalSince1970 + seconds), to: "pause.json")
}

/// Alert counts by rule, for tuning noisy rules.
func alertCounts() -> [String: Int] {
    readState("counts.json", as: [String: Int].self) ?? [:]
}

func countAlert(rules: Set<String>) {
    var counts = alertCounts()
    for rule in rules { counts[rule, default: 0] += 1 }
    if let data = try? JSONEncoder().encode(counts) { try? writeState(data, to: "counts.json") }
}
