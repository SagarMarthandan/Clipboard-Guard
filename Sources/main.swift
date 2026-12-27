import AppKit

private let usage = """
usage: clipguard scan [--batch]   scan stdin (--batch: a JSON array of strings)
       clipguard watch            watch the clipboard
       clipguard hook             Claude Code hook (JSON on stdin)
       clipguard pause 10m        silence the watcher (s, m, h; 0 resumes)
       clipguard allow            allow your own email or phone number
       clipguard counts           alerts shown, by rule
"""

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(2)
}

private func emit(_ value: some Encodable) {
    guard let data = try? JSONEncoder().encode(value) else { fail("could not encode output") }
    FileHandle.standardOutput.write(data)
}

private let arguments = Array(CommandLine.arguments.dropFirst())

switch arguments.first {
case "scan":
    let input = FileHandle.standardInput.readDataToEndOfFile()
    let allow = Allowlist.load()
    if arguments.dropFirst().first == "--batch" {
        guard let texts = try? JSONDecoder().decode([String].self, from: input) else { fail("expected a JSON array of strings") }
        emit(texts.map { scan($0, allow: allow) })
    } else {
        emit(scan(String(decoding: input, as: UTF8.self), allow: allow))
    }
case "hook":
    let data = FileHandle.standardInput.readDataToEndOfFile()
    guard let input = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { fail("expected hook JSON") }
    if let reply = hookReply(input, allow: Allowlist.load()),
       let output = try? JSONSerialization.data(withJSONObject: reply) {
        FileHandle.standardOutput.write(output)
    }
case "watch":
    setvbuf(stdout, nil, _IOLBF, 0)
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let watcher = Watcher()
    watcher.start()
    print("clipguard watching")
    app.run()
case "pause":
    guard arguments.count == 2 else { fail(usage) }
    var text = arguments[1]
    let units: [Character: Double] = ["s": 1, "m": 60, "h": 3600]
    let unit = text.last.flatMap { units[$0] }
    if unit != nil { text.removeLast() }
    guard let number = Double(text), number >= 0 else { fail(usage) }
    do { try pause(seconds: number * (unit ?? 60)) } catch { fail("could not save: \(error.localizedDescription)") }
    print(number == 0 ? "resumed" : "paused for \(arguments[1])")
case "allow":
    // Hidden prompt: the value stays out of shell history.
    guard let raw = getpass("Email or phone number to allow: ") else { fail("no input") }
    let value = String(cString: raw).trimmingCharacters(in: .whitespaces)
    guard !value.isEmpty else { fail("nothing entered") }
    var allow = Allowlist.load()
    do { try allow.add(value) } catch { fail("could not save: \(error.localizedDescription)") }
    print("added")
case "counts":
    for (rule, count) in alertCounts().sorted(by: { $0.value > $1.value }) { print("\(count)\t\(rule)") }
default:
    fail(usage)
}
