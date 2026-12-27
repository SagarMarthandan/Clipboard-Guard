import AppKit

private let harnessApps: Set<String> = [
    "com.mitchellh.ghostty", "com.microsoft.VSCode", "com.anthropic.claudefordesktop",
]
private let scanLimit = 1_048_576
private let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

private struct Alert {
    let changeCount: Int
    let lines: [String]
    let rules: Set<String>
    let high: Bool
    let partial: Bool
}

/// "AKIA…7Q". Short values show nothing at all.
private func mask(_ value: String) -> String {
    guard value.count >= 12 else { return "••••" }
    return "\(value.prefix(4))…\(value.suffix(2))"
}

final class Watcher: NSObject {
    private let pasteboard = NSPasteboard.general
    private var lastChange = -1
    private var alert: Alert?
    private var silenced = false
    private var panel: NSPanel?
    private var panelFromSwitch = false

    func start() {
        check(announce: false)
        Timer.scheduledTimer(withTimeInterval: 0.4, repeats: true) { [weak self] _ in self?.check(announce: true) }
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(appActivated), name: NSWorkspace.didActivateApplicationNotification, object: nil)
    }

    private func check(announce: Bool) {
        let count = pasteboard.changeCount
        guard count != lastChange else { return }
        lastChange = count
        silenced = false
        closePanel()
        alert = inspect(changeCount: count)
        if announce, let alert, alert.high { show(alert, fromSwitch: false) }
    }

    private func inspect(changeCount: Int) -> Alert? {
        if pasteboard.types?.contains(concealed) == true {
            return Alert(changeCount: changeCount, lines: ["concealed item from a password manager"],
                         rules: ["concealed"], high: true, partial: false)
        }
        guard var text = pasteboard.string(forType: .string) else { return nil }
        let partial = text.utf16.count > scanLimit
        if partial { text = (text as NSString).substring(to: scanLimit) }
        let findings = scan(text, allow: Allowlist.load())
        // A clean first part says nothing about the rest, so a partial scan is reported too.
        guard !findings.isEmpty || partial else { return nil }

        let sorted = findings.sorted { ($0.level == .high ? 0 : 1) < ($1.level == .high ? 0 : 1) }
        var lines = sorted.prefix(4).map { finding in
            let value = (text as NSString).substring(with: NSRange(location: finding.start, length: finding.end - finding.start))
            return finding.rule == "private-key" ? finding.name : "\(finding.name): \(mask(value))"
        }
        if findings.count > 4 { lines.append("and \(findings.count - 4) more") }
        return Alert(changeCount: changeCount, lines: lines, rules: Set(findings.map(\.rule)),
                     high: findings.contains { $0.level == .high }, partial: partial)
    }

    @objc private func appActivated(_ note: Notification) {
        check(announce: true)
        let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
        guard let id = app?.bundleIdentifier, harnessApps.contains(id), let alert, !silenced else { return }
        show(alert, fromSwitch: true)
    }

    private func show(_ alert: Alert, fromSwitch: Bool) {
        guard Date() >= pausedUntil() else { return }
        closePanel()
        panelFromSwitch = fromSwitch
        countAlert(rules: alert.rules)

        var lines = alert.lines
        if alert.partial { lines.append("Large clipboard: only the first 1 MB was scanned.") }
        let text = lines.joined(separator: "\n")
        let heading = alert.high ? "⚠️ Secret on the clipboard"
            : alert.rules.isEmpty ? "Clipboard not fully checked" : "Personal data on the clipboard"
        let title = NSTextField(labelWithString: heading)
        title.font = .boldSystemFont(ofSize: 14)
        let body = NSTextField(wrappingLabelWithString: text)
        body.preferredMaxLayoutWidth = 320
        let buttons = NSStackView(views: [
            NSButton(title: "Clear clipboard", target: self, action: #selector(clear)),
            NSButton(title: "Keep", target: self, action: #selector(keep)),
        ])
        let stack = NSStackView(views: [title, body, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 16, bottom: 14, right: 16)
        stack.widthAnchor.constraint(equalToConstant: 352).isActive = true

        let panel = NSPanel(contentRect: .zero, styleMask: [.titled, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.title = "Clipboard Guard"
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.contentView = stack
        panel.setContentSize(stack.fittingSize)
        if let screen = NSScreen.main?.visibleFrame {
            panel.setFrameTopLeftPoint(NSPoint(x: screen.maxX - panel.frame.width - 16, y: screen.maxY - 16))
        }
        panel.orderFrontRegardless()
        self.panel = panel
    }

    private func closePanel() {
        panel?.close()
        panel = nil
    }

    @objc private func clear() {
        // Never wipe a copy made after the warning was shown.
        if let alert, pasteboard.changeCount == alert.changeCount {
            pasteboard.clearContents()
        }
        check(announce: true)
        closePanel()
    }

    /// Keep after a copy still warns at the next switch; Keep after a switch ends it.
    @objc private func keep() {
        if panelFromSwitch { silenced = true }
        closePanel()
    }
}
