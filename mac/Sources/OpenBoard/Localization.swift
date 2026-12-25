import AppKit
import OpenBoardCore

/// The language of the app's own text. macOS picks it from the languages set for the Mac; the choice in
/// Settings › General is the same per-app setting as in System Settings › Language & Region, so the two
/// always agree. It takes effect when the app starts.
enum AppLanguage: String, CaseIterable, Identifiable {
    case system, english = "en", russian = "ru"

    private static let key = "AppleLanguages"

    var id: Self { self }

    /// Languages carry their own names, so people find theirs whatever the app speaks now.
    var title: String {
        switch self {
        case .system: String(localized: "Same as the Mac")
        case .english: "English"
        case .russian: "Русский"
        }
    }

    /// What the app runs in now.
    static let isRussian = Bundle.main.preferredLocalizations.first == russian.rawValue

    /// The choice saved for this app, whatever the Mac's own languages are.
    static var chosen: AppLanguage {
        let domain = Bundle.main.bundleIdentifier.flatMap { UserDefaults.standard.persistentDomain(forName: $0) }
        return choice(from: domain?[key] as? [String])
    }

    /// The choice before anyone changes it in this run, read when Settings first shows it.
    static let atStart = chosen

    static func choice(from languages: [String]?) -> AppLanguage {
        guard let code = languages?.first?.split(separator: "-").first else { return .system }
        return AppLanguage(rawValue: String(code)) ?? .system
    }

    func save() {
        if self == .system {
            UserDefaults.standard.removeObject(forKey: Self.key)
        } else {
            UserDefaults.standard.set([rawValue], forKey: Self.key)
        }
    }

    /// Quits, and opens the app again once it is gone: two at a time would both want the store's lock.
    /// Gives up after half a minute, in case the person decides not to quit after all.
    static func reopen() throws {
        let waiter = Process()
        waiter.executableURL = URL(fileURLWithPath: "/bin/sh")
        waiter.arguments = [
            "-c", #"for i in $(seq 300); do kill -0 "$1" 2>/dev/null || exec /usr/bin/open "$2"; sleep 0.1; done"#,
            "sh", String(ProcessInfo.processInfo.processIdentifier), Bundle.main.bundlePath,
        ]
        try waiter.run()
        NSApp.terminate(nil)
    }
}

/// Text made outside the app's own code: the core's messages and the names and values in History. The
/// core speaks English, since the command and agents share it. `Core.strings` has the translations; a
/// text that isn't there shows as it is.
struct CoreText {
    private struct Pattern {
        let expression: NSRegularExpression
        let translation: String
        let literalLength: Int
    }

    private let exact: [String: String]
    private let patterns: [Pattern]

    private static let current: CoreText = {
        let url = Bundle.main.url(forResource: "Core", withExtension: "strings")
        return CoreText(url.flatMap { NSDictionary(contentsOf: $0) as? [String: String] } ?? [:])
    }()

    static func localized(_ text: String) -> String { current.localized(text) }

    /// For a word that means something else elsewhere: looked up as "picture|Bug" before "Bug".
    static func localized(_ text: String, as kind: String) -> String {
        current.exact["\(kind)|\(text)"] ?? current.localized(text)
    }

    /// A key with `%@` in it stands for every text of that shape; what is in its place goes to the
    /// translation's `%1$@`, `%2$@`, translated too when it has a translation of its own.
    init(_ table: [String: String]) {
        exact = table.filter { !$0.key.contains("%@") }
        patterns = table.filter { $0.key.contains("%@") }.compactMap { key, translation in
            let parts = key.components(separatedBy: "%@")
            let source = "^" + parts.map(NSRegularExpression.escapedPattern(for:)).joined(separator: "(.+?)") + "$"
            guard let expression = try? NSRegularExpression(pattern: source, options: .dotMatchesLineSeparators) else { return nil }
            return Pattern(expression: expression, translation: translation, literalLength: parts.reduce(0) { $0 + $1.count })
        }
        .sorted { ($0.literalLength, $0.translation) > ($1.literalLength, $1.translation) }
    }

    /// What came out of a connector's run: its own words stay as they are, even when they have the shape
    /// of one of the core's messages; only what the core itself says about a run is translated.
    static func localized(run text: String, of connector: String) -> String { current.localized(run: text, of: connector) }

    func localized(run text: String, of connector: String) -> String {
        let isCore = text.hasPrefix("It ended with exit code ") || text.hasPrefix("\(connector) couldn't start: ")
        return isCore ? localized(text) : exact[text] ?? text
    }

    func localized(_ text: String) -> String {
        if let translation = translation(of: text) { return translation }
        // The core ends some messages with a period of its own.
        guard text.hasSuffix("."), let translation = translation(of: String(text.dropLast())) else { return text }
        return translation + "."
    }

    private func translation(of text: String) -> String? {
        if let translation = exact[text] { return translation }
        let whole = NSRange(text.startIndex..., in: text)
        for pattern in patterns {
            guard let match = pattern.expression.firstMatch(in: text, range: whole) else { continue }
            // Pieces are put in by position in one pass, so a "%1$@" inside a task's title stays as it is.
            let pieces = pattern.translation.components(separatedBy: "%")
            return pieces.dropFirst().reduce(pieces[0]) { result, piece in
                guard let index = piece.first?.wholeNumberValue, piece.dropFirst().hasPrefix("$@"), index < match.numberOfRanges,
                      let range = Range(match.range(at: index), in: text) else { return result + "%" + piece }
                let captured = String(text[range])
                return result + (exact[captured] ?? captured) + piece.dropFirst(3)
            }
        }
        return nil
    }
}

extension String {
    /// For a date that starts a line: Russian writes weekdays and months in small letters.
    var sentenceCased: String { prefix(1).localizedUppercase + dropFirst() }
}
