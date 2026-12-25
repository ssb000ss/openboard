import AppKit
import OpenBoardCore
import SwiftUI

struct OpenBoardApp: App {
    @NSApplicationDelegateAdaptor private var appDelegate: AppDelegate
    private let gate = AppGate.shared

    var body: some Scene {
        Window("OpenBoard", id: "main") {
            Group {
                switch gate.state {
                case .ready(let model):
                    ContentView(model: model)
                        .id(ObjectIdentifier(model))
                        .runsTestTools(model)
                case .locked:
                    LockScreen(gate: gate)
                case .failed(let message):
                    ContentUnavailableView(
                        "Can’t Open Your Data",
                        systemImage: "exclamationmark.triangle",
                        description: Text(message)
                    )
                    .frame(minWidth: 480, minHeight: 320)
                }
            }
            .modifier(Themed())
            .defaultAppStorage(Launch.defaults)
        }
        .defaultSize(width: 1280, height: 800)
        .windowStyle(.hiddenTitleBar)
        .restorationBehavior(.disabled)
        .commands {
            AppCommands(model: gate.model, gate: gate)
        }

        Settings {
            SettingsView(model: gate.model, gate: gate)
                .modifier(Themed())
                .defaultAppStorage(Launch.defaults)
        }
        .defaultSize(width: 880, height: 700)
        .windowResizability(.contentMinSize)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        DockIcon.follow(Launch.defaults)
        #if TEST_TOOLS
        LockRemote.runIfRequested()
        #endif
    }

    /// Not while the data is being converted, and not by accident while the recovery key is on screen and
    /// nowhere else.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if AppGate.shared.isConverting { return .terminateCancel }
        guard AppGate.shared.newProtection != nil else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = String(localized: "Quit without saving the recovery key?")
        alert.informativeText = String(localized: "It can’t be shown again. If you forget the password, your data can’t be opened.")
        alert.addButton(withTitle: String(localized: "Cancel"))
        alert.addButton(withTitle: String(localized: "Quit Anyway"))
        return alert.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

/// Where the app starts from: its store and its settings.
enum Launch {
    private static let testStore: String? = {
        #if TEST_TOOLS
        if ProcessInfo.processInfo.environment["APP_DRAG_RETURN_TEST"] == "1" {
            // Ignore caller-provided stores for this fixture, even reused paths or symlinks in /tmp.
            let directory = "/tmp/openboard-return-\(UUID().uuidString)"
            do { try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: false) }
            catch { fatalError("Cannot create isolated drag fixture: \(error)") }
            return directory + "/store.sqlite"
        }
        #endif
        return ProcessInfo.processInfo.environment["APP_STORE"]
    }()

    /// Test runs (a store in /tmp) get their own, freshly cleared settings, so they never touch the user's.
    static let defaults: UserDefaults = {
        let defaults: UserDefaults
        if let testStore, isTemporary(testStore) {
            let suite = "com.igorsyrbu.openboard.test"
            defaults = UserDefaults(suiteName: suite) ?? .standard
            defaults.removePersistentDomain(forName: suite)
            // `APP_SET=cardStyle=solid,workLayout=list` starts a test run with other settings.
            for pair in (ProcessInfo.processInfo.environment["APP_SET"] ?? "").split(separator: ",") {
                let parts = pair.split(separator: "=", maxSplits: 1).map(String.init)
                if parts.count == 2 { defaults.set(parts[1], forKey: parts[0]) }
            }
        } else {
            defaults = .standard
        }
        SettingKey.registerDefaults(in: defaults)
        return defaults
    }()

    /// Test runs keep connector secrets in a file beside their store, never in the Keychain.
    static let storePath: String = {
        if testStore != nil { setenv("OPENBOARD_SECRETS", "file", 1) }
        return testStore ?? AppVariant.defaultStorePath
    }()

    static func seedIfAsked(_ store: ProjectStore) throws {
        guard ProcessInfo.processInfo.environment["APP_SEED"] == "1" else { return }
        guard isTest else {
            throw CoreError.InvalidInput(message: "Sample data is only written to a store in /tmp (set APP_STORE).")
        }
        try TestTools.seed(store)
    }

    /// Started on a store in /tmp: tests, seed data, and snapshots.
    static var isTest: Bool { testStore.map(isTemporary) ?? false }

    static func isTemporary(_ path: String) -> Bool {
        path.hasPrefix("/tmp/") || path.hasPrefix("/private/tmp/")
    }
}
