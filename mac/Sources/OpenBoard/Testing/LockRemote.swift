#if TEST_TOOLS
import AppKit

/// With `APP_LOCK_REMOTE=<folder>`, the app does what `tools/agents.py` writes to `command` there
/// (`protect`, `lock`, `unlock`, `quit`) and puts the outcome in `answer`: the check of what agents get
/// needs an app that locks when told to. It works on the lock screen too, unlike `LockChecks`.
enum LockRemote {
    private static let password = "correct horse"

    static func runIfRequested() {
        guard let path = ProcessInfo.processInfo.environment["APP_LOCK_REMOTE"] else { return }
        guard Launch.isTest, Launch.isTemporary(path) else {
            SnapshotRunner.log("LOCK refused: set APP_STORE and APP_LOCK_REMOTE to paths in /tmp")
            exit(1)
        }
        let folder = URL(fileURLWithPath: path, isDirectory: true)
        Task {
            answer("\(ProcessInfo.processInfo.processIdentifier)", in: folder)
            while true {
                try? await Task.sleep(for: .milliseconds(50))
                let file = folder.appending(path: "command")
                guard let command = try? String(contentsOf: file, encoding: .utf8) else { continue }
                try? FileManager.default.removeItem(at: file)
                do {
                    try await run(command)
                    answer("ok", in: folder)
                } catch {
                    answer(error.userMessage, in: folder)
                }
                if command == "quit" { NSApp.terminate(nil) }
            }
        }
    }

    private static func run(_ command: String) async throws {
        let gate = AppGate.shared
        switch command {
        case "protect":
            try await gate.protect(password: password, touchID: false)
            try gate.finishProtection(deletingCopy: true)
        case "unlock": try await gate.unlock(password: password)
        case "lock": gate.lock()
        default: break
        }
    }

    /// Atomic, so the reader never sees half of it.
    private static func answer(_ text: String, in folder: URL) {
        try? text.write(to: folder.appending(path: "answer"), atomically: true, encoding: .utf8)
    }
}
#endif
