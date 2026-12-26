#if TEST_TOOLS
import AppKit
import OpenBoardCore
import SwiftUI

/// With `APP_SECRETS_CHECK=<folder>`, sets up a project's secrets, fills, locks, and opens them, as a person
/// would. Logs `SECRETS` lines, saves `secrets-*.png`, and exits with status 1 on a failure.
enum SecretsChecks {
    private static let password = "correct horse battery"
    private static let ownPassword = "its own password"
    private static let marker = "Only-this-check-writes-it"
    private static var isRunning = false

    static func runIfRequested() {
        guard let folder = ProcessInfo.processInfo.environment["APP_SECRETS_CHECK"], !isRunning else { return }
        guard Launch.isTest else {
            SnapshotRunner.log("SECRETS refused: set APP_STORE to a path in /tmp")
            exit(1)
        }
        isRunning = true
        LockChecks.output = URL(fileURLWithPath: folder, isDirectory: true)
        try? FileManager.default.createDirectory(at: LockChecks.output, withIntermediateDirectories: true)
        Task {
            await run()
            SnapshotRunner.log("SECRETS done, \(SnapshotRunner.failures) failures")
            exit(SnapshotRunner.failures == 0 ? 0 : 1)
        }
    }

    private static func run() async {
        try? await Task.sleep(for: .seconds(1))
        guard let main = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }),
              let model = AppGate.shared.model, let project = model.projects.first
        else { return check(false, "no window or data") }
        model.destination = .project(project.id)
        model.projectTab = .secrets
        await LockChecks.pause()
        await setUp(model, project, main)
        await fill(model, project, main)
        await checkClipboard()
        await checkLocking(model, project, main)
        await checkImport(model, project, main)
        await checkDisk(model, project)
        await checkMoving(model, main)
        await checkAppLock(project)
    }

    private static func setUp(_ model: AppModel, _ project: Project, _ main: NSWindow) async {
        let secrets = model.secrets
        await capture(main, "setup")
        for (texts, what) in [(["short", "short"], "a short password"), ([password, "something else"], "two different passwords")] {
            LockChecks.fill(main, texts)
            await LockChecks.pause()
            LockChecks.pressReturn(in: main)
            await LockChecks.pause()
            await LockChecks.wait { !secrets.isBusy }
            check(secrets.shared?.exists == false, "\(what) is refused")
        }
        LockChecks.fill(main, [password, password])
        await LockChecks.pause()
        LockChecks.pressReturn(in: main)
        await LockChecks.wait { secrets.opened[project.id] != nil }
        await LockChecks.pause()
        check(secrets.opened[project.id] != nil && secrets.recoveryKey != nil, "a password makes a vault and a recovery key")
        check(model.openSecrets == nil, "the recovery key comes first")
        await capture(main, "recovery")
        secrets.lockIfIdle(now: .now + Secrets.lockAfter + 1)
        check(secrets.opened.isEmpty, "a recovery key on screen doesn't keep it open")
        try? await secrets.unlock(project.id, password: password, keyFile: nil)
        check(secrets.recoveryKey != nil, "and shows again after unlocking")
        check(Secrets(store: model.store, defaults: model.defaults).isKeyUnsaved, "a key that wasn't saved is remembered")
        secrets.recoveryKeySaved()
        await LockChecks.pause()
        await capture(main, "empty")
        let actions = NSHostingView(rootView: NoSecretsActions(model: model).fixedSize()).fittingSize.width
        check(actions > 0 && actions <= SecretsBrowser.listWidth - 24, "an empty list's buttons fit in it: \(Int(actions)) pt")
    }

    private static func entry(_ kind: VaultKind, _ title: String, _ group: String, _ values: [String]) -> VaultEntry {
        var entry = VaultEntry.new(in: group)
        (entry.kind, entry.title, entry.fields) = (kind, title, kind.newFields)
        for (index, value) in values.enumerated() { entry.fields[index].value = value }
        return entry
    }

    private static func fill(_ model: AppModel, _ project: Project, _ main: NSWindow) async {
        let secrets = model.secrets
        var github = entry(.login, "GitHub", "Services", ["octocat", marker, "https://github.com/login"])
        github.fields.append(.new("One-time code", .code))
        github.fields[3].value = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        github.notes = "Backup codes are in the safe."
        do {
            let id = try secrets.change(project.id) { vault in
                _ = try vault.save(entry: entry(.server, "Web server", "Servers/Production", ["10.0.0.5", "deploy", "x"]))
                _ = try vault.save(entry: entry(.database, "Orders", "Servers/Production", ["db.local:5432", "orders", "app", "x"]))
                _ = try vault.save(entry: entry(.sshKey, "Deploy key", "Servers", ["deploy", "web", "line 1\nline 2\nline 3", ""]))
                _ = try vault.save(entry: entry(.apiKey, "Payments", "Services", ["x", "https://api.example.com"]))
                try vault.addGroup(path: "Servers/Test")
                return try vault.save(entry: github)
            }
            secrets.select(entry: id, in: project.id)
            // A replaced password shows under Earlier Values.
            guard var full = try secrets.opened[project.id]?.vault.entry(id: id) else { return check(false, "no entry") }
            full.fields[1].value = marker + "-2"
            try secrets.change(project.id) { _ = try $0.save(entry: full) }
        } catch { return check(false, "saving: \(error.userMessage)") }
        await LockChecks.pause()
        check(secrets.opened[project.id]?.entry?.fields[1].value == "", "the page's entries hold no secrets")
        await capture(main, "entry")

        secrets.select(group: "Servers", in: project.id)
        check(secrets.opened[project.id]?.shown.count == 3 && secrets.opened[project.id]?.entryID == nil, "a group shows what is in its groups")
        await LockChecks.pause()
        await capture(main, "group")
        secrets.select(group: nil, in: project.id)
        secrets.search("orders 5432", in: project.id)
        check(secrets.opened[project.id]?.shown.map(\.title) == ["Orders"], "search finds plain fields")
        secrets.search(marker, in: project.id)
        check(secrets.opened[project.id]?.shown.isEmpty == true, "and not secrets")
        secrets.search("", in: project.id)

        // A passphrase typed letter by letter arrives whole.
        model.secretsDialog = .edit(entry(.sshKey, "Typed", "", []), projectID: project.id)
        await LockChecks.pause()
        let fields = SnapshotRunner.views(in: main.attachedSheet?.contentView, of: NSTextField.self)
        if let field = fields.last(where: { $0.isEditable && $0.stringValue.isEmpty && $0.placeholderString == String(localized: "Secret value") }) {
            main.attachedSheet?.makeFirstResponder(field)
            for letter in "abc" {
                (main.attachedSheet?.firstResponder as? NSTextView)?.insertText(String(letter), replacementRange: NSRange(location: NSNotFound, length: 0))
                try? await Task.sleep(for: .milliseconds(200))
            }
            check((main.attachedSheet?.firstResponder as? NSTextView)?.string == "abc", "a typed passphrase stays whole")
        } else { check(false, "no passphrase field") }
        model.secretsDialog = nil
        await LockChecks.pause()

        for title in ["GitHub", "Deploy key"] {
            guard let entry = secrets.opened[project.id]?.entries.first(where: { $0.title == title }) else { return check(false, "no \(title)") }
            secrets.select(entry: entry.id, in: project.id)
            model.editSecret(entry, in: project.id)
            await LockChecks.pause()
            if let sheet = main.attachedSheet { await capture(sheet, "editor-\(title == "GitHub" ? "login" : "ssh")") } else { check(false, "no editor") }
            model.secretsDialog = nil
            await LockChecks.pause()
        }
        model.secretsDialog = .changePassword
        await LockChecks.pause()
        if let sheet = main.attachedSheet { await capture(sheet, "password") } else { check(false, "no password sheet") }
        // One thing at a time over the window.
        model.isSearching = true
        check(model.secretsDialog == nil, "⌘K closes a sheet of this tab")
        model.isSearching = false
        await LockChecks.pause()

        let frame = main.frame
        for width in [880, 720] as [CGFloat] {
            main.setFrame(NSRect(x: frame.minX, y: frame.minY, width: width, height: frame.height), display: true)
            await LockChecks.pause()
            await capture(main, "narrow-\(Int(width))")
        }
        main.setFrame(frame, display: true)
    }

    /// On a clipboard of its own, so the person's stays as it is.
    private static func checkClipboard() async {
        let board = NSPasteboard(name: NSPasteboard.Name("openboard-check-\(UUID().uuidString)"))
        defer { board.releaseGlobally() }
        SecretClipboard.copy(marker, to: board, for: 0.5)
        check(board.string(forType: .string) == marker, "a secret is copied")
        check(board.types?.contains(NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")) == true, "and marked for clipboard managers")
        try? await Task.sleep(for: .seconds(1))
        check(board.string(forType: .string) == nil, "and gone after its time")
        SecretClipboard.copy(marker, to: board, for: 0.5)
        board.clearContents()
        board.setString("something else", forType: .string)
        try? await Task.sleep(for: .seconds(1))
        check(board.string(forType: .string) == "something else", "what was copied later stays")
        SecretClipboard.copy(marker, to: board)
        SecretClipboard.clear()
        check(board.string(forType: .string) == nil, "locking clears it at once")
    }

    private static func checkLocking(_ model: AppModel, _ project: Project, _ main: NSWindow) async {
        let secrets = model.secrets
        guard let vault = secrets.opened[project.id]?.vault else { return check(false, "no open vault") }
        secrets.lockIfIdle(now: .now + Secrets.lockAfter - 10)
        check(secrets.opened[project.id] != nil, "it stays open for two minutes")
        model.newSecret()
        secrets.lockIfIdle(now: .now + Secrets.lockAfter + 1)
        check(secrets.opened[project.id] != nil && model.secretsDialog != nil, "and longer while an entry is written")
        secrets.lockIfIdle(now: .now + Secrets.lockAfterWhileEditing + 1)
        check(secrets.opened.isEmpty && model.secretsDialog == nil, "then it locks and closes the entry")
        check((try? vault.entries()) == nil, "a locked vault answers nothing")
        await LockChecks.pause()
        await capture(main, "locked")
        // Test runs never ask for a finger, so only how it looks.
        secrets.canUseTouchID = true
        await LockChecks.pause()
        await capture(main, "touch-id")
        secrets.canUseTouchID = false

        LockChecks.fill(main, ["wrong password"])
        await LockChecks.pause()
        LockChecks.pressReturn(in: main)
        await LockChecks.pause()
        await LockChecks.wait { !secrets.isBusy }
        await LockChecks.pause()
        check(secrets.opened.isEmpty, "a wrong password doesn't open it")
        await capture(main, "wrong")
        LockChecks.fill(main, [password])
        await LockChecks.pause()
        LockChecks.pressReturn(in: main)
        await LockChecks.wait { secrets.opened[project.id] != nil }
        check(secrets.opened[project.id]?.entries.count == 5, "the password opens it with everything in it")
        await checkOtherProjects(model, project)

        // The app isn't protected here, so sleep must lock the secrets by itself.
        NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        check(secrets.opened.isEmpty, "sleep locks it")
        async let opening: Void = secrets.unlock(project.id, password: password, keyFile: nil)
        await LockChecks.wait { secrets.isBusy }
        secrets.lockAll()
        try? await opening
        check(secrets.opened.isEmpty, "locking while it opens keeps it locked")
    }

    /// The password was given once, so the other projects' secrets just open.
    private static func checkOtherProjects(_ model: AppModel, _ project: Project) async {
        let secrets = model.secrets
        guard let other = model.projects.first(where: { $0.id != project.id }) else { return check(false, "no second project") }
        model.destination = .project(other.id)
        model.projectTab = .secrets
        await LockChecks.wait { secrets.opened[other.id] != nil }
        check(secrets.opened[other.id]?.entries.isEmpty == true, "another project opens without a password, with nothing in it")
        do {
            try await secrets.changePassword(from: password, keyFile: nil, to: password + " 2", keyFile: nil)
            secrets.recoveryKeySaved()
            try secrets.change(other.id) { _ = try $0.save(entry: entry(.other, "Elsewhere", "", ["x"])) }
            try await secrets.changePassword(from: password + " 2", keyFile: nil, to: password, keyFile: nil)
            secrets.recoveryKeySaved()
        } catch { return check(false, "changing the password: \(error.userMessage)") }
        check(secrets.opened.count == 2 && secrets.opened[other.id]?.entries.count == 1, "a new password keeps both open")
        model.destination = .project(project.id)
        model.projectTab = .secrets
        await LockChecks.pause()
    }

    /// Vaults from before one password opened them all. The sample was written by version 0.5.0.
    private static func checkMoving(_ model: AppModel, _ main: NSWindow) async {
        let secrets = model.secrets
        let folder = URL(fileURLWithPath: Launch.storePath).deletingLastPathComponent().appendingPathComponent("Vaults")
        let samples = URL(fileURLWithPath: ProcessInfo.processInfo.environment["APP_KEEPASS_SAMPLES"] ?? "")
        let sample = samples.appendingPathComponent("own-password.obvault")
        let data = samples.appendingPathComponent("../../../../samples/sample-data.json").standardizedFileURL
        let id = "9ac2bd8f-6243-56a7-8500-843c00800509"
        let vault = folder.appendingPathComponent(id + ".obvault")
        guard let shown = model.projects.first else { return check(false, "no project") }
        do {
            _ = try model.store.importJson(json: String(contentsOf: data, encoding: .utf8), mode: .merge)
            model.reload()
            for step in ["adopt", "share"] {
                secrets.lockAll()
                model.destination = .project(shown.id)
                await LockChecks.pause()
                if step == "share" {
                    try FileManager.default.removeItem(at: folder)
                    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                } else {
                    try await secrets.unlock(shown.id, password: password, keyFile: nil)
                }
                try? FileManager.default.removeItem(at: vault)
                try FileManager.default.copyItem(at: sample, to: vault)
                model.destination = .project(id)
                model.projectTab = .secrets
                await LockChecks.pause()
                await capture(main, step)
                LockChecks.fill(main, [ownPassword])
                await LockChecks.pause()
                LockChecks.pressReturn(in: main)
                await LockChecks.wait { secrets.opened[id] != nil }
                check(secrets.opened[id]?.entries.map(\.title) == ["Server"], "a vault with its own password opens (\(step))")
                check((secrets.recoveryKey != nil) == (step == "share"), "with a new recovery key only when its password becomes the shared one")
                check(secrets.status[id]?.hasOwnPassword == false, "and has no password of its own then")
            }
            secrets.recoveryKeySaved()
            secrets.lockAll()
        } catch { check(false, "moving: \(error.userMessage)") }
    }

    /// Files KeePassXC reads too, from the core's tests (`APP_KEEPASS_SAMPLES`).
    private static func checkImport(_ model: AppModel, _ project: Project, _ main: NSWindow) async {
        let secrets = model.secrets
        guard let samples = ProcessInfo.processInfo.environment["APP_KEEPASS_SAMPLES"] else { return check(false, "no KeePass samples") }
        do { try await secrets.unlock(project.id, password: password, keyFile: nil) } catch { return check(false, "unlocking: \(error.userMessage)") }
        model.importSecrets()
        await LockChecks.pause()
        if let sheet = main.attachedSheet { await capture(sheet, "import") } else { check(false, "no import sheet") }
        model.secretsDialog = nil
        await LockChecks.pause()

        model.secretsDialog = .importKeePass(path: samples + "/keepass-3.1.kdbx", projectID: project.id)
        await LockChecks.pause()
        guard let sheet = main.attachedSheet else { return check(false, "no import sheet with a file") }
        for (text, count, name) in [("wrong", 5, "import-wrong"), ("old password", 6, "import-done")] {
            LockChecks.fill(sheet, [text])
            await LockChecks.pause()
            LockChecks.pressReturn(in: sheet)
            await LockChecks.pause()
            await LockChecks.wait { !secrets.isBusy }
            await LockChecks.pause()
            check(secrets.opened[project.id]?.entries.count == count, "the password “\(text)” leaves \(count) entries")
            await capture(sheet, name)
        }
        model.secretsDialog = nil
        await LockChecks.pause()

        do {
            let result = try await secrets.importKeePass(
                project.id, path: samples + "/keepassxc.kdbx", password: "sample password", keyFile: samples + "/keepassxc.keyx"
            )
            check(result.added == 5 && result.leftOut == ["Web: logo.png"], "a KeePassXC file with a key file comes in")
        } catch { check(false, "importing: \(error.userMessage)") }
        let imported = secrets.opened[project.id]?.entries.first { $0.title == "GitHub" && $0.group == "Web" }
        check(imported != nil && secrets.opened[project.id]?.groups.contains("Servers/Test - QA") == true, "with its groups")
        secrets.select(entry: imported?.id, in: project.id)
        await LockChecks.pause()
        await capture(main, "imported")
        secrets.lockAll()
    }

    private static func checkDisk(_ model: AppModel, _ project: Project) async {
        let folder = URL(fileURLWithPath: Launch.storePath).deletingLastPathComponent()
        check(Backups.backUp(model: model), "a backup is written")
        let files = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL } ?? []
        check(files.filter { $0.pathExtension == "obvault" }.count >= 2, "the vault and its backup are there")
        for text in [marker, "octocat", "Web server", "from 3.1", "r3covery", password] {
            let found = files.filter { (try? Data(contentsOf: $0))?.range(of: Data(text.utf8)) != nil }.map(\.lastPathComponent)
            check(found.isEmpty, "nothing on the disk shows \(text): \(found)")
        }
    }

    /// Locking the app locks the secrets, and protecting the data leaves them as they are.
    private static func checkAppLock(_ project: Project) async {
        let gate = AppGate.shared
        do {
            try await gate.protect(password: password, touchID: false)
            try gate.finishProtection(deletingCopy: true)
            guard let secrets = gate.model?.secrets else { return check(false, "no model") }
            try await secrets.unlock(project.id, password: ownPassword, keyFile: nil)
            let vault = secrets.opened[project.id]?.vault
            check(vault != nil, "secrets open in a protected store")
            gate.lock()
            check((try? vault?.entries()) == nil, "locking the app locks them")
        } catch { check(false, "protecting: \(error.userMessage)") }
    }

    private static func check(_ passed: Bool, _ what: String) {
        SnapshotRunner.check(passed, "SECRETS \(what)")
    }

    private static func capture(_ window: NSWindow, _ name: String) async {
        await LockChecks.capture(window, name, prefix: "secrets")
    }
}
#endif
