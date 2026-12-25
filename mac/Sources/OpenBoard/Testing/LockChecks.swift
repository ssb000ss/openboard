#if TEST_TOOLS
import AppKit
import OpenBoardCore

/// With `APP_LOCK_CHECK=<folder>`, turns protection on through Settings, locks, unlocks, and turns it off
/// again, as a person would. Logs `LOCK` lines, saves `lock-*.png`, and exits with status 1 on a failure.
/// It runs apart from the views, which go away when the app locks.
enum LockChecks {
    private static let password = "correct horse"
    private static var isRunning = false
    private static var output = URL(fileURLWithPath: "/tmp")

    static func runIfRequested() {
        guard let folder = ProcessInfo.processInfo.environment["APP_LOCK_CHECK"], !isRunning else { return }
        guard Launch.isTest else {
            SnapshotRunner.log("LOCK refused: set APP_STORE to a path in /tmp")
            exit(1)
        }
        isRunning = true
        output = URL(fileURLWithPath: folder, isDirectory: true)
        try? FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
        Task {
            await run()
            SnapshotRunner.log("LOCK done, \(SnapshotRunner.failures) failures")
            try? AppGate.shared.setTouchID(false)
            exit(SnapshotRunner.failures == 0 ? 0 : 1)
        }
    }

    private static func run() async {
        let gate = AppGate.shared
        try? await Task.sleep(for: .seconds(1))
        guard let main = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }) else {
            return check(false, "no window")
        }
        check(await agent() == 0, "agents get in before protection")
        await turnOn(gate, main: main)
        await lockWhileWriting(gate, main: main)
        await unlock(gate, main: main)
        await sleep(gate)
        await turnOff(gate)
    }

    /// As the system does before the Mac sleeps: the store must be closed once the notification returns.
    private static func sleep(_ gate: AppGate) async {
        guard let store = gate.model?.store else { return check(false, "not unlocked before sleep") }
        NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        check(gate.model == nil, "sleep locks the window")
        check((try? store.projects(includeArchived: true)) == nil, "and closes the store before the Mac sleeps")
        check(await agent() == 1, "agents are refused after sleep")
        // Sleep while a password is being checked.
        async let unlocking: Void = gate.unlock(password: password)
        await wait { gate.isBusy }
        NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        try? await unlocking
        check(gate.model == nil, "sleep during unlocking locks when it is done")
        try? await gate.unlock(password: password)
        check(gate.model != nil && gate.lockError == nil, "it unlocks again")

        // Idle: any input is longer ago than this limit.
        gate.lockIfIdle(after: 0)
        check(gate.model == nil, "it locks after a time without input")
        try? await gate.unlock(password: password)
    }

    private static func turnOn(_ gate: AppGate, main: NSWindow) async {
        gate.defaults.set(SettingsTab.security.rawValue, forKey: SettingKey.settingsTab)
        await SnapshotRunner.openSettings()
        guard let settings = NSApp.windows.first(where: { $0 !== main && $0.isVisible && $0.canBecomeKey }) else {
            return check(false, "no Settings window")
        }
        await capture(settings, "settings-off")
        // Set, not clicked: the app stays behind other windows, where a click would only bring it forward.
        gate.passwordForm = .turnOn
        await pause()
        guard let form = settings.attachedSheet else { return check(false, "no password form") }
        fill(form, [password, "something else"])
        await capture(form, "form")
        pressReturn(in: form)
        await pause()
        check(!gate.isProtected && settings.attachedSheet != nil, "two different passwords are refused")
        fill(form, [password, password])
        await pause()
        pressReturn(in: form)
        await wait { gate.newProtection != nil && gate.model != nil }
        try? await Task.sleep(for: .seconds(1.5))
        check(gate.isProtected && gate.model != nil, "protection is on and the data is open")
        guard let protection = gate.newProtection else { return check(false, "no recovery key") }
        guard let sheet = settings.attachedSheet, sheet !== form else {
            return check(false, "the recovery key isn't on screen")
        }
        await capture(sheet, "recovery")
        pressReturn(in: sheet)
        await pause()
        check(gate.newProtection != nil, "Return doesn't pass over an unsaved key")
        check(FileManager.default.fileExists(atPath: protection.unencryptedCopy), "the unencrypted copy is kept until then")
        do { try gate.finishProtection(deletingCopy: false) } catch { check(false, "\(error)") }
        await pause()
        check(gate.unencryptedCopies == [protection.unencryptedCopy], "Settings lists the copy that was kept")
        await capture(settings, "settings-copy")
        do { try gate.deleteUnencryptedCopies() } catch { check(false, "\(error)") }
        check(gate.unencryptedCopies.isEmpty, "and no longer once it is deleted")
        check(!FileManager.default.fileExists(atPath: protection.unencryptedCopy), "the unencrypted copy is deleted")
        await pause()
        check(settings.attachedSheet == nil, "the recovery key is gone")
        await capture(settings, "settings-on")
        check(await agent() == 0, "agents get in while unlocked")
        settings.close()
    }

    private static func lockWhileWriting(_ gate: AppGate, main: NSWindow) async {
        guard let model = gate.model, let project = model.projects.first else { return check(false, "no data") }
        // A title still being typed in the panel is saved before the store closes.
        model.destination = .project(project.id)
        await pause()
        guard let task = model.tasks.first(where: { $0.archivedAt == nil }) else { return check(false, "no task") }
        model.selectedTaskID = task.id
        await pause()
        let fields = SnapshotRunner.views(in: main.contentView, of: NSTextField.self)
        if let field = fields.last(where: { $0.isEditable && $0.stringValue == task.title }) {
            main.makeFirstResponder(field)
            field.currentEditor()?.insertText("Typed before locking")
        } else {
            check(false, "no title field")
        }
        gate.lock()
        check(gate.model == nil, "the window locks at once")
        await wait { await agent() == 1 }
        check(await agent() == 1, "agents are refused while locked")
        check((try? model.store.projects(includeArchived: true)) == nil, "the old store can't be read")
        await pause()
        await capture(main, "screen")

        try? await gate.unlock(password: password)
        check(gate.model?.selectedTaskID == nil, "a new model after unlocking")
        let saved = gate.model?.tasks(forProject: project.id).first { $0.id == task.id }
        check(saved?.title == "Typed before locking", "the title was saved: \(saved?.title ?? "none")")

        // A new work item isn't saved yet, so it waits for the app to be unlocked.
        await pause()
        if let model = gate.model, let lane = model.lanes(forProject: project.id).first {
            model.taskDraft = TaskDraft(projectID: project.id, laneID: lane.id, title: "Half written")
        }
        await pause()
        gate.lock()
        await pause()
        check(main.attachedSheet == nil, "no sheet over the lock screen")
    }

    private static func unlock(_ gate: AppGate, main: NSWindow) async {
        fill(main, ["wrong password"])
        await pause()
        pressReturn(in: main)
        await wait { !gate.isBusy }
        await pause()
        check(gate.model == nil, "a wrong password doesn't unlock")
        await capture(main, "wrong-password")
        fill(main, [password])
        await pause()
        pressReturn(in: main)
        await wait { gate.model != nil }
        await pause()
        check(gate.model != nil, "the password unlocks")
        check(main.attachedSheet != nil && gate.model?.draftBeingEdited?.title == "Half written", "the draft is back")
        gate.model?.taskDraft = nil
        await pause()
        await capture(main, "unlocked")
    }

    private static func turnOff(_ gate: AppGate) async {
        do {
            try await gate.unprotect(password: "wrong password")
            check(false, "a wrong password turned protection off")
        } catch {
            check(gate.isProtected && gate.model != nil, "a wrong password keeps the app protected and open")
        }
        do {
            try await gate.unprotect(password: password)
            check(!gate.isProtected && gate.model?.projects.isEmpty == false, "protection is off and the data is there")
        } catch {
            check(false, "turning off: \(error.userMessage)")
        }
        check(await agent() == 0, "agents get in without protection")
    }

    // MARK: Helpers

    private static func check(_ passed: Bool, _ what: String) {
        SnapshotRunner.check(passed, "LOCK \(what)")
    }

    private static func pause() async { try? await Task.sleep(for: .milliseconds(700)) }

    private static func wait(_ condition: () async -> Bool) async {
        for _ in 0..<50 where await !condition() { try? await Task.sleep(for: .milliseconds(100)) }
    }

    private static func capture(_ window: NSWindow, _ name: String) async {
        for (mode, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            try? await Task.sleep(for: .milliseconds(400))
            SnapshotRunner.capture(window, to: output.appending(path: "lock-\(name)-\(mode).png"))
        }
    }

    /// The exit status of `openboard projects` on this store, run as an agent would.
    private static func agent() async -> Int32 {
        let process = Process()
        process.executableURL = Bundle.main.bundleURL.appending(path: "Contents/Helpers/openboard")
        process.arguments = ["projects", "--store", Launch.storePath]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        return await withCheckedContinuation { done in
            process.terminationHandler = { done.resume(returning: $0.terminationStatus) }
            do { try process.run() } catch { done.resume(returning: -1) }
        }
    }

    /// Types into the window's password fields, top to bottom.
    private static func fill(_ window: NSWindow, _ texts: [String]) {
        let fields = SnapshotRunner.views(in: window.contentView, of: NSSecureTextField.self)
            .sorted { $0.convert($0.bounds, to: nil).midY > $1.convert($1.bounds, to: nil).midY }
        guard fields.count == texts.count else { return check(false, "\(fields.count) password fields, not \(texts.count)") }
        for (field, text) in zip(fields, texts) {
            window.makeFirstResponder(field)
            field.currentEditor()?.selectAll(nil)
            field.currentEditor()?.insertText(text)
        }
    }

    private static func pressReturn(in window: NSWindow) {
        guard let event = NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: window.windowNumber, context: nil, characters: "\r", charactersIgnoringModifiers: "\r",
            isARepeat: false, keyCode: 36
        ) else { return }
        // As the app does with a real key press: shortcuts (the default button) first, then the focused field.
        if !window.performKeyEquivalent(with: event) { window.sendEvent(event) }
    }
}
#endif
