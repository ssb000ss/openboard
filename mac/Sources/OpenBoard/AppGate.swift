import AppKit
import LocalAuthentication
import OpenBoardCore
import SwiftUI

/// Stands between the window and the data: opens the store, and when it is protected keeps it closed
/// until the person unlocks it. The core holds the key (`StoreLock`); this decides when to ask for it
/// and when to lock again.
@Observable
final class AppGate {
    enum State {
        case ready(AppModel)
        case locked
        case failed(String)
    }

    static let shared = AppGate(storePath: Launch.storePath, defaults: Launch.defaults)

    private(set) var state = State.locked
    private(set) var isProtected = false
    /// Unlocking, or turning protection on or off, is under way.
    private(set) var isBusy = false
    /// Touch ID works on this Mac, and the key it unlocks with is there.
    private(set) var canUseTouchID = false
    /// The recovery key to show once, right after protection was turned on.
    private(set) var newProtection: Protection?
    /// The password sheet open in Settings.
    var passwordForm: PasswordPurpose?
    /// Unencrypted copies from turning protection on that are still beside the data.
    private(set) var unencryptedCopies: [String] = []
    /// Why locking didn't go as it should.
    private(set) var lockError: String?

    @ObservationIgnored private let core: StoreLock
    @ObservationIgnored private let storePath: String
    @ObservationIgnored let defaults: UserDefaults
    /// Closes the store shortly after the window locked. Unlocking waits for it.
    @ObservationIgnored private var closing: Task<Void, Never>?
    /// The work item being written when the app locked, to go on with after unlocking.
    @ObservationIgnored private var keptDraft: TaskDraft?
    @ObservationIgnored private var askedAtLaunch = false
    /// The Mac went to sleep while something was under way: lock when it is done.
    @ObservationIgnored private var locksWhenDone = false
    /// The data is being encrypted or decrypted, so the app shouldn't quit.
    @ObservationIgnored private(set) var isConverting = false
    @ObservationIgnored private var warnedAboutRecoveryKey = false

    private init(storePath: String, defaults: UserDefaults) {
        core = StoreLock(path: storePath)
        self.storePath = storePath
        self.defaults = defaults
        openIfUnprotected()
        watchForLocking()
    }

    var model: AppModel? {
        guard case .ready(let model) = state else { return nil }
        return model
    }

    var canLock: Bool { isProtected && model != nil && !isBusy }

    // MARK: Unlocking

    func unlock(password: String) async throws {
        let core = core
        try await open { try core.unlock(password: password) }
        rememberForTouchID()
    }

    func recover(recoveryKey: String, newPassword: String) async throws {
        let core = core
        try await open { try core.recover(recoveryKey: recoveryKey, newPassword: newPassword) }
        rememberForTouchID()
    }

    /// Asks for a finger. Quietly does nothing when the person cancels or chooses the password.
    func unlockWithTouchID() async throws {
        guard !isBusy, canUseTouchID, try await Self.confirmWithTouchID(String(localized: "unlock your data")) else { return }
        let core = core
        try await open {
            guard let store = try core.unlockRemembered() else {
                throw CoreError.InvalidInput(message: String(localized: "Touch ID needs your password once more. That happens after an update."))
            }
            return store
        }
    }

    /// Touch ID once by itself when the app starts; later the person presses the button.
    func unlockAtLaunch() async throws {
        guard !askedAtLaunch else { return }
        askedAtLaunch = true
        try await unlockWithTouchID()
    }

    private func open(_ unlock: @escaping @Sendable () throws -> ProjectStore) async throws {
        guard !isBusy, model == nil else { return }
        isBusy = true
        defer { finishBusy() }
        await closing?.value
        // The password takes a moment to check on purpose.
        let store = try await Task.detached { try unlock() }.value
        show(store)
    }

    private func finishBusy() {
        isBusy = false
        guard locksWhenDone else { return }
        locksWhenDone = false
        lock()
    }

    private func openIfUnprotected() {
        do {
            isProtected = try core.isProtected()
            if isProtected {
                do {
                    try core.cleanUp()
                } catch {
                    lockError = String(localized: "Something left from the last run couldn’t be removed: \(error.userMessage)")
                }
                state = .locked
                refreshTouchID()
            } else {
                let store = try core.open()
                try Launch.seedIfAsked(store)
                show(store)
            }
        } catch {
            state = .failed(error.userMessage)
        }
    }

    private func show(_ store: ProjectStore) {
        let model = AppModel(store: store, storePath: storePath, defaults: defaults)
        model.taskDraft = keptDraft
        keptDraft = nil
        lockError = nil
        state = .ready(model)
        refreshCopies()
        keepOpenedFilesOutOfBackups()
        if let problem = core.takeFilesError() { model.errorMessage = CoreText.localized(problem) }
        if isProtected, newProtection == nil, !warnedAboutRecoveryKey, defaults.bool(forKey: SettingKey.recoveryKeyUnsaved) {
            warnedAboutRecoveryKey = true
            model.errorMessage = String(localized: "OpenBoard closed before you saved your recovery key. To get a new one, turn protection off and on again in Settings › Security.")
        }
        if !Launch.isTest { Backups.runIfDue(model: model) }
    }

    // MARK: Locking

    func lock() {
        guard canLock, let model else { return }
        // Fields save what was typed when they lose the keyboard or leave the window, so the store
        // closes a moment after the window locked.
        for window in NSApp.windows { window.makeFirstResponder(nil) }
        model.secrets.lockAll()
        keptDraft = model.draftBeingEdited
        passwordForm = nil
        state = .locked
        AttachmentThumbnailCache.removeAll()
        refreshTouchID()
        let previous = closing
        closing = Task {
            await previous?.value
            try? await Task.sleep(for: .milliseconds(200))
            await close(model)
        }
    }

    /// The Mac sleeps once this returns, so the store closes here and not a moment later.
    private func lockBeforeSleep() {
        guard !isBusy else {
            locksWhenDone = true
            return
        }
        guard canLock else { return }
        lock()
        // Fields save as they leave the window.
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.2))
        do { try core.lock() } catch { report(error) }
    }

    private func report(_ error: any Error) {
        lockError = String(localized: "The data is locked, but its key couldn’t be removed from the Keychain: \(error.userMessage)")
    }

    private func close(_ model: AppModel) async {
        await model.shutDown()
        let core = core
        do {
            try await Task.detached { try core.lock() }.value
        } catch {
            report(error)
        }
    }

    private func watchForLocking() {
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated {
                let gate = AppGate.shared
                if gate.defaults.bool(forKey: SettingKey.lockOnSleep) { gate.lockBeforeSleep() }
            }
        }
        let core = core
        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: nil
        ) { _ in
            // Nothing is left to tell the person here, and agents are refused once the app is gone.
            try? core.lock()
        }
        Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                self?.lockIfIdle()
            }
        }
    }

    private func lockIfIdle() {
        guard let limit = defaults.choice(SettingKey.autoLock, default: AutoLock.standard).seconds else { return }
        lockIfIdle(after: limit)
    }

    func lockIfIdle(after limit: Double) {
        guard canLock, newProtection == nil, let anyInput = CGEventType(rawValue: ~0) else { return }
        let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyInput)
        if idle >= limit { lock() }
    }

    // MARK: Protection

    /// Encrypts the data and opens it again. The recovery key then waits in `newProtection`.
    func protect(password: String, touchID: Bool) async throws {
        try await reopening {
            let protection = try $0.protect(password: password)
            // Kept before anything else can fail: it can't be shown again.
            await self.keep(protection)
            return try $0.unlock(password: password)
        }
        defaults.set(touchID, forKey: SettingKey.unlockWithTouchID)
        rememberForTouchID()
    }

    func unprotect(password: String) async throws {
        try await reopening {
            try $0.unprotect(password: password)
            return try $0.open()
        }
        defaults.set(false, forKey: SettingKey.recoveryKeyUnsaved)
    }

    func changePassword(from old: String, to new: String) async throws {
        let core = core
        try await Task.detached { try core.changePassword(old: old, new: new) }.value
    }

    private func keep(_ protection: Protection) {
        newProtection = protection
        defaults.set(true, forKey: SettingKey.recoveryKeyUnsaved)
    }

    /// Attachments someone opens are copied to this folder unencrypted until the app locks. Time Machine
    /// shouldn't keep them longer than that.
    private func keepOpenedFilesOutOfBackups() {
        guard let path = core.openedFiles() else { return }
        var folder = URL(fileURLWithPath: path, isDirectory: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        do {
            try folder.setResourceValues(values)
        } catch {
            NSLog("Couldn't keep %@ out of backups: %@", path, error.localizedDescription)
        }
    }

    private func refreshCopies() {
        // Only a reminder in Settings, so a folder that can't be listed shows none.
        unencryptedCopies = isProtected ? (try? core.unencryptedCopies()) ?? [] : []
    }

    func deleteUnencryptedCopies() throws {
        defer { refreshCopies() }
        for copy in unencryptedCopies { try FileManager.default.removeItem(atPath: copy) }
    }

    /// The person has the recovery key and decided about the unencrypted copies.
    func finishProtection(deletingCopy: Bool) throws {
        guard let protection = newProtection else { return }
        if deletingCopy {
            for copy in protection.unencryptedCopies where FileManager.default.fileExists(atPath: copy) {
                try FileManager.default.removeItem(atPath: copy)
            }
        }
        newProtection = nil
        defaults.set(false, forKey: SettingKey.recoveryKeyUnsaved)
        refreshCopies()
    }

    /// Runs a change that needs the store closed. When it fails, the store opens as it was.
    private func reopening(_ change: @escaping @Sendable (StoreLock) async throws -> ProjectStore) async throws {
        guard !isBusy, let model else { return }
        isBusy = true
        isConverting = true
        defer {
            isConverting = false
            finishBusy()
        }
        for window in NSApp.windows { window.makeFirstResponder(nil) }
        keptDraft = model.draftBeingEdited
        state = .locked
        try? await Task.sleep(for: .milliseconds(200))
        await model.shutDown()
        let core = core
        do {
            let store = try await Task.detached { try await change(core) }.value
            isProtected = try core.isProtected()
            show(store)
        } catch {
            isProtected = (try? core.isProtected()) ?? isProtected
            // Refused before anything changed (a wrong password): the core still has it open.
            if let store = try? core.open() { show(store) } else { openIfUnprotected() }
            throw error
        }
    }

    // MARK: Touch ID

    static var hasTouchID: Bool {
        // Never in a test run: it would ask the person at the Mac for a finger.
        !Launch.isTest && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    func setTouchID(_ isOn: Bool) throws {
        if isOn { try core.remember() } else { try core.forget() }
        defaults.set(isOn, forKey: SettingKey.unlockWithTouchID)
    }

    /// Why the `openboard` command and agents can't get in although the app is unlocked.
    var agentsError: String? { model == nil ? nil : core.agentsError() }

    private func refreshTouchID() {
        canUseTouchID = defaults.bool(forKey: SettingKey.unlockWithTouchID) && Self.hasTouchID && core.isRemembered()
    }

    /// After an update the Keychain doesn't give the old build's key to the new one, so save it again.
    private func rememberForTouchID() {
        guard defaults.bool(forKey: SettingKey.unlockWithTouchID), !core.isRemembered() else { return }
        do {
            try core.remember()
        } catch {
            model?.errorMessage = String(localized: "Touch ID can’t unlock OpenBoard: \(error.userMessage)")
        }
    }

    private static func confirmWithTouchID(_ reason: String) async throws -> Bool {
        let context = LAContext()
        // No button of its own for the password: the field is right there.
        context.localizedFallbackTitle = ""
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        } catch let error as LAError where [.userCancel, .systemCancel, .appCancel, .userFallback].contains(error.code) {
            return false
        }
    }
}

/// How long the Mac may sit unused before the app locks.
enum AutoLock: String, CaseIterable, Identifiable {
    case minute, fiveMinutes, quarterHour, hour, never
    static let standard = AutoLock.quarterHour

    var id: Self { self }

    var title: String {
        switch self {
        case .minute: String(localized: "After 1 minute")
        case .fiveMinutes: String(localized: "After 5 minutes")
        case .quarterHour: String(localized: "After 15 minutes")
        case .hour: String(localized: "After 1 hour")
        case .never: String(localized: "Never")
        }
    }

    var seconds: Double? {
        switch self {
        case .minute: 60
        case .fiveMinutes: 5 * 60
        case .quarterHour: 15 * 60
        case .hour: 60 * 60
        case .never: nil
        }
    }
}
