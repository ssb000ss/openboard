import AppKit
import OpenBoardCore
import SwiftUI

/// What opens over the window from the Secrets tab. One at a time, like everything else (`AppModel.opened`).
enum SecretsDialog: Identifiable {
    case edit(VaultEntry, projectID: String)
    case changePassword
    /// The KeePass file at `path`, or one still to choose.
    case importKeePass(path: String?, projectID: String)
    /// A new group in `parent`, or a new name for the group `path`.
    case newGroup(parent: String, projectID: String)
    case renameGroup(path: String, projectID: String)
    case deleteEntry(VaultEntry, projectID: String)
    case deleteGroup(path: String, projectID: String)
    case forgetPast(VaultEntry, projectID: String)

    var id: String {
        switch self {
        case .edit(let entry, _): "edit-\(entry.id)"
        case .changePassword: "password"
        case .importKeePass: "import"
        case .newGroup(let parent, _): "new-\(parent)"
        case .renameGroup(let path, _): "rename-\(path)"
        case .deleteEntry(let entry, _): "delete-\(entry.id)"
        case .deleteGroup(let path, _): "delete-group-\(path)"
        case .forgetPast(let entry, _): "forget-\(entry.id)"
        }
    }

    var isSheet: Bool {
        switch self {
        case .edit, .changePassword, .importKeePass, .newGroup, .renameGroup: true
        case .deleteEntry, .deleteGroup, .forgetPast: false
        }
    }
}

/// The projects' secrets. One password, or Touch ID, opens the vaults of all projects (`core/src/vault`); the
/// store, search, exports, and agents never see what is in one. They lock together after two minutes without
/// input in the app, when the screen locks or the Mac sleeps, and with the app.
@Observable
final class Secrets {
    /// An open vault, and what its page shows. Locking drops all of it.
    struct Opened {
        var vault: Vault
        /// Without their secrets: those are read one at a time, when shown or copied.
        var entries: [VaultEntry] = []
        var groups: [String] = []
        /// The chosen group; nil shows every entry.
        var group: String?
        var entryID: String?
        var query = ""

        var entry: VaultEntry? { entries.first { $0.id == entryID } }

        /// The entries of the chosen group and of those in it, narrowed by the search.
        var shown: [VaultEntry] {
            let words = query.split(separator: " ")
            return entries.filter { entry in
                let text = ([entry.title, entry.group, entry.notes] + entry.fields.map(\.value)).joined(separator: "\n")
                return (group.map { entry.group == $0 || entry.group.hasPrefix($0 + "/") } ?? true)
                    && words.allSatisfy { text.localizedStandardContains($0) }
            }
        }
    }

    static let lockAfter: TimeInterval = 2 * 60
    /// While an entry is being written, so what was typed isn't lost to a look at another window.
    static let lockAfterWhileEditing: TimeInterval = 10 * 60

    /// The key to all vaults, while they are open.
    private(set) var vaults: Vaults?
    /// The vaults whose page was shown since then.
    private(set) var opened: [String: Opened] = [:]
    /// Whether there is a password for all projects, and what each project has.
    private(set) var shared: VaultsStatus?
    private(set) var status: [String: VaultStatus] = [:]
    /// A new recovery key, shown while the secrets are open until the person says it is saved.
    private(set) var recoveryKey: String?
    /// The person hasn't said they saved the recovery key, also after the app was closed and the key itself
    /// is gone.
    private(set) var isKeyUnsaved: Bool
    /// Touch ID works on this Mac, and the key it opens the secrets with is there.
    var canUseTouchID = false
    /// A password is being checked or set, which takes a moment on purpose.
    private(set) var isBusy = false

    @ObservationIgnored private let store: ProjectStore
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let screenLock = ScreenLock()
    @ObservationIgnored private var lockings = 0
    /// The person closed the Touch ID prompt, so it comes only when asked for.
    @ObservationIgnored private var declinedTouchID = false
    @ObservationIgnored private var lastInput = Date.now
    @ObservationIgnored private var inputMonitor: Any?
    @ObservationIgnored private var watching: Task<Void, Never>?
    @ObservationIgnored private var observers: [(NotificationCenter, any NSObjectProtocol)] = []
    /// Whether an entry is being written, and what closes it (`AppModel.secretsDialog`).
    @ObservationIgnored var isEditing: () -> Bool = { false }
    @ObservationIgnored var closeDialog: () -> Void = {}
    @ObservationIgnored var report: (any Error) -> Void = { _ in }

    init(store: ProjectStore, defaults: UserDefaults) {
        self.store = store
        self.defaults = defaults
        isKeyUnsaved = defaults.bool(forKey: SettingKey.secretsKeyUnsaved)
        let workspace = NSWorkspace.shared.notificationCenter
        observe(workspace, NSWorkspace.willSleepNotification)
        observe(workspace, NSWorkspace.screensDidSleepNotification)
        observe(workspace, NSWorkspace.sessionDidResignActiveNotification)
        screenLock.locked = { [weak self] in self?.lockAll() }
        observe(.default, NSApplication.willTerminateNotification)
    }

    private func observe(_ center: NotificationCenter, _ name: Notification.Name) {
        observers.append((center, center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lockAll() }
        }))
    }

    // MARK: Opening

    /// What the project's page shows first: what is in its vault when the secrets are open, or else Touch ID.
    func arrive(at projectID: String) async throws {
        try refreshStatus(of: projectID)
        if vaults != nil { return try openVault(of: projectID) }
        if canUseTouchID, !declinedTouchID { try await unlockWithTouchID(projectID) }
    }

    private func refreshStatus(of projectID: String) throws {
        shared = try store.vaultsStatus()
        status[projectID] = try store.vaultStatus(projectId: projectID)
        canUseTouchID = usesTouchID && store.vaultsAreRemembered()
    }

    /// Sets the password for all projects.
    func create(_ projectID: String, password: String, keyFile: String?) async throws {
        try await open(projectID) { store in
            let new = try store.createVaults(password: password, keyFile: keyFile)
            return (new.vaults, new.recoveryKey)
        }
    }

    /// Sets the password for all projects, starting from one whose vault has a password of its own.
    func create(from projectID: String, access: VaultAccess, password: String, keyFile: String?) async throws {
        try await open(projectID) { store in
            let new = try store.createVaultsFrom(projectId: projectID, access: access, password: password, keyFile: keyFile)
            return (new.vaults, new.recoveryKey)
        }
    }

    func unlock(_ projectID: String, password: String, keyFile: String?) async throws {
        try await open(projectID) { (try $0.openVaults(password: password, keyFile: keyFile), nil) }
    }

    func recover(_ projectID: String, recoveryKey: String, newPassword: String, keyFile: String?) async throws {
        try await open(projectID) { store in
            let new = try store.recoverVaults(recoveryKey: recoveryKey, newPassword: newPassword, newKeyFile: keyFile)
            return (new.vaults, new.recoveryKey)
        }
    }

    /// Asks for a finger. Quietly does nothing when the person cancels or chooses the password.
    func unlockWithTouchID(_ projectID: String) async throws {
        guard !isBusy, vaults == nil, canUseTouchID else { return }
        isBusy = true
        let lockings = lockings
        let confirmed: Bool
        do {
            defer { isBusy = false }
            confirmed = try await AppGate.confirmWithTouchID(String(localized: "open your secrets"))
        }
        guard confirmed else { return declinedTouchID = true }
        // The app or the Mac may have locked while the prompt was there.
        guard lockings == self.lockings else { return }
        try await open(projectID) { store in
            guard let vaults = try store.openRememberedVaults() else {
                throw CoreError.InvalidInput(message: String(localized: "Touch ID needs your password once more. That happens after an update."))
            }
            return (vaults, nil)
        }
    }

    private func open(
        _ projectID: String, _ work: @escaping @Sendable (ProjectStore) throws -> (Vaults, String?)
    ) async throws {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        let (store, lockings) = (store, lockings)
        let (vaults, recoveryKey) = try await Task.detached { try work(store) }.value
        // Kept even when they have to lock again: it shows after unlocking.
        if let recoveryKey { keep(recoveryKey) }
        guard lockings == self.lockings else {
            vaults.lock()
            return try refreshStatus(of: projectID)
        }
        self.vaults = vaults
        declinedTouchID = false
        startWatching()
        try refreshStatus(of: projectID)
        rememberForTouchID()
        try openVault(of: projectID)
    }

    /// Shows what is in the project's vault. One that still has its own password waits for it (`adopt`).
    private func openVault(of projectID: String) throws {
        guard let vaults, opened[projectID] == nil, status[projectID]?.hasOwnPassword == false else { return }
        opened[projectID] = Opened(vault: try store.projectVault(vaults: vaults, projectId: projectID))
        try reload(projectID)
        try refreshStatus(of: projectID)
    }

    /// Moves a vault that still has a password of its own to the shared one.
    func adopt(_ projectID: String, access: VaultAccess) async throws {
        guard !isBusy, let vaults else { return }
        isBusy = true
        defer { isBusy = false }
        let (store, lockings) = (store, lockings)
        let vault = try await Task.detached {
            try store.adoptVault(vaults: vaults, projectId: projectID, access: access)
        }.value
        try refreshStatus(of: projectID)
        guard lockings == self.lockings else { return vault.lock() }
        opened[projectID] = Opened(vault: vault)
        try reload(projectID)
    }

    func changePassword(
        from old: String, keyFile oldKeyFile: String?, to new: String, keyFile newKeyFile: String?
    ) async throws {
        guard !isBusy, let vaults else { return }
        isBusy = true
        defer { isBusy = false }
        let lockings = lockings
        let recoveryKey = try await Task.detached {
            try vaults.changePassword(oldPassword: old, oldKeyFile: oldKeyFile, newPassword: new, newKeyFile: newKeyFile)
        }.value
        keep(recoveryKey)
        shared = try store.vaultsStatus()
        guard lockings == self.lockings else { return }
        // Every vault has a new key.
        for id in opened.keys {
            opened[id]?.vault.lock()
            do {
                opened[id]?.vault = try store.projectVault(vaults: vaults, projectId: id)
            } catch {
                opened[id] = nil
                // A deleted project has none any more.
                if (try? store.vaultStatus(projectId: id).exists) != false { report(error) }
            }
        }
        rememberForTouchID()
        canUseTouchID = usesTouchID && store.vaultsAreRemembered()
    }

    // MARK: Touch ID

    /// With a key file it would open the secrets without the file, so not then.
    private var usesTouchID: Bool {
        defaults.bool(forKey: SettingKey.secretsTouchID) && AppGate.hasTouchID && shared?.needsKeyFile != true
    }

    /// Once the password was given. After an update the Keychain doesn't give the old build's key to the new
    /// one, so it is saved again.
    private func rememberForTouchID() {
        guard usesTouchID, let vaults, !store.vaultsAreRemembered() else { return }
        do { try vaults.remember() } catch { report(error) }
    }

    func setTouchID(_ isOn: Bool) throws {
        if !isOn { try store.forgetVaults() }
        defaults.set(isOn, forKey: SettingKey.secretsTouchID)
        rememberForTouchID()
        canUseTouchID = usesTouchID && store.vaultsAreRemembered()
    }

    func importKeePass(_ projectID: String, path: String, password: String, keyFile: String?) async throws -> KeePassImport {
        guard !isBusy, let vault = opened[projectID]?.vault else { throw CoreError.Locked }
        isBusy = true
        defer { isBusy = false }
        let names = KeePassNames.localized
        let result = try await Task.detached {
            try vault.importKeepass(path: path, password: password, keyFile: keyFile, names: names)
        }.value
        try reload(projectID)
        return result
    }

    private func keep(_ recoveryKey: String) {
        self.recoveryKey = recoveryKey
        setKeyUnsaved(true)
    }

    func recoveryKeySaved() {
        recoveryKey = nil
        setKeyUnsaved(false)
    }

    private func setKeyUnsaved(_ isUnsaved: Bool) {
        isKeyUnsaved = isUnsaved
        defaults.set(isUnsaved, forKey: SettingKey.secretsKeyUnsaved)
    }

    // MARK: Entries

    /// Runs a change of an open vault and shows what is in it then.
    @discardableResult
    func change<T>(_ projectID: String, _ change: (Vault) throws -> T) throws -> T {
        guard let vault = opened[projectID]?.vault else { throw CoreError.Locked }
        let result = try change(vault)
        try reload(projectID)
        return result
    }

    private func reload(_ projectID: String) throws {
        guard var next = opened[projectID] else { return }
        next.entries = try next.vault.entries()
        next.groups = try next.vault.groups()
        if let group = next.group, !next.groups.contains(group) { next.group = nil }
        if next.entry == nil { next.entryID = nil }
        opened[projectID] = next
    }

    func select(entry id: String?, in projectID: String) { opened[projectID]?.entryID = id }

    func select(group: String?, in projectID: String) {
        opened[projectID]?.group = group
        if let next = opened[projectID], !next.shown.contains(where: { $0.id == next.entryID }) {
            opened[projectID]?.entryID = nil
        }
    }

    func search(_ query: String, in projectID: String) { opened[projectID]?.query = query }

    // MARK: Locking

    func lockAll() {
        // Also stops them when they are being opened now.
        lockings += 1
        SecretClipboard.clear()
        guard let vaults else { return }
        closeDialog()
        for next in opened.values { next.vault.lock() }
        vaults.lock()
        (self.vaults, opened) = (nil, [:])
        stopWatching()
        // What was written since the last copy, whether or not a daily backup is due.
        do { try store.backUpVaults() } catch { report(error) }
    }

    /// Before the model goes away.
    func shutDown() {
        lockAll()
        for (center, observer) in observers { center.removeObserver(observer) }
        observers = []
    }

    private func startWatching() {
        lastInput = .now
        guard watching == nil else { return }
        // Only input to this app counts: secrets nobody looks at shouldn't stay open behind other windows.
        inputMonitor = NSEvent.addLocalMonitorForEvents(matching: .any) { [weak self] event in
            self?.lastInput = .now
            return event
        }
        watching = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                self?.lockIfIdle()
            }
        }
    }

    private func stopWatching() {
        watching?.cancel()
        watching = nil
        if let inputMonitor { NSEvent.removeMonitor(inputMonitor) }
        inputMonitor = nil
    }

    func lockIfIdle(now: Date = .now) {
        let limit = isEditing() ? Self.lockAfterWhileEditing : Self.lockAfter
        guard !isBusy, now.timeIntervalSince(lastInput) >= limit else { return }
        lockAll()
    }
}

/// Says when the screen locks, also while the app is behind others: there the system holds such notices
/// back unless asked not to.
private final class ScreenLock: NSObject {
    var locked: () -> Void = {}

    override init() {
        super.init()
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(screenLocked), name: Notification.Name("com.apple.screenIsLocked"),
            object: nil, suspensionBehavior: .deliverImmediately
        )
    }

    @objc private func screenLocked() { locked() }
}

/// Copies secrets so that they don't stay: gone after 20 seconds, never on the person's other devices, and
/// marked so clipboard managers leave them out.
enum SecretClipboard {
    static let kept: TimeInterval = 20
    private static var copied: (board: NSPasteboard, change: Int)?
    private static var clearing: Task<Void, Never>?

    static func copy(_ value: String, to board: NSPasteboard = .general, for time: TimeInterval = kept) {
        clearing?.cancel()
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(value, forType: .string)
        for type in ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"] {
            board.setString("", forType: NSPasteboard.PasteboardType(type))
        }
        copied = (board, board.changeCount)
        clearing = Task {
            try? await Task.sleep(for: .seconds(time))
            if !Task.isCancelled { clear() }
        }
    }

    /// Empties the clipboard unless something else was copied since.
    static func clear() {
        defer { copied = nil }
        guard let copied, copied.change == copied.board.changeCount else { return }
        copied.board.clearContents()
    }
}

// MARK: How entries look

extension VaultKind: CaseIterable {
    public static let allCases: [VaultKind] = [.login, .apiKey, .sshKey, .server, .database, .other]

    var title: String {
        switch self {
        case .login: String(localized: "Login")
        case .apiKey: String(localized: "API Key")
        case .sshKey: String(localized: "SSH Key")
        case .server: String(localized: "Server")
        case .database: String(localized: "Database")
        case .other: String(localized: "Other Secret")
        }
    }

    var symbol: String {
        switch self {
        case .login: "person.crop.circle"
        case .apiKey: "curlybraces"
        case .sshKey: "terminal"
        case .server: "server.rack"
        case .database: "cylinder.split.1x2"
        case .other: "key"
        }
    }

    /// The fields a new entry of this kind starts with. Their names are the person's data from then on.
    var newFields: [VaultField] {
        let user = VaultField.new(String(localized: "Username"), .text)
        let password = VaultField.new(String(localized: "Password"), .secret)
        let address = VaultField.new(String(localized: "Address"), .text)
        return switch self {
        case .login: [user, password, .new(String(localized: "Website"), .text)]
        case .apiKey: [.new(String(localized: "Key"), .secret), address]
        case .sshKey:
            [user, address, .new(String(localized: "Private key"), .secret), .new(String(localized: "Passphrase"), .secret)]
        case .server: [address, user, password]
        case .database: [address, .new(String(localized: "Database name"), .text), user, password]
        case .other: [.new(String(localized: "Secret"), .secret)]
        }
    }
}

extension VaultField {
    /// The id is only for the form: the core gives a new field its own.
    static func new(_ name: String, _ kind: VaultFieldKind) -> VaultField {
        VaultField(id: UUID().uuidString, name: name, value: "", kind: kind)
    }
}

extension VaultEntry {
    static func new(in group: String) -> VaultEntry {
        VaultEntry(id: "", kind: .login, title: "", group: group, notes: "", fields: VaultKind.login.newFields, updatedAt: 0)
    }

    /// The line under the title in lists: the first plain value.
    var subtitle: String {
        fields.first { $0.kind == .text && !$0.value.isEmpty }?.value ?? kind.title
    }
}

/// `Servers/Production` is the group Production in Servers.
enum GroupPath {
    static func name(_ path: String) -> String { path.split(separator: "/").last.map(String.init) ?? path }
    static func parent(_ path: String) -> String { path.split(separator: "/").dropLast().joined(separator: "/") }
    static func depth(_ path: String) -> Int { path.split(separator: "/").count - 1 }
    static func shown(_ path: String) -> String { path.split(separator: "/").joined(separator: " › ") }
    static func child(_ name: String, of parent: String) -> String { parent.isEmpty ? name : parent + "/" + name }
}
