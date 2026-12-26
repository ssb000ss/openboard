import AppKit
import OpenBoardCore
import SwiftUI

/// Settings › Security: turning protection on and off, how to unlock, and when to lock.
struct SecuritySettings: View {
    let gate: AppGate
    @AppStorage(SettingKey.unlockWithTouchID) private var unlocksWithTouchID = true
    @AppStorage(SettingKey.autoLock) private var autoLock = AutoLock.standard
    @AppStorage(SettingKey.lockOnSleep) private var locksOnSleep = true
    @AppStorage(SettingKey.secretsTouchID) private var opensSecretsWithTouchID = true
    @ViewState private var problem: String?
    @ViewState private var isDeletingCopies = false

    var body: some View {
        Form {
            if gate.isProtected {
                protectedSections
            } else {
                Section {
                    LabeledContent(SettingEntry.protection.title) {
                        Button("Turn On…") { gate.passwordForm = .turnOn }
                            .disabled(gate.model == nil)
                    }
                    .settingAnchor(.protection)
                } footer: {
                    Text("Encrypts your projects, tasks, attached files, and backups on this Mac and asks for a password to open them.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if AppGate.hasTouchID { secretsSection }
        }
        .formStyle(.grouped)
        .sheet(item: Bindable(gate).passwordForm) { PasswordForm(gate: gate, purpose: $0) }
        .alert("Something Went Wrong", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
            Button("OK") {}
        } message: {
            Text(problem ?? "")
        }
    }

    private var secretsSection: some View {
        Section {
            Toggle(SettingEntry.secretsTouchID.title, isOn: Binding(
                get: { opensSecretsWithTouchID },
                set: { isOn in
                    do { try gate.model?.secrets.setTouchID(isOn) } catch { problem = error.userMessage }
                }
            ))
            .disabled(gate.model == nil)
            .settingAnchor(.secretsTouchID)
        } footer: {
            Text("Works after you open them with the password once. If they need a key file too, Touch ID isn’t used.")
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private static let covered = String(localized: """
        Your data, attached files, and backups are encrypted. A file you open from treepiO is copied unencrypted \
        until the app locks. What Time Machine or another program saved earlier stays as it was.
        """)

    @ViewBuilder
    private var protectedSections: some View {
        Section {
            LabeledContent(SettingEntry.protection.title) {
                HStack {
                    Text("On").foregroundStyle(.secondary)
                    Button("Change Password…") { gate.passwordForm = .change }
                    Button("Turn Off…") { gate.passwordForm = .turnOff }
                }
                .disabled(gate.model == nil)
            }
            .settingAnchor(.protection)
            if !gate.unencryptedCopies.isEmpty {
                LabeledContent {
                    HStack {
                        Button("Show in Finder") {
                            NSWorkspace.shared.activateFileViewerSelecting(gate.unencryptedCopies.map { URL(fileURLWithPath: $0) })
                        }
                        Button("Delete…") { isDeletingCopies = true }
                    }
                    .disabled(gate.model == nil)
                } label: {
                    Text("Unencrypted copies")
                    Text("From before protection was turned on. They open without the password.")
                }
                .confirmationDialog("Delete the unencrypted copies?", isPresented: $isDeletingCopies) {
                    Button("Delete", role: .destructive) {
                        do { try gate.deleteUnencryptedCopies() } catch { problem = error.userMessage }
                    }
                } message: {
                    Text("Your encrypted data stays. This can’t be undone.")
                }
            }
        } footer: {
            Text(Self.covered)
                .multilineTextAlignment(.leading)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        Section {
            if AppGate.hasTouchID {
                Toggle(SettingEntry.unlockWithTouchID.title, isOn: Binding(
                    get: { unlocksWithTouchID },
                    set: { isOn in
                        do { try gate.setTouchID(isOn) } catch { problem = error.userMessage }
                    }
                ))
                .disabled(gate.model == nil)
                .settingAnchor(.unlockWithTouchID)
            }
            // These loosen the protection, so they can't change while the app is locked.
            Picker(SettingEntry.autoLock.title, selection: $autoLock) {
                ForEach(AutoLock.allCases) { Text($0.title).tag($0) }
            }
            .disabled(gate.model == nil)
            .settingAnchor(.autoLock)
            Toggle(SettingEntry.lockOnSleep.title, isOn: $locksOnSleep)
                .disabled(gate.model == nil)
                .settingAnchor(.lockOnSleep)
            LabeledContent("Lock now") {
                Button("Lock") { gate.lock() }
                    .disabled(!gate.canLock)
            }
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text("Agents and the openboard command work only while treepiO is unlocked.")
                if let error = gate.agentsError {
                    Text("They can’t get in now: \(CoreText.localized(error))").foregroundStyle(.red)
                }
            }
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// What Settings asks for a password for.
enum PasswordPurpose: Identifiable {
    case turnOn, turnOff, change
    var id: Self { self }
}

/// The sheet that asks for passwords to turn protection on or off, or to change the password.
private struct PasswordForm: View {
    let gate: AppGate
    let purpose: PasswordPurpose
    @ViewState private var current = ""
    @ViewState private var new = ""
    @ViewState private var repeated = ""
    @ViewState private var usesTouchID = true
    @ViewState private var isWorking = false
    @ViewState private var problem: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).font(.headline)
            Text(explanation)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            VStack(spacing: 10) {
                if purpose != .turnOn { SecureField("Current password", text: $current) }
                if purpose != .turnOff {
                    SecureField("New password (at least 8 characters)", text: $new)
                    SecureField("Repeat the password", text: $repeated)
                }
            }
            .textFieldStyle(.roundedBorder)
            .onSubmit(finish)
            if purpose == .turnOn && AppGate.hasTouchID {
                Toggle("Unlock with Touch ID", isOn: $usesTouchID)
            }
            if let problem {
                Text(problem)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if isWorking { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(action, action: finish)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isComplete)
            }
        }
        .padding(20)
        .frame(width: 420)
        .disabled(isWorking)
        .interactiveDismissDisabled(isWorking)
    }

    private var title: String {
        switch purpose {
        case .turnOn: String(localized: "Protect Your Data")
        case .turnOff: String(localized: "Turn Off Protection")
        case .change: String(localized: "Change Password")
        }
    }

    private var action: String {
        switch purpose {
        case .turnOn: String(localized: "Turn On")
        case .turnOff: String(localized: "Turn Off")
        case .change: String(localized: "Change")
        }
    }

    private var explanation: String {
        switch purpose {
        case .turnOn: String(localized: "Next you’ll get a recovery key. Without the password and the recovery key nobody can open your data, not even you.")
        case .turnOff: String(localized: "Your data, attached files, and backups will be stored unencrypted, and treepiO will open without a password.")
        case .change: String(localized: "The recovery key stays the same.")
        }
    }

    private var isComplete: Bool {
        (purpose == .turnOn || !current.isEmpty) && (purpose == .turnOff || !new.isEmpty)
    }

    private func finish() {
        guard isComplete, !isWorking else { return }
        guard purpose == .turnOff || new == repeated else {
            problem = String(localized: "The passwords don’t match.")
            return
        }
        problem = nil
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                switch purpose {
                case .turnOn: try await gate.protect(password: new, touchID: usesTouchID && AppGate.hasTouchID)
                case .turnOff: try await gate.unprotect(password: current)
                case .change: try await gate.changePassword(from: current, to: new)
                }
                dismiss()
            } catch {
                problem = error.userMessage
            }
        }
    }
}

/// Shows the recovery key once, and asks what to do with the unencrypted copies of the data.
struct RecoveryKeySheet: View {
    let gate: AppGate
    let protection: Protection
    @ViewState private var isSaved = false
    @ViewState private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Save Your Recovery Key").font(.headline)
            Text("It opens your data if you forget the password. It is shown only now, so write it down or keep it in a password manager.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(protection.recoveryKey)
                .font(.title3.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity)
                .padding(12)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
            Button("Copy", systemImage: "doc.on.doc", action: copy)
            Divider()
            Text("Your data is encrypted now. Unencrypted copies of it, your attached files, and your backups are still beside it, in case something looks wrong. Until you delete them, they can be read without the password.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Toggle("I saved the recovery key", isOn: $isSaved)
            if let problem { Text(problem).foregroundStyle(.red) }
            HStack {
                Button("Show Copies in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting(protection.unencryptedCopies.map { URL(fileURLWithPath: $0) })
                }
                Spacer()
                Button("Keep the Copies") { finish(deletingCopy: false) }
                    .disabled(!isSaved)
                Button("Delete the Copies") { finish(deletingCopy: true) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isSaved)
            }
        }
        .padding(20)
        .frame(width: 540)
        .interactiveDismissDisabled()
    }

    private func copy() {
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(protection.recoveryKey, forType: .string)
        // Clipboard managers leave out what is marked like this.
        board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
    }

    private func finish(deletingCopy: Bool) {
        do { try gate.finishProtection(deletingCopy: deletingCopy) } catch { problem = error.userMessage }
    }
}
