import AppKit
import OpenBoardCore
import SwiftUI

/// The Secrets tab: the password that opens the secrets of all projects, a recovery key to save, or what is
/// in this project's vault (`SecretsBrowser`).
struct SecretsView: View {
    let model: AppModel
    let project: Project

    var body: some View {
        let secrets = model.secrets
        // Not a `Group`: one without content, as before the status is read, never runs its task.
        ZStack {
            // Only while they are open: locked secrets show nothing that opens them.
            if let key = secrets.recoveryKey, secrets.vaults != nil {
                SecretsRecoveryKey(key: key) { secrets.recoveryKeySaved() }
            } else if let opened = secrets.opened[project.id] {
                SecretsBrowser(model: model, project: project, opened: opened)
            } else if let shared = secrets.shared, let status = secrets.status[project.id], secrets.vaults == nil || status.hasOwnPassword {
                let step = SecretsGate.Step(isOpen: secrets.vaults != nil, shared: shared, status: status)
                ScrollView {
                    SecretsGate(secrets: secrets, project: project, step: step, asksForKeyFile: step == .unlock ? shared.needsKeyFile : status.needsKeyFile)
                        .id("\(project.id) \(step)")
                }
                .defaultScrollAnchor(.center, for: .alignment)
            }
        }
        .task(id: project.id) {
            do { try await secrets.arrive(at: project.id) } catch { model.errorMessage = error.userMessage }
        }
    }
}

/// Sets up or opens the secrets.
private struct SecretsGate: View {
    enum Step {
        /// There are none yet.
        case create
        /// This project has a password from before there was one for all: it becomes that one.
        case share
        case unlock
        /// The secrets are open, and this project's still have a password of their own.
        case adopt

        init(isOpen: Bool, shared: VaultsStatus, status: VaultStatus) {
            self = isOpen ? .adopt : shared.exists ? .unlock : status.hasOwnPassword ? .share : .create
        }
    }

    let secrets: Secrets
    let project: Project
    let step: Step
    /// The password goes with a key file.
    let asksForKeyFile: Bool
    @ViewState private var password = ""
    @ViewState private var repeated = ""
    @ViewState private var recoveryKey = ""
    @ViewState private var keyFile: String?
    @ViewState private var usesKeyFile = false
    @ViewState private var isRecovering = false
    @ViewState private var problem: String?
    @FocusState private var isPasswordFocused: Bool

    private var setsPassword: Bool { step == .create || (isRecovering && step != .adopt) }
    private var asksForPassword: Bool { setsPassword || !isRecovering }
    private var needsKeyFile: Bool { setsPassword ? usesKeyFile : !isRecovering && asksForKeyFile }

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: step == .create ? "key.fill" : "lock.fill")
                .font(.system(size: 34))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(title).font(.title2.weight(.semibold)).multilineTextAlignment(.center)
            if !isRecovering {
                Text(explanation)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            fields
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .frame(width: 320)
            if let problem {
                Text(problem)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if secrets.isBusy { ProgressView().controlSize(.small) }
                if isRecovering { Button("Back") { show(recovering: false) }.glassButton() }
                if step == .unlock, !isRecovering, secrets.canUseTouchID {
                    Button("Touch ID", systemImage: "touchid") { attempt { try await secrets.unlockWithTouchID(project.id) } }
                        .glassButton()
                }
                Button(action, action: finish)
                    .glassButton(prominent: true)
                    .disabled(!isComplete)
            }
            if step != .create, !isRecovering {
                Button("Forgot Password…") { show(recovering: true) }
                    .glassButton()
                    .controlSize(.small)
            }
        }
        .disabled(secrets.isBusy)
        .frame(maxWidth: 440)
        .padding(24)
        .frame(maxWidth: .infinity)
        .onAppear { isPasswordFocused = true }
    }

    private var fields: some View {
        VStack(spacing: 12) {
            if isRecovering {
                TextField("Recovery key", text: $recoveryKey, prompt: Text("XXXX-XXXX-XXXX-…"), axis: .vertical)
                    .font(.body.monospaced())
            }
            if asksForPassword {
                SecureField(setsPassword ? "New password (at least 12 characters)" : "Password", text: $password)
                    .focused($isPasswordFocused)
                    .onSubmit(finish)
            }
            if setsPassword {
                SecureField("Repeat the password", text: $repeated)
                    .onSubmit(finish)
                Toggle("Also ask for a key file", isOn: $usesKeyFile)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if needsKeyFile { KeyFilePicker(path: $keyFile, canCreate: setsPassword) }
        }
    }

    private var title: String {
        if isRecovering {
            return setsPassword ? String(localized: "Set a New Password") : String(localized: "Open with the Recovery Key")
        }
        return switch step {
        case .create: String(localized: "Keep Your Secrets Here")
        case .share: String(localized: "Secrets of \(project.name) Are Locked")
        case .unlock: String(localized: "Secrets Are Locked")
        case .adopt: String(localized: "Secrets of \(project.name) Have Their Own Password")
        }
    }

    private var explanation: String {
        switch step {
        case .create: String(localized: "Passwords, keys, and servers of your projects. One password opens the secrets of all of them. Agents, search, and exports never see them. Without the password and the recovery key nobody can open them, not even you.")
        case .share: String(localized: "Enter the password of this project. From then on it opens the secrets of all projects, and you get a new recovery key.")
        case .unlock: String(localized: "One password opens the secrets of all projects.")
        case .adopt: String(localized: "Enter it once. After that they open together with those of the other projects.")
        }
    }

    private var action: String {
        if setsPassword, isRecovering { return String(localized: "Set Password") }
        return step == .create ? String(localized: "Create") : String(localized: "Unlock")
    }

    private var isComplete: Bool {
        (!asksForPassword || !password.isEmpty) && (!needsKeyFile || keyFile != nil) && (!isRecovering || !recoveryKey.isEmpty)
    }

    private func show(recovering: Bool) {
        isRecovering = recovering
        (password, repeated, recoveryKey, keyFile, problem) = ("", "", "", nil, nil)
    }

    private func finish() {
        guard isComplete, !secrets.isBusy else { return }
        guard !setsPassword || password == repeated else {
            problem = String(localized: "The passwords don’t match.")
            return
        }
        attempt(open)
    }

    private func open() async throws {
        let file = needsKeyFile ? keyFile : nil
        let access: VaultAccess = isRecovering ? .recoveryKey(recoveryKey: recoveryKey) : .password(password: password, keyFile: file)
        switch step {
        case .create: try await secrets.create(project.id, password: password, keyFile: file)
        case .share: try await secrets.create(from: project.id, access: access, password: password, keyFile: file)
        case .adopt: try await secrets.adopt(project.id, access: access)
        case .unlock where isRecovering:
            try await secrets.recover(project.id, recoveryKey: recoveryKey, newPassword: password, keyFile: file)
        case .unlock: try await secrets.unlock(project.id, password: password, keyFile: file)
        }
        (password, repeated, recoveryKey) = ("", "", "")
    }

    private func attempt(_ work: @escaping () async throws -> Void) {
        problem = nil
        Task {
            do {
                try await work()
            } catch {
                problem = error.userMessage
                if !setsPassword { password = "" }
                isPasswordFocused = true
            }
        }
    }
}

/// Chooses a key file, or makes a new one.
struct KeyFilePicker: View {
    @Binding var path: String?
    let canCreate: Bool
    @ViewState private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(path.map { URL(fileURLWithPath: $0).lastPathComponent } ?? String(localized: "No key file chosen"), systemImage: "doc.badge.key")
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .foregroundStyle(path == nil ? .secondary : .primary)
                Spacer(minLength: 4)
                if canCreate { Button("New…", action: create).glassButton() }
                Button("Choose…", action: choose).glassButton()
            }
            .controlSize(.small)
            if canCreate {
                Text("Keep it apart from this Mac, on a USB stick for example, and keep a copy. Without it the password alone opens nothing.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let problem { Text(problem).font(.caption).foregroundStyle(.red) }
        }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        (path, problem) = (url.path, nil)
    }

    private func create() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "treepiO.key"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try createVaultKeyFile(path: url.path)
            (path, problem) = (url.path, nil)
        } catch {
            problem = error.userMessage
        }
    }
}

/// Shows the new recovery key, once.
private struct SecretsRecoveryKey: View {
    let key: String
    let done: () -> Void
    @ViewState private var isSaved = false

    var body: some View {
        VStack(spacing: 14) {
            Text("Save Your Recovery Key").font(.title2.weight(.semibold))
            Text("It opens the secrets of all projects if you forget the password or lose the key file. It is shown only now, so write it down or keep it somewhere else that is safe. Changing the password makes a new one.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            Text(key)
                .font(.title3.monospaced())
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(12)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
            Button("Copy", systemImage: "doc.on.doc") { SecretClipboard.copy(key, for: 60) }
                .glassButton()
            Toggle("I saved the recovery key", isOn: $isSaved)
            Button("Done", action: done)
                .glassButton(prominent: true)
                .disabled(!isSaved)
        }
        .frame(maxWidth: 480)
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// The sheet that changes the password and key file of all secrets.
struct SecretsPasswordSheet: View {
    let secrets: Secrets
    @ViewState private var current = ""
    @ViewState private var currentKeyFile: String?
    @ViewState private var new = ""
    @ViewState private var repeated = ""
    @ViewState private var usesKeyFile = false
    @ViewState private var newKeyFile: String?
    @ViewState private var problem: String?
    @Environment(\.dismiss) private var dismiss

    private var needsKeyFile: Bool { secrets.shared?.needsKeyFile ?? false }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Change Password").font(.headline)
            Text("The secrets of all projects are encrypted again with a new key, and you get a new recovery key. Older backups still open with the old password.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 10) {
                SecureField("Current password", text: $current)
                if needsKeyFile { KeyFilePicker(path: $currentKeyFile, canCreate: false) }
                Divider()
                SecureField("New password (at least 12 characters)", text: $new)
                SecureField("Repeat the password", text: $repeated)
                Toggle("Also ask for a key file", isOn: $usesKeyFile)
                if usesKeyFile { KeyFilePicker(path: $newKeyFile, canCreate: true) }
            }
            .textFieldStyle(.roundedBorder)
            .onSubmit(finish)
            if let problem {
                Text(problem).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if secrets.isBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Change", action: finish)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isComplete)
            }
        }
        .padding(20)
        .frame(width: 440)
        .disabled(secrets.isBusy)
        .interactiveDismissDisabled(secrets.isBusy)
        .onAppear { usesKeyFile = needsKeyFile }
    }

    private var isComplete: Bool {
        !current.isEmpty && !new.isEmpty && (!needsKeyFile || currentKeyFile != nil) && (!usesKeyFile || newKeyFile != nil)
    }

    private func finish() {
        guard isComplete, !secrets.isBusy else { return }
        guard new == repeated else {
            problem = String(localized: "The passwords don’t match.")
            return
        }
        problem = nil
        Task {
            do {
                try await secrets.changePassword(
                    from: current, keyFile: needsKeyFile ? currentKeyFile : nil,
                    to: new, keyFile: usesKeyFile ? newKeyFile : nil
                )
                dismiss()
            } catch {
                problem = error.userMessage
            }
        }
    }
}
