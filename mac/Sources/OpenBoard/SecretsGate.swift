import AppKit
import OpenBoardCore
import SwiftUI

/// The Secrets tab: a new vault's password, the password that opens it, a recovery key to save, or what is
/// in it (`SecretsBrowser`).
struct SecretsView: View {
    let model: AppModel
    let project: Project

    var body: some View {
        let secrets = model.secrets
        // Not a `Group`: one without content, as before the status is read, never runs its task.
        ZStack {
            // Only while it is open: a locked vault shows nothing that opens it.
            if let key = secrets.recoveryKeys[project.id], secrets.opened[project.id] != nil {
                SecretsRecoveryKey(key: key) { secrets.recoveryKeySaved(project.id) }
            } else if let opened = secrets.opened[project.id] {
                SecretsBrowser(model: model, project: project, opened: opened)
            } else if let status = secrets.status[project.id] {
                ScrollView {
                    SecretsGate(secrets: secrets, project: project, status: status)
                        .id(project.id)
                }
                .defaultScrollAnchor(.center, for: .alignment)
            }
        }
        .task(id: project.id) { model.attempt { try secrets.refreshStatus(of: project.id) } }
    }
}

/// Sets up or opens a project's vault.
private struct SecretsGate: View {
    let secrets: Secrets
    let project: Project
    let status: VaultStatus
    @ViewState private var password = ""
    @ViewState private var repeated = ""
    @ViewState private var recoveryKey = ""
    @ViewState private var keyFile: String?
    @ViewState private var usesKeyFile = false
    @ViewState private var isRecovering = false
    @ViewState private var problem: String?
    @FocusState private var isPasswordFocused: Bool

    private var setsPassword: Bool { !status.exists || isRecovering }
    private var needsKeyFile: Bool { setsPassword ? usesKeyFile : status.needsKeyFile }

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: status.exists ? "lock.fill" : "key.fill")
                .font(.system(size: 34))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(title).font(.title2.weight(.semibold)).multilineTextAlignment(.center)
            if let explanation {
                Text(explanation)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            VStack(spacing: 12) {
                if isRecovering {
                    TextField("Recovery key", text: $recoveryKey, prompt: Text("XXXX-XXXX-XXXX-…"), axis: .vertical)
                        .font(.body.monospaced())
                }
                SecureField(setsPassword ? "New password (at least 12 characters)" : "Password", text: $password)
                    .focused($isPasswordFocused)
                    .onSubmit(finish)
                if setsPassword {
                    SecureField("Repeat the password", text: $repeated)
                        .onSubmit(finish)
                    Toggle("Also ask for a key file", isOn: $usesKeyFile)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                if needsKeyFile { KeyFilePicker(path: $keyFile, canCreate: setsPassword) }
            }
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
                Button(action, action: finish)
                    .glassButton(prominent: true)
                    .disabled(!isComplete)
            }
            if status.exists && !isRecovering {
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

    private var title: String {
        if isRecovering { return String(localized: "Set a New Password") }
        return status.exists ? String(localized: "Secrets of \(project.name) Are Locked") : String(localized: "Keep Secrets for \(project.name)")
    }

    private var explanation: String? {
        if status.exists { return nil }
        return String(localized: "Passwords, keys, and servers of this project, encrypted with a password of their own. Agents, search, and exports never see them. Without the password and the recovery key nobody can open them, not even you.")
    }

    private var action: String {
        if isRecovering { return String(localized: "Set Password") }
        return status.exists ? String(localized: "Unlock") : String(localized: "Create")
    }

    private var isComplete: Bool {
        !password.isEmpty && (!needsKeyFile || keyFile != nil) && (!isRecovering || !recoveryKey.isEmpty)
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
        problem = nil
        let file = needsKeyFile ? keyFile : nil
        Task {
            do {
                if isRecovering {
                    try await secrets.recover(project.id, recoveryKey: recoveryKey, newPassword: password, keyFile: file)
                } else if status.exists {
                    try await secrets.unlock(project.id, password: password, keyFile: file)
                } else {
                    try await secrets.create(project.id, password: password, keyFile: file)
                }
                (password, repeated, recoveryKey) = ("", "", "")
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
        panel.nameFieldStringValue = "OpenBoard.key"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try createVaultKeyFile(path: url.path)
            (path, problem) = (url.path, nil)
        } catch {
            problem = error.userMessage
        }
    }
}

/// Shows a vault's new recovery key, once.
private struct SecretsRecoveryKey: View {
    let key: String
    let done: () -> Void
    @ViewState private var isSaved = false

    var body: some View {
        VStack(spacing: 14) {
            Text("Save Your Recovery Key").font(.title2.weight(.semibold))
            Text("It opens these secrets if you forget the password or lose the key file. It is shown only now, so write it down or keep it somewhere else that is safe. Changing the password makes a new one.")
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

/// The sheet that changes a vault's password and key file.
struct SecretsPasswordSheet: View {
    let secrets: Secrets
    let projectID: String
    @ViewState private var current = ""
    @ViewState private var currentKeyFile: String?
    @ViewState private var new = ""
    @ViewState private var repeated = ""
    @ViewState private var usesKeyFile = false
    @ViewState private var newKeyFile: String?
    @ViewState private var problem: String?
    @Environment(\.dismiss) private var dismiss

    private var needsKeyFile: Bool { secrets.status[projectID]?.needsKeyFile ?? false }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Change Password").font(.headline)
            Text("Everything is encrypted again with a new key, and you get a new recovery key. Older backups still open with the old password.")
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
                    projectID, from: current, keyFile: needsKeyFile ? currentKeyFile : nil,
                    to: new, keyFile: usesKeyFile ? newKeyFile : nil
                )
                dismiss()
            } catch {
                problem = error.userMessage
            }
        }
    }
}
