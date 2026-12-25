import SwiftUI

/// What the window shows while the data is locked: the password, Touch ID, and the recovery key for a
/// forgotten password.
struct LockScreen: View {
    let gate: AppGate
    @ViewState private var password = ""
    @ViewState private var recoveryKey = ""
    @ViewState private var newPassword = ""
    @ViewState private var repeated = ""
    @ViewState private var isRecovering = false
    @ViewState private var problem: String?
    @FocusState private var focused: Field?

    enum Field { case password, recoveryKey }

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "lock.fill")
                .font(.system(size: 34))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(gate.isBusy ? "Opening…" : isRecovering ? "Set a New Password" : "OpenBoard Is Locked")
                .font(.title2.weight(.semibold))
            Group {
                if isRecovering { recoveryFields } else { passwordFields }
            }
            .frame(width: 300)
            .disabled(gate.isBusy)
            if let problem = problem ?? gate.lockError {
                Text(problem)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 340)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(40)
        .frame(minWidth: 480, maxWidth: .infinity, minHeight: 360, maxHeight: .infinity)
        .background(WindowControls(isHidden: false))
        .background(MainWindowSetup { _ in })
        .background(.background)
        .ignoresSafeArea()
        .task {
            focused = .password
            await attempt { try await gate.unlockAtLaunch() }
        }
    }

    @ViewBuilder
    private var passwordFields: some View {
        VStack(spacing: 12) {
            SecureField("Password", text: $password)
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .focused($focused, equals: .password)
                .onSubmit(unlock)
            HStack {
                if gate.canUseTouchID {
                    Button("Touch ID", systemImage: "touchid") {
                        Task { await attempt { try await gate.unlockWithTouchID() } }
                    }
                    .glassButton()
                }
                Button("Unlock", action: unlock)
                    .glassButton(prominent: true)
                    .disabled(password.isEmpty)
            }
            Button("Forgot Password…") { show(recovering: true) }
                .glassButton()
                .controlSize(.small)
        }
    }

    @ViewBuilder
    private var recoveryFields: some View {
        VStack(spacing: 12) {
            TextField("Recovery key", text: $recoveryKey, prompt: Text("XXXX-XXXX-XXXX-…"), axis: .vertical)
                .font(.body.monospaced())
                .focused($focused, equals: .recoveryKey)
            SecureField("New password", text: $newPassword)
            SecureField("Repeat the password", text: $repeated)
                .onSubmit(recover)
            HStack {
                Button("Back") { show(recovering: false) }
                    .keyboardShortcut(.cancelAction)
                    .glassButton()
                Button("Set Password", action: recover)
                    .glassButton(prominent: true)
                    .disabled(recoveryKey.isEmpty || newPassword.isEmpty)
            }
        }
        .textFieldStyle(.roundedBorder)
    }

    private func show(recovering: Bool) {
        isRecovering = recovering
        problem = nil
        focused = recovering ? .recoveryKey : .password
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        Task {
            await attempt { try await gate.unlock(password: password) }
            password = ""
            focused = .password
        }
    }

    private func recover() {
        guard newPassword == repeated else {
            problem = String(localized: "The passwords don’t match.")
            return
        }
        Task { await attempt { try await gate.recover(recoveryKey: recoveryKey, newPassword: newPassword) } }
    }

    private func attempt(_ action: () async throws -> Void) async {
        problem = nil
        do {
            try await action()
        } catch {
            problem = error.userMessage
        }
    }
}
