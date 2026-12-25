import AppKit
import OpenBoardCore
import SwiftUI
import UniformTypeIdentifiers

/// The sheet that brings a KeePass file into an open vault, then says what came of it.
struct SecretsImportSheet: View {
    let secrets: Secrets
    let projectID: String
    @ViewState var path: String?
    @ViewState private var password = ""
    @ViewState private var usesKeyFile = false
    @ViewState private var keyFile: String?
    @ViewState private var problem: String?
    @ViewState private var result: KeePassImport?
    @FocusState private var isPasswordFocused: Bool
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(result == nil ? "Import from KeePass" : "Import Complete").font(.headline)
            if let result { summary(result) } else { form }
        }
        .padding(20)
        .frame(width: 440)
        .disabled(secrets.isBusy)
        .interactiveDismissDisabled(secrets.isBusy)
    }

    // MARK: Before

    @ViewBuilder
    private var form: some View {
        Text("Entries, groups, one-time codes, and earlier passwords are added to this project’s secrets. The file itself doesn’t change, and its recycle bin is left out.")
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(path.map { URL(fileURLWithPath: $0).lastPathComponent } ?? String(localized: "No KeePass file chosen"), systemImage: "doc")
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .foregroundStyle(path == nil ? .secondary : .primary)
                Spacer(minLength: 4)
                Button("Choose…", action: choose).glassButton()
            }
            .controlSize(.small)
            SecureField("Password of the KeePass file", text: $password)
                .textFieldStyle(.roundedBorder)
                .focused($isPasswordFocused)
                .onSubmit(finish)
            Toggle("It also needs a key file", isOn: $usesKeyFile)
            if usesKeyFile { KeyFilePicker(path: $keyFile, canCreate: false) }
        }
        if let problem {
            Text(problem).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
        }
        HStack {
            if secrets.isBusy { ProgressView().controlSize(.small) }
            Spacer()
            Button("Cancel", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button("Import", action: finish)
                .keyboardShortcut(.defaultAction)
                .disabled(!isComplete)
        }
    }

    private var isComplete: Bool {
        path != nil && (usesKeyFile ? keyFile != nil : !password.isEmpty)
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = ["kdbx", "kdb"].compactMap { UTType(filenameExtension: $0) }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        (path, problem) = (url.path, nil)
        isPasswordFocused = true
    }

    private func finish() {
        guard isComplete, !secrets.isBusy, let path else { return }
        problem = nil
        Task {
            do {
                result = try await secrets.importKeePass(projectID, path: path, password: password, keyFile: usesKeyFile ? keyFile : nil)
            } catch {
                problem = error.userMessage
                isPasswordFocused = true
            }
            password = ""
        }
    }

    // MARK: After

    @ViewBuilder
    private func summary(_ result: KeePassImport) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(added(Int(result.added)))
            if result.known > 0 { Text(known(Int(result.known))).foregroundStyle(.secondary) }
            if !result.leftOut.isEmpty {
                Text("These attached files aren’t text, so they weren’t imported. They are still in the KeePass file:")
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
                ScrollView {
                    Text(verbatim: result.leftOut.joined(separator: "\n"))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 120)
                .fixedSize(horizontal: false, vertical: result.leftOut.count < 6)
            }
        }
        HStack {
            Spacer()
            Button("Done") { dismiss() }
                .keyboardShortcut(.defaultAction)
        }
    }

    private func added(_ count: Int) -> String {
        count == 1 ? String(localized: "1 entry was added.") : String(localized: "\(count) entries were added.")
    }

    private func known(_ count: Int) -> String {
        count == 1
            ? String(localized: "1 entry was here already.") : String(localized: "\(count) entries were here already.")
    }
}

extension KeePassNames {
    /// As the fields of a new entry are called (`VaultKind.newFields`).
    static var localized: KeePassNames {
        KeePassNames(
            username: String(localized: "Username"), password: String(localized: "Password"),
            website: String(localized: "Website"), code: String(localized: "One-time code"),
            tags: String(localized: "Tags"), expires: String(localized: "Expires"),
            untitled: String(localized: "Untitled")
        )
    }
}
