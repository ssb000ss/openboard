import OpenBoardCore
import SwiftUI

/// The sheet that writes a new entry or changes one.
struct SecretEditor: View {
    let model: AppModel
    let projectID: String
    @ViewState var entry: VaultEntry
    /// Hidden fields the person chose to see.
    @ViewState private var shown: Set<String> = []
    @ViewState private var generatingFor: String?
    @ViewState private var problem: String?
    @FocusState private var isTitleFocused: Bool
    @Environment(\.dismiss) private var dismiss

    private var isNew: Bool { entry.id.isEmpty }
    private var groups: [String] { model.secrets.opened[projectID]?.groups ?? [] }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(isNew ? "New Entry" : "Edit Entry").font(.headline)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack {
                        TextField("Title", text: $entry.title)
                            .focused($isTitleFocused)
                        Menu {
                            Picker("Kind", selection: kind) {
                                ForEach(VaultKind.allCases, id: \.self) { Label($0.title, systemImage: $0.symbol).tag($0) }
                            }
                            .pickerStyle(.inline)
                        } label: {
                            Label(entry.kind.title, systemImage: entry.kind.symbol)
                        }
                        .glassMenu()
                    }
                    HStack {
                        TextField("Group", text: $entry.group, prompt: Text("Group, like Servers/Production"))
                        if !groups.isEmpty {
                            Menu {
                                Button("No Group") { entry.group = "" }
                                ForEach(groups, id: \.self) { path in Button(GroupPath.shown(path)) { entry.group = path } }
                            } label: { Image(systemName: "folder") }
                                .glassMenu(circle: true)
                                .help("Choose a Group")
                                .accessibilityLabel("Choose a Group")
                        }
                    }
                    Divider()
                    ForEach($entry.fields, id: \.id) { field($0) }
                    Menu {
                        Button("Text") { add(String(localized: "Name"), .text) }
                        Button("Secret") { add(String(localized: "Secret"), .secret) }
                        Button("One-Time Code") { add(String(localized: "One-time code"), .code) }
                    } label: {
                        Label("Add Field", systemImage: "plus")
                    }
                    .glassMenu()
                    Divider()
                    TextField("Notes", text: $entry.notes, axis: .vertical).lineLimit(3...8)
                }
                .textFieldStyle(.roundedBorder)
                .padding(2)
            }
            .frame(minHeight: 300, maxHeight: 460)
            .scrollBounceBehavior(.basedOnSize)
            if let problem {
                Text(problem).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(entry.title.allSatisfy(\.isWhitespace))
            }
        }
        .padding(20)
        .frame(width: 560)
        .onAppear { isTitleFocused = true }
    }

    /// A new entry gets the fields of its kind until something is typed in them.
    private var kind: Binding<VaultKind> {
        Binding { entry.kind } set: { kind in
            entry.kind = kind
            if isNew && entry.fields.allSatisfy(\.value.isEmpty) { entry.fields = kind.newFields }
        }
    }

    private func field(_ field: Binding<VaultField>) -> some View {
        let id = field.wrappedValue.id
        let kind = field.wrappedValue.kind
        // A key of many lines can't be typed or pasted into a hidden field, which has one.
        let isLong = entry.kind == .sshKey || field.wrappedValue.value.contains("\n")
        let isShown = kind == .text || shown.contains(id)
        // Shown from the first letter on: a long field hides once it has a value, under the typing. In the
        // same step as the value, since `onChange` would come after the field is gone.
        let typed = Binding { field.wrappedValue.value } set: { value in
            if kind != .text { shown.insert(id) }
            field.wrappedValue.value = value
        }
        return HStack(alignment: .firstTextBaseline, spacing: 8) {
            TextField("Field Name", text: field.name)
                .frame(width: 150)
            Group {
                if isShown || (isLong && field.wrappedValue.value.isEmpty) {
                    TextField(prompt(kind), text: typed, axis: .vertical)
                        .lineLimit(1...8)
                        .font(kind == .text ? .body : .body.monospaced())
                } else if isLong {
                    Text("Hidden text of several lines")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    SecureField(prompt(kind), text: field.value)
                }
            }
            HStack(spacing: 6) {
                if kind != .text {
                    Button { shown.formSymmetricDifference([id]) } label: { Image(systemName: isShown ? "eye.slash" : "eye") }
                        .help(isShown ? "Hide" : "Show")
                        .accessibilityLabel(isShown ? "Hide" : "Show")
                }
                if kind == .secret {
                    Button { generatingFor = id } label: { Image(systemName: "dice") }
                        .help("Generate a Password")
                        .accessibilityLabel("Generate a Password")
                        .appKitPopover(isPresented: Binding { generatingFor == id } set: { if !$0 { generatingFor = nil } }) {
                            PasswordGenerator { password in
                                field.wrappedValue.value = password
                                generatingFor = nil
                            }
                        }
                }
                Button { entry.fields.removeAll { $0.id == id } } label: { Image(systemName: "minus") }
                    .help("Remove Field")
                    .accessibilityLabel("Remove Field")
            }
            .glassButton(circle: true)
            .controlSize(.small)
        }
    }

    private func prompt(_ kind: VaultFieldKind) -> String {
        switch kind {
        case .text: String(localized: "Value")
        case .secret: String(localized: "Secret value")
        case .code: String(localized: "Setup key or otpauth:// address")
        }
    }

    private func add(_ name: String, _ kind: VaultFieldKind) {
        entry.fields.append(.new(name, kind))
    }

    private func save() {
        do {
            let id = try model.secrets.change(projectID) { try $0.save(entry: entry) }
            model.secrets.select(entry: id, in: projectID)
            dismiss()
        } catch {
            problem = error.userMessage
        }
    }
}

/// A popover that makes random passwords.
private struct PasswordGenerator: View {
    let use: (String) -> Void
    @ViewState private var length = 24.0
    @ViewState private var hasUppercase = true
    @ViewState private var hasDigits = true
    @ViewState private var hasSymbols = true
    @ViewState private var isReadable = false
    @ViewState private var password = ""

    private var rules: PasswordRules {
        PasswordRules(length: UInt32(length), uppercase: hasUppercase, digits: hasDigits, symbols: hasSymbols, readable: isReadable)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(password)
                .font(.body.monospaced())
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
            HStack {
                Text("Length: \(Int(length))").monospacedDigit().frame(width: 90, alignment: .leading)
                Slider(value: $length, in: 8...64, step: 1).labelsHidden()
            }
            Toggle("Capital letters", isOn: $hasUppercase)
            Toggle("Digits", isOn: $hasDigits)
            Toggle("Symbols", isOn: $hasSymbols)
            Toggle("Leave out look-alikes, like l and 1", isOn: $isReadable)
            HStack {
                Button("Another", systemImage: "arrow.clockwise", action: generate).glassButton()
                Spacer()
                Button("Use") { use(password) }.glassButton(prominent: true)
            }
        }
        .padding(16)
        .frame(width: 320)
        .onAppear(perform: generate)
        .onChange(of: [length, hasUppercase ? 1 : 0, hasDigits ? 1 : 0, hasSymbols ? 1 : 0, isReadable ? 1 : 0], generate)
    }

    private func generate() {
        // The rules above always fit, so there is nothing to tell the person.
        password = (try? generatePassword(rules: rules)) ?? ""
    }
}

/// Asks for a group's name.
private struct SecretGroupSheet: View {
    let model: AppModel
    let projectID: String
    let parent: String
    /// The group to rename; nil makes a new one.
    let path: String?
    @ViewState private var name = ""
    @ViewState private var problem: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(path == nil ? "New Group" : "Rename Group").font(.headline)
            if !parent.isEmpty { Text("In \(GroupPath.shown(parent))").foregroundStyle(.secondary) }
            TextField("Name", text: $name)
                .textFieldStyle(.roundedBorder)
            if let problem { Text(problem).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(path == nil ? "Create" : "Rename", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(name.allSatisfy(\.isWhitespace))
            }
        }
        .padding(20)
        .frame(width: 340)
        .onAppear { name = path.map(GroupPath.name) ?? "" }
    }

    private func save() {
        let new = GroupPath.child(name.trimmingCharacters(in: .whitespaces), of: parent)
        do {
            try model.secrets.change(projectID) { vault in
                if let path { try vault.moveGroup(path: path, newPath: new) } else { try vault.addGroup(path: new) }
            }
            model.secrets.select(group: new, in: projectID)
            dismiss()
        } catch {
            problem = error.userMessage
        }
    }
}

/// The Secrets tab's sheets and questions, over the window.
struct SecretsDialogs: ViewModifier {
    @Bindable var model: AppModel

    func body(content: Content) -> some View {
        content
            .sheet(item: Binding(
                get: { model.secretsDialog.flatMap { $0.isSheet ? $0 : nil } },
                set: { model.secretsDialog = $0 }
            )) { sheet($0) }
            .confirmationDialog(question, isPresented: Binding(
                get: { model.secretsDialog.map { !$0.isSheet } ?? false },
                set: { if !$0 { model.secretsDialog = nil } }
            ), presenting: model.secretsDialog) { dialog in
                Button(answer(dialog), role: .destructive) { confirm(dialog) }
            } message: { dialog in
                Text(message(dialog))
            }
    }

    @ViewBuilder
    private func sheet(_ dialog: SecretsDialog) -> some View {
        switch dialog {
        case .edit(let entry, let projectID): SecretEditor(model: model, projectID: projectID, entry: entry)
        case .changePassword(let projectID): SecretsPasswordSheet(secrets: model.secrets, projectID: projectID)
        case .importKeePass(let path, let projectID): SecretsImportSheet(secrets: model.secrets, projectID: projectID, path: path)
        case .newGroup(let parent, let projectID): SecretGroupSheet(model: model, projectID: projectID, parent: parent, path: nil)
        case .renameGroup(let path, let projectID):
            SecretGroupSheet(model: model, projectID: projectID, parent: GroupPath.parent(path), path: path)
        case .deleteEntry, .deleteGroup, .forgetPast: EmptyView()
        }
    }

    private var question: String {
        switch model.secretsDialog {
        case .deleteEntry(let entry, _): String(localized: "Delete “\(entry.title)”?")
        case .deleteGroup(let path, _): String(localized: "Delete the Group “\(GroupPath.name(path))”?")
        case .forgetPast(let entry, _): String(localized: "Forget the Earlier Values of “\(entry.title)”?")
        default: ""
        }
    }

    private func answer(_ dialog: SecretsDialog) -> String {
        if case .forgetPast = dialog { return String(localized: "Forget") }
        return String(localized: "Delete")
    }

    private func message(_ dialog: SecretsDialog) -> String {
        if case .deleteGroup = dialog { return String(localized: "Its entries aren’t deleted. They go to the group it is in.") }
        return String(localized: "Only encrypted backups made before keep it.")
    }

    private func confirm(_ dialog: SecretsDialog) {
        model.attempt {
            switch dialog {
            case .deleteEntry(let entry, let projectID): try model.secrets.change(projectID) { try $0.delete(id: entry.id) }
            case .deleteGroup(let path, let projectID): try model.secrets.change(projectID) { try $0.deleteGroup(path: path) }
            case .forgetPast(let entry, let projectID):
                try model.secrets.change(projectID) { try $0.forgetPastValues(entryId: entry.id) }
            case .edit, .changePassword, .importKeePass, .newGroup, .renameGroup: break
            }
        }
        model.secretsDialog = nil
    }
}

extension AppModel {
    /// The open vault of the project on screen, if any.
    var openSecrets: (project: Project, opened: Secrets.Opened)? {
        guard projectTab == .secrets, let project = selectedProject, let opened = secrets.opened[project.id],
              secrets.recoveryKeys[project.id] == nil
        else { return nil }
        return (project, opened)
    }

    func newSecret() {
        guard let (project, opened) = openSecrets else { return }
        secretsDialog = .edit(.new(in: opened.group ?? ""), projectID: project.id)
    }

    func importSecrets() {
        guard let (project, _) = openSecrets else { return }
        secretsDialog = .importKeePass(path: nil, projectID: project.id)
    }

    func editSecret(_ entry: VaultEntry, in projectID: String) {
        // With its secrets, which the list doesn't have.
        guard let full = attempt({ try secrets.opened[projectID]?.vault.entry(id: entry.id) }) ?? nil else { return }
        secretsDialog = .edit(full, projectID: projectID)
    }
}
