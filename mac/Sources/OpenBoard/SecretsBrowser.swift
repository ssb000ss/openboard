import AppKit
import OpenBoardCore
import SwiftUI

/// An open vault, laid out as password managers do: groups, the entries of one, and the chosen entry. With
/// less room the groups become a menu, then the entry takes the list's place.
struct SecretsBrowser: View {
    let model: AppModel
    let project: Project
    let opened: Secrets.Opened
    static let listWidth: CGFloat = 250
    @ViewState private var width: CGFloat = 900

    private var showsGroups: Bool { width >= 760 }
    private var showsBoth: Bool { width >= 520 }

    var body: some View {
        VStack(spacing: 0) {
            if model.secrets.isKeyUnsaved { unsavedKey }
            columns
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }

    /// The app closed before the person said they have the key, and it can't be shown again.
    private var unsavedKey: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                Text("The recovery key wasn’t saved. Change the password to get a new one.")
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Button("I Have the Key") { model.secrets.recoveryKeySaved() }.glassButton()
                Button("Change Password…") { model.secretsDialog = .changePassword }.glassButton()
            }
            .controlSize(.small)
            .padding(12)
            Divider()
        }
    }

    private var columns: some View {
        HStack(spacing: 0) {
            if showsGroups {
                SecretGroups(model: model, project: project, opened: opened)
                    .frame(width: 190)
                Divider()
            }
            if showsBoth || opened.entry == nil {
                VStack(spacing: 0) {
                    listHeader
                    entries
                }
                .frame(width: showsBoth ? Self.listWidth : nil)
                .frame(maxWidth: showsBoth ? nil : .infinity)
            }
            if showsBoth { Divider() }
            if let entry = opened.entry {
                VStack(alignment: .leading, spacing: 0) {
                    if !showsBoth {
                        Button("Back", systemImage: "chevron.left") { model.secrets.select(entry: nil, in: project.id) }
                            .glassButton()
                            .padding([.top, .horizontal], 16)
                    }
                    SecretCard(model: model, project: project, vault: opened.vault, entry: entry)
                        .id(entry.id)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if showsBoth {
                ContentUnavailableView(
                    "No Entry Selected", systemImage: "key",
                    description: Text("Choose an entry to see its fields, or press ⌥⌘N to add one.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var listHeader: some View {
        VStack(spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                PlainTextField(placeholder: String(localized: "Search secrets"), text: Binding(
                    get: { opened.query }, set: { model.secrets.search($0, in: project.id) }
                ))
            }
            .padding(.horizontal, 10)
            .frame(height: 28)
            .liquidGlass(in: Capsule())
            if !showsGroups { SecretGroupMenu(model: model, project: project, opened: opened) }
        }
        .padding(12)
    }

    @ViewBuilder
    private var entries: some View {
        let shown = opened.shown
        if shown.isEmpty {
            ContentUnavailableView {
                Label(opened.query.isEmpty ? "No Entries Yet" : "Nothing Found", systemImage: "key")
                    .font(.title3.weight(.semibold))
            } actions: {
                if opened.query.isEmpty { NoSecretsActions(model: model) }
            }
            .frame(maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(shown, id: \.id) { entry in
                        SecretRow(entry: entry, showsGroup: opened.group != entry.group, isSelected: entry.id == opened.entryID) {
                            model.secrets.select(entry: entry.id, in: project.id)
                        }
                        .contextMenu { SecretMenu(model: model, project: project, opened: opened, entry: entry) }
                    }
                }
                .padding(.horizontal, 8)
                .padding(.bottom, 12)
            }
        }
    }
}

/// What to do in an empty list. The list is too narrow for the buttons side by side.
struct NoSecretsActions: View {
    let model: AppModel

    var body: some View {
        VStack(spacing: 8) {
            Button("New Entry") { model.newSecret() }.glassButton(prominent: true)
            Button("Import from KeePass…") { model.importSecrets() }.glassButton()
        }
    }
}

// MARK: Groups

private struct SecretGroups: View {
    let model: AppModel
    let project: Project
    let opened: Secrets.Opened

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 1) {
                SidebarRow(title: String(localized: "All Entries"), symbol: "tray.full", detail: "\(opened.entries.count)", isSelected: opened.group == nil) {
                    model.secrets.select(group: nil, in: project.id)
                }
                ForEach(opened.groups, id: \.self) { path in
                    SidebarRow(title: GroupPath.name(path), symbol: "folder", detail: count(path), isSelected: opened.group == path) {
                        model.secrets.select(group: path, in: project.id)
                    }
                    .padding(.leading, CGFloat(min(GroupPath.depth(path), 4)) * 14)
                    .contextMenu { SecretGroupActions(model: model, projectID: project.id, path: path) }
                }
                Button("New Group…", systemImage: "folder.badge.plus") {
                    model.secretsDialog = .newGroup(parent: opened.group ?? "", projectID: project.id)
                }
                .glassButton()
                .controlSize(.small)
                .padding(.top, 10)
            }
            .padding(12)
        }
    }

    private func count(_ path: String) -> String? {
        let count = opened.entries.count { $0.group == path || $0.group.hasPrefix(path + "/") }
        return count == 0 ? nil : "\(count)"
    }
}

private struct SecretGroupActions: View {
    let model: AppModel
    let projectID: String
    let path: String

    var body: some View {
        Button("New Group Inside…") { model.secretsDialog = .newGroup(parent: path, projectID: projectID) }
        Button("Rename…") { model.secretsDialog = .renameGroup(path: path, projectID: projectID) }
        Divider()
        Button("Delete Group…", role: .destructive) { model.secretsDialog = .deleteGroup(path: path, projectID: projectID) }
    }
}

/// The groups when there is no room for their column.
private struct SecretGroupMenu: View {
    let model: AppModel
    let project: Project
    let opened: Secrets.Opened

    var body: some View {
        Menu {
            Button("All Entries") { model.secrets.select(group: nil, in: project.id) }
            ForEach(opened.groups, id: \.self) { path in
                Button(GroupPath.shown(path)) { model.secrets.select(group: path, in: project.id) }
            }
            Divider()
            Button("New Group…") { model.secretsDialog = .newGroup(parent: opened.group ?? "", projectID: project.id) }
            if let group = opened.group {
                SecretGroupActions(model: model, projectID: project.id, path: group)
            }
        } label: {
            Label(opened.group.map(GroupPath.name) ?? String(localized: "All Entries"), systemImage: "folder")
        }
        .glassMenu()
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: Entries

private struct SecretRow: View {
    let entry: VaultEntry
    let showsGroup: Bool
    let isSelected: Bool
    let action: () -> Void
    @ViewState private var isHovered = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        HStack(spacing: 10) {
            Image(systemName: entry.kind.symbol)
                .font(.system(size: 15))
                .foregroundStyle(.secondary)
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.title).lineLimit(1)
                Text(showsGroup && !entry.group.isEmpty ? GroupPath.shown(entry.group) : entry.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 7)
        .background(isSelected ? AnyShapeStyle(.tint.opacity(0.18)) : AnyShapeStyle(.quaternary.opacity(isHovered ? 0.5 : 0)), in: shape)
        .contentShape(shape)
        .onTapGesture(perform: action)
        .onHover { isHovered = $0 }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction(.default, action)
    }
}

private struct SecretMenu: View {
    let model: AppModel
    let project: Project
    let opened: Secrets.Opened
    let entry: VaultEntry

    var body: some View {
        ForEach(opened.vault.filledFields(of: entry), id: \.id) { field in
            Button("Copy \(field.name)") { model.attempt { try opened.vault.copy(field, of: entry) } }
        }
        Divider()
        Button("Edit…") { model.editSecret(entry, in: project.id) }
        Menu("Move to Group") {
            Button("No Group") { move(to: "") }
            ForEach(opened.groups, id: \.self) { path in
                Button(GroupPath.shown(path)) { move(to: path) }
            }
        }
        Divider()
        Button("Delete…", role: .destructive) { model.secretsDialog = .deleteEntry(entry, projectID: project.id) }
    }

    private func move(to group: String) {
        model.attempt { try model.secrets.change(project.id) { try $0.moveEntry(id: entry.id, newGroup: group) } }
    }
}

extension Vault {
    /// The fields with something in them. A list's entry doesn't have its secrets, so those are looked up.
    func filledFields(of entry: VaultEntry) -> [VaultField] {
        entry.fields.filter { field in
            field.kind == .text ? !field.value.isEmpty : (try? value(entryId: entry.id, fieldId: field.id).isEmpty) == false
        }
    }

    @MainActor
    func copy(_ field: VaultField, of entry: VaultEntry) throws {
        let value = field.kind == .code
            ? try code(entryId: entry.id, fieldId: field.id).code
            : try value(entryId: entry.id, fieldId: field.id)
        SecretClipboard.copy(value)
    }
}

// MARK: The chosen entry

private struct SecretCard: View {
    let model: AppModel
    let project: Project
    let vault: Vault
    let entry: VaultEntry
    @ViewState private var past: [VaultPastValue] = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    Image(systemName: entry.kind.symbol)
                        .font(.system(size: 22))
                        .foregroundStyle(.secondary)
                        .frame(width: 30)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(entry.title).font(.title2.weight(.semibold)).textSelection(.enabled)
                        Text(entry.group.isEmpty ? entry.kind.title : entry.kind.title + " · " + GroupPath.shown(entry.group))
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 8)
                    Button("Edit") { model.editSecret(entry, in: project.id) }
                        .glassButton()
                    Button { model.secretsDialog = .deleteEntry(entry, projectID: project.id) } label: { Image(systemName: "trash") }
                        .glassButton(circle: true)
                        .help("Delete…")
                        .accessibilityLabel("Delete…")
                }
                let fields = vault.filledFields(of: entry)
                if !fields.isEmpty {
                    VStack(spacing: 0) {
                        ForEach(fields, id: \.id) { field in
                            if field.id != fields.first?.id { Divider().padding(.leading, 14) }
                            SecretFieldRow(model: model, name: field.name, kind: field.kind, plain: field.value) {
                                try vault.value(entryId: entry.id, fieldId: field.id)
                            } code: {
                                try vault.code(entryId: entry.id, fieldId: field.id)
                            }
                        }
                    }
                    .liquidGlass(in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                if !entry.notes.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Notes").font(.caption).foregroundStyle(.secondary)
                        Text(entry.notes).textSelection(.enabled)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .liquidGlass(in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                if !past.isEmpty { pastValues }
                Text("Changed \(Date(timeIntervalSince1970: Double(entry.updatedAt) / 1000).formatted(date: .abbreviated, time: .shortened))")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .padding(24)
            .frame(maxWidth: 640)
            .frame(maxWidth: .infinity)
        }
        .task(id: entry.updatedAt) { loadPast() }
        // Forgetting them doesn't change the entry.
        .onChange(of: model.secretsDialog?.id) { loadPast() }
    }

    private func loadPast() {
        past = model.attempt { try vault.pastValues(entryId: entry.id) } ?? []
    }

    private var pastValues: some View {
        DisclosureGroup {
            VStack(spacing: 0) {
                ForEach(Array(past.enumerated()), id: \.offset) { index, value in
                    if index > 0 { Divider().padding(.leading, 14) }
                    SecretFieldRow(
                        model: model,
                        name: value.name + " · " + Date(timeIntervalSince1970: Double(value.at) / 1000).formatted(date: .abbreviated, time: .shortened),
                        kind: .secret, plain: ""
                    ) { value.value }
                }
            }
            .liquidGlass(in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .padding(.top, 8)
            Button("Forget Earlier Values…") { model.secretsDialog = .forgetPast(entry, projectID: project.id) }
                .glassButton()
                .controlSize(.small)
                .frame(maxWidth: .infinity, alignment: .trailing)
                .padding(.top, 8)
        } label: {
            Text("Earlier Values")
        }
    }
}

/// One field: its value, hidden when it's a secret until the person shows it, and a copy button.
private struct SecretFieldRow: View {
    let model: AppModel
    let name: String
    let kind: VaultFieldKind
    /// What a plain field holds.
    let plain: String
    let value: () throws -> String
    var code: (() throws -> VaultCode)?
    @ViewState private var revealed: String?
    @ViewState private var isCopied = false

    /// As long for every secret, so it doesn't give away the length.
    private static let hidden = "••••••••••••"

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(name).font(.caption).foregroundStyle(.secondary)
                switch kind {
                case .text: Text(plain).textSelection(.enabled)
                case .secret:
                    if let revealed {
                        // Not selectable: ⌘C would leave it on the clipboard. The button next to it doesn't.
                        Text(revealed).font(.body.monospaced())
                    } else {
                        Text(Self.hidden).font(.body.monospaced()).foregroundStyle(.secondary).accessibilityLabel("Hidden")
                    }
                case .code: OneTimeCode(isPaused: model.secrets.isBusy) { try? code?() }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if isCopied {
                Text("Copied for 20 seconds").font(.caption).foregroundStyle(.secondary)
            }
            if let link {
                Button { NSWorkspace.shared.open(link) } label: { Image(systemName: "arrow.up.right") }
                    .help("Open")
                    .accessibilityLabel("Open")
            }
            if kind == .secret {
                Button { revealed = revealed == nil ? model.attempt(value) : nil } label: {
                    Image(systemName: revealed == nil ? "eye" : "eye.slash")
                }
                .help(revealed == nil ? "Show" : "Hide")
                .accessibilityLabel(revealed == nil ? "Show" : "Hide")
            }
            Button(action: copy) { Image(systemName: isCopied ? "checkmark" : "doc.on.doc") }
                .help("Copy")
                .accessibilityLabel("Copy")
        }
        .glassButton(circle: true)
        .controlSize(.small)
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .task(id: isCopied) {
            guard isCopied else { return }
            try? await Task.sleep(for: .seconds(3))
            isCopied = false
        }
    }

    private var link: URL? {
        guard kind == .text, let url = URL(string: plain), ["http", "https"].contains(url.scheme?.lowercased()) else { return nil }
        return url
    }

    private func copy() {
        let copied: String? = model.attempt { if kind == .code, let code { try code().code } else { try value() } }
        guard let copied else { return }
        SecretClipboard.copy(copied)
        isCopied = true
    }
}

/// A one-time code that renews itself, and how long it still works.
private struct OneTimeCode: View {
    let isPaused: Bool
    let code: () -> VaultCode?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            // The vault answers nothing until a new password is set, so don't wait for it here.
            if !isPaused, let code = code() {
                HStack(spacing: 10) {
                    Text(verbatim: spaced(code.code)).font(.title3.monospacedDigit().weight(.medium))
                    Text("\(Int(code.secondsLeft)) s")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(code.secondsLeft <= 5 ? AnyShapeStyle(.red) : AnyShapeStyle(.secondary))
                }
            } else {
                Text(verbatim: "–").foregroundStyle(.secondary)
            }
        }
    }

    private func spaced(_ code: String) -> String {
        let middle = code.index(code.startIndex, offsetBy: code.count / 2)
        return code[..<middle] + " " + code[middle...]
    }
}
