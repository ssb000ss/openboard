import AppKit
import OpenBoardCore
import UniformTypeIdentifiers

extension UTType {
    /// What a protected store exports: opens with its password or recovery key.
    static let encryptedExport = UTType(exportedAs: "com.igorsyrbu.openboard.encrypted-export", conformingTo: .data)
}

enum DataTransfer {
    static func exportFile(from model: AppModel) {
        export(nil, named: String(localized: "OpenBoard Export \(Day.today)"), from: model)
    }

    /// One project, in the same file format, so it can be imported into another store.
    static func exportProject(_ project: Project, from model: AppModel) {
        export(project, named: "\(project.name) \(Day.today)", from: model)
    }

    private static func export(_ project: Project?, named name: String, from model: AppModel) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        if model.store.isEncrypted() {
            // The first type is the one chosen until the person picks the other.
            panel.allowedContentTypes = [.encryptedExport, .json]
            panel.showsContentTypes = true
            panel.message = String(localized: "An encrypted file opens with your password or recovery key. Anyone can read a JSON file.")
        } else {
            panel.allowedContentTypes = [.json]
        }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        // By the name it gets, so an encrypted file never looks like a readable one or the other way round.
        let encrypted = url.pathExtension.lowercased() == Backups.encryptedExtension
        model.export(project, to: url, encrypted: encrypted)
    }

    static func importFile(into model: AppModel) {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json, .encryptedExport]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url, let export = open(url, for: model),
              let mode = askImportMode(fileName: url.lastPathComponent),
              let summary = model.importExport(export, mode: mode)
        else { return }

        let done = NSAlert()
        done.messageText = String(localized: "Import Complete")
        done.informativeText = String(localized: "Imported \(Counted.projects(Int(summary.projects))) and \(Counted.tasks(Int(summary.tasks))).")
        if let missing = model.restoreAttachments(of: export)?.missing, missing > 0 {
            done.informativeText += " " + (missing == 1 ? String(localized: "1 attached file couldn’t be found.")
                : String(localized: "\(Int(missing)) attached files couldn’t be found."))
        }
        done.runModal()
    }

    /// Reads the file, asking for its password as often as it takes; `nil` when the person gives up.
    private static func open(_ url: URL, for model: AppModel) -> ExportFile? {
        var secret: String?
        var problem: String?
        while true {
            do {
                return try model.store.openExport(file: url.path, secret: secret)
            } catch CoreError.NeedsPassword {
                problem = nil
            } catch CoreError.InvalidInput(let message) where secret != nil {
                problem = message
            } catch {
                model.errorMessage = error.userMessage
                return nil
            }
            guard let answer = askPassword(fileName: url.lastPathComponent, problem: problem) else { return nil }
            secret = answer
        }
    }

    private static func askPassword(fileName: String, problem: String?) -> String? {
        let alert = NSAlert()
        alert.messageText = String(localized: "“\(fileName)” is encrypted")
        alert.informativeText = (problem.map { $0 + " " } ?? "")
            + String(localized: "Enter the password OpenBoard had when the file was made, or its recovery key.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = String(localized: "Password or recovery key")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: String(localized: "Open"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert.runModal() == .alertFirstButtonReturn ? field.stringValue : nil
    }

    private static func askImportMode(fileName: String) -> ImportMode? {
        let alert = NSAlert()
        alert.messageText = String(localized: "Import “\(fileName)”?")
        alert.informativeText = String(localized: """
            Merge adds the file’s projects and tasks and updates the ones you already have. \
            Replace All deletes your current data first.
            """)
        alert.addButton(withTitle: String(localized: "Merge"))
        alert.addButton(withTitle: String(localized: "Replace All"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        alert.buttons[1].hasDestructiveAction = true
        return switch alert.runModal() {
        case .alertFirstButtonReturn: .merge
        case .alertSecondButtonReturn: .replace
        default: nil
        }
    }
}
