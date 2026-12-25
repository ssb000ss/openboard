import AppKit
import Foundation
import OpenBoardCore
import SwiftUI

enum AttachmentLocation: Equatable {
    /// The file, or `nil` when it's encrypted and has to be opened first.
    case available(URL?)
    case missing
    case unavailable(String)
}

/// Work items, and export and import.
extension AppModel {
    // MARK: Tasks

    var newTasksGoOnTop: Bool {
        defaults.choice(SettingKey.newTaskPosition, default: NewTaskPosition.bottom) == .top
    }

    /// Opens the "New work item" sheet for `lane`, or the first To Do lane of the project on screen
    /// (from Home, the one whose page the sidebar shows).
    func beginNewTask(in lane: Lane? = nil) {
        let projectID = lane?.projectId ?? selectedProject?.id ?? spaceProject?.id ?? projects.first?.id
        guard let projectID else {
            beginNewProject()
            return
        }
        let projectLanes = lanes(forProject: projectID)
        let target = lane ?? projectLanes.first { $0.status == .todo } ?? projectLanes.first
        guard let target else { return }
        var draft = TaskDraft(projectID: projectID, laneID: target.id)
        if projectID == selectedProject?.id {
            draft.moduleID = moduleFilter
        }
        taskDraft = draft
    }

    /// Creates the task described by `draft`. Returns `false` and shows the error when the store refuses.
    @discardableResult
    func create(_ draft: TaskDraft) -> Bool {
        guard let draft = resolvingCommit(in: draft) else { return false }

        guard var task = attempt({ try store.createTask(laneId: draft.laneID, title: draft.title, atTop: newTasksGoOnTop) })
        else { return false }
        task.notes = draft.notes
        task.kind = draft.kind
        task.priority = draft.priority
        task.dueDate = draft.dueDate
        task.commitId = draft.commitID
        task.commitDate = draft.commitDate
        task.moduleId = draft.moduleID
        attempt { try store.updateTask(task: task) }
        if !draft.labelIDs.isEmpty {
            attempt { try store.setTaskLabels(taskId: task.id, labelIds: Array(draft.labelIDs)) }
        }
        reloadTasks()
        return true
    }

    /// Share resolution and offline-reference handling between both sheet actions.
    private func resolvingCommit(in draft: TaskDraft) -> TaskDraft? {
        var draft = draft
        if let id = draft.commitID {
            // Existing references remain usable when the local repository is offline.
            if let existing = tasks.first(where: { $0.id == draft.editingTaskID }), existing.commitId == id {
                draft.commitDate = existing.commitDate
            } else {
                guard let commit = attempt({ try store.resolveCommit(projectId: draft.projectID, id: id) }) else { return nil }
                draft.commitID = commit.id
                draft.commitDate = commit.timestamp
            }
        } else { draft.commitDate = nil }
        return draft
    }

    /// Opens a work item in the large sheet, the one New work item uses.
    func openInSheet(_ task: TaskItem) {
        taskDraft = TaskDraft(editing: task)
    }

    /// Saves the sheet's edits to the work item it opened. Returns `false` for an empty title.
    @discardableResult
    func apply(_ draft: TaskDraft) -> Bool {
        guard let draft = resolvingCommit(in: draft) else { return false }

        guard let id = draft.editingTaskID, let task = tasks.first(where: { $0.id == id }) else { return false }
        let base = draft.base ?? task
        let title = draft.title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !title.isEmpty else { return false }
        var edited = task
        edited.title = title
        edited.notes = draft.notes
        edited.kind = draft.kind
        edited.priority = draft.priority
        edited.dueDate = draft.dueDate
        edited.commitId = draft.commitID
        edited.commitDate = draft.commitDate
        edited.moduleId = draft.moduleID
        save(edited, from: base)
        if Set(base.labelIds) != draft.labelIDs {
            attempt { try store.setTaskLabels(taskId: id, labelIds: Array(draft.labelIDs)) }
        }
        if draft.laneID != base.laneId, let lane = lanes(forProject: task.projectId).first(where: { $0.id == draft.laneID }) {
            moveTask(id, to: lane, at: 0)
        }
        reloadTasks()
        return true
    }

    @discardableResult
    func addTask(titled title: String, in lane: Lane) -> Bool {
        guard var task = attempt({ try store.createTask(laneId: lane.id, title: title, atTop: newTasksGoOnTop) })
        else { return false }
        if moduleFilter != nil {
            task.moduleId = moduleFilter
            attempt { try store.updateTask(task: task) }
        }
        reloadTasks()
        return true
    }

    /// `index` counts the lane's tasks without the moved one.
    func moveTask(_ taskID: String, to lane: Lane, at index: Int) {
        attempt { try store.moveTask(id: taskID, laneId: lane.id, index: UInt32(max(index, 0))) }
        reloadTasks()
    }

    func canMove(_ task: TaskItem, byLanes offset: Int) -> Bool {
        let order = lanes(forProject: task.projectId)
        guard let index = order.firstIndex(where: { $0.id == task.laneId }) else { return false }
        return order.indices.contains(index + offset)
    }

    func move(_ task: TaskItem, byLanes offset: Int) {
        let order = lanes(forProject: task.projectId)
        guard let index = order.firstIndex(where: { $0.id == task.laneId }),
              order.indices.contains(index + offset)
        else { return }
        moveTask(task.id, to: order[index + offset], at: 0)
    }

    func setStatus(_ status: TaskStatus, of task: TaskItem) {
        attempt { try store.setTaskStatus(id: task.id, status: status) }
        reloadTasks()
    }

    func setPriority(_ priority: Priority, of task: TaskItem) {
        var edited = task
        edited.priority = priority
        save(edited, from: task)
    }

    /// Saves edits from the inspector without reloading, so nothing reorders while someone types.
    /// Saves a title edited in place. An empty title keeps the old one.
    func renameTask(_ task: TaskItem, to title: String) {
        renamingTaskID = nil
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != task.title else { return }
        var edited = task
        edited.title = trimmed
        save(edited, from: task)
    }

    /// Selects the task, or starts renaming it when it is already selected (like a name in Finder).
    func clickTitle(of task: TaskItem) {
        if selectedTaskID == task.id {
            renamingTaskID = task.id
        } else {
            selectedTaskID = task.id
        }
    }

    /// Saves what an editor changed from `base`, the task as that editor last showed it: fields it
    /// didn't change keep what they are now in the store, so an edit that came in meanwhile (from an
    /// agent, the command, or the board) isn't put back.
    func save(_ edited: TaskItem, from base: TaskItem) {
        guard edited != base,
              let index = tasks.firstIndex(where: { $0.id == edited.id }),
              !edited.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let saved = attempt({ try store.updateTaskFrom(base: base, edited: edited) })
        else { return }
        replaceLocally(saved, at: index)
    }

    /// Marks a just-dropped task so its card skips the move animation while the board settles.
    func settle(_ taskID: String) {
        settlingTaskID = taskID
        Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(350))
            if self?.settlingTaskID == taskID { self?.settlingTaskID = nil }
        }
    }

    func endDrag() {
        dragging = nil
    }

    /// Deletes at once, or asks first when "Ask before deleting tasks" is on.
    func requestDelete(_ task: TaskItem) {
        if defaults.bool(forKey: SettingKey.confirmDeletes) {
            taskPendingDeletion = task
        } else {
            deleteTask(task)
        }
    }

    /// Hides the task from the board; it waits in the project's archive until restored.
    func archiveTask(_ task: TaskItem) {
        if selectedTaskID == task.id { selectedTaskID = nil }
        attempt { try store.archiveTask(id: task.id) }
        reloadTasks()
        reloadPins()
    }

    /// Hands a task an agent holds back, so another agent can claim it. The app never claims.
    func releaseTask(_ task: TaskItem) {
        guard task.agentSession.holds else { return }
        attempt { try store.releaseTask(id: task.id, agent: task.agent, claim: nil) }
        reloadTasks()
    }

    func restoreTask(_ task: TaskItem) {
        attempt { try store.restoreTask(id: task.id) }
        reloadTasks()
    }

    func archivedTasks(forProject projectID: String) -> [TaskItem] {
        attempt { try store.archivedTasks(projectId: projectID) } ?? []
    }

    func deleteTask(_ task: TaskItem) {
        attempt { try store.deleteTask(id: task.id) }
        reloadTasks()
        reloadPins()
    }

    // MARK: Item links

    func isBlocked(_ taskID: String) -> Bool {
        blockedTaskIDs.contains(taskID)
    }

    func links(for taskID: String) -> [ItemLink] {
        _ = storeRevision
        return attempt { try store.itemLinks(taskId: taskID) } ?? []
    }

    func findTask(byID id: String) -> TaskItem? {
        if let current = tasks.first(where: { $0.id == id }) { return current }
        return attempt { try store.task(id: id) } ?? nil
    }

    func openLinkCandidates(excluding taskID: String) -> [LinkCandidate] {
        projects.flatMap { project -> [LinkCandidate] in
            let items = attempt { try store.tasks(projectId: project.id) } ?? []
            return items.compactMap { item -> LinkCandidate? in
                guard item.id != taskID, item.status != .done else { return nil }
                return LinkCandidate(
                    task: item,
                    identifier: "\(project.key)-\(item.number)",
                    projectName: project.name
                )
            }
        }
    }

    @discardableResult
    func createItemLink(sourceItemID: String, kind: LinkKind, targetItemID: String?, targetRef: String?) -> Bool {
        guard attempt({
            try store.createItemLink(sourceItem: sourceItemID, kind: kind, targetItem: targetItemID, targetRef: targetRef)
        }) != nil else { return false }
        reloadTasks()
        return true
    }

    func deleteItemLink(id: String) {
        guard attempt({ try store.deleteItemLink(id: id) }) != nil else { return }
        reloadTasks()
    }

    // MARK: Attachments

    func attachments(for taskID: String) -> [Attachment] {
        _ = storeRevision
        return attempt { try store.attachments(taskId: taskID) } ?? []
    }

    /// Resolves an attachment's local path and checks whether the file still exists on disk.
    func attachmentLocation(id: String) -> AttachmentLocation {
        do {
            guard try store.attachmentExists(id: id) else { return .missing }
            return .available(store.isEncrypted() ? nil : URL(fileURLWithPath: try store.attachmentPath(id: id)))
        } catch {
            return .unavailable(error.userMessage)
        }
    }

    @discardableResult
    func attachFile(at url: URL, to taskID: String, filename: String? = nil) -> Attachment? {
        guard url.isFileURL else {
            errorMessage = String(localized: "Only local files can be attached.")
            return nil
        }
        let accessing = url.startAccessingSecurityScopedResource()
        defer { if accessing { url.stopAccessingSecurityScopedResource() } }
        guard let attachment = attempt({
            try store.addAttachment(taskId: taskID, sourcePath: url.path, filename: filename)
        }) else { return nil }
        reloadTasks()
        return attachment
    }

    func attachFiles(from urls: [URL], to taskID: String) {
        var added = 0
        var errors: [String] = []
        for url in urls {
            guard url.isFileURL else {
                errors.append(String(localized: "Only local files can be attached."))
                continue
            }
            let accessing = url.startAccessingSecurityScopedResource()
            defer { if accessing { url.stopAccessingSecurityScopedResource() } }
            do {
                _ = try store.addAttachment(taskId: taskID, sourcePath: url.path, filename: nil)
                added += 1
            } catch {
                errors.append("\(url.lastPathComponent): \(error.userMessage)")
            }
        }
        if added > 0 { reloadTasks() }
        if !errors.isEmpty { errorMessage = errors.joined(separator: "\n") }
    }

    func chooseAttachments(for task: TaskItem) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.prompt = String(localized: "Attach")
        panel.message = String(localized: "Choose files to attach to \(identifier(of: task)).")
        guard panel.runModal() == .OK, !panel.urls.isEmpty else { return }
        attachFiles(from: panel.urls, to: task.id)
    }

    func openAttachment(_ attachment: Attachment) {
        withFile(of: attachment) { [weak self] url in
            if !NSWorkspace.shared.open(url) {
                self?.errorMessage = String(localized: "Could not open “\(attachment.filename)”.")
            }
        }
    }

    func revealAttachment(_ attachment: Attachment) {
        withFile(of: attachment) { NSWorkspace.shared.activateFileViewerSelecting([$0]) }
    }

    func copyAttachmentPath(_ attachment: Attachment) {
        withFile(of: attachment) {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString($0.path, forType: .string)
        }
    }

    /// Gives `use` a file to read. For an encrypted attachment that's a copy which goes when the app locks.
    private func withFile(of attachment: Attachment, use: @escaping (URL) -> Void) {
        switch attachmentLocation(id: attachment.id) {
        case .available(let url?):
            use(url)
        case .available(nil):
            let store = store
            Task {
                // Off the main thread: it may be a large file.
                let path = await Task.detached { Result { try store.attachmentPath(id: attachment.id) } }.value
                switch path {
                case .success(let path): use(URL(fileURLWithPath: path))
                case .failure(let error): errorMessage = error.userMessage
                }
            }
        case .missing:
            reloadTasks()
            errorMessage = String(localized: "“\(attachment.filename)” is missing from the attachments folder.")
        case .unavailable(let message):
            reloadTasks()
            errorMessage = message
        }
    }

    func removeAttachment(_ attachment: Attachment) {
        guard attempt({ try store.removeAttachment(id: attachment.id) }) != nil else { return }
        AttachmentThumbnailCache.remove(attachment.storageKey)
        reloadTasks()
    }

    // MARK: Export and import

    /// Writes everything, or one project, to `file`.
    func export(_ project: Project? = nil, to file: URL, encrypted: Bool) {
        attempt { try store.writeExport(file: file.path, projectId: project?.id, encrypted: encrypted) }
    }

    func importExport(_ export: ExportFile, mode: ImportMode) -> ImportSummary? {
        let summary = attempt { try store.importExport(export: export, mode: mode) }
        reload()
        return summary
    }

    /// After an import: the attached files the store lacks, from beside the file or from the backups.
    func restoreAttachments(of export: ExportFile) -> AttachmentCopies? {
        let copies = attempt { try store.restoreExportedAttachments(export: export) }
        reloadTasks()
        return copies
    }
}
