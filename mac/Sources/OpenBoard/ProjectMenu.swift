import OpenBoardCore
import SwiftUI

/// The project menu, the same wherever a project is right-clicked: its page title, its empty sidebar
/// space, or its icon in the bottom bar. The Project menu in the menu bar has the same items, and
/// `SidebarMenuFallback` shows them as an AppKit menu when SwiftUI's doesn't come up.
struct ProjectMenu: View {
    let model: AppModel
    let project: Project

    /// One entry of the menu; `nil` stands for a divider.
    struct Item {
        let title: String
        var isDestructive = false
        let action: () -> Void
    }

    static func items(model: AppModel, project: Project) -> [Item?] {
        [
            Item(title: String(localized: "Change Icon…")) { model.changeIcon(of: project) },
            Item(title: String(localized: "Rename")) { model.beginRename(project) },
            Item(title: String(localized: "Edit Theme…")) { model.editTheme(of: project) },
            Item(title: String(localized: "Project Settings…")) { model.projectBeingEdited = project },
            nil,
            Item(title: String(localized: "New Module…")) { model.newModule(in: project) },
            nil,
            Item(title: String(localized: "Export Project…")) { DataTransfer.exportProject(project, from: model) },
            Item(title: String(localized: "Archived Work Items…")) { model.archiveProjectID = project.id },
            Item(title: String(localized: "Manage Projects…")) { model.isManagingProjects = true },
            nil,
            Item(title: String(localized: "Archive")) { model.archiveProject(project) },
            Item(title: String(localized: "Delete…"), isDestructive: true) { model.projectPendingDeletion = project },
        ]
    }

    var body: some View {
        ForEach(Array(Self.items(model: model, project: project).enumerated()), id: \.offset) { _, item in
            if let item {
                Button(item.title, role: item.isDestructive ? .destructive : nil, action: item.action)
            } else {
                Divider()
            }
        }
    }
}
