import Foundation
import OpenBoardCore

/// The open work of every project, sorted for Home. Each work item is in one group only: the first that fits.
struct HomeAgenda {
    /// Past its due date.
    private(set) var late: [TaskItem] = []
    private(set) var today: [TaskItem] = []
    /// Due in the six days after today.
    private(set) var week: [TaskItem] = []
    /// In progress, with no due date this week.
    private(set) var started: [TaskItem] = []
    /// What to pick up after that: To Do items with no due date this week, a project at a time.
    private(set) var next: [TaskItem] = []
    /// Finished today, the latest first.
    private(set) var finishedToday: [TaskItem] = []
    /// Open work items per project, whatever the filter.
    private(set) var openCounts: [String: Int] = [:]

    init(tasks: [TaskItem], projectIDs: [String], day: String = Day.today, horizon: String = Day.string(daysFromToday: 6)) {
        let order = Dictionary(uniqueKeysWithValues: projectIDs.enumerated().map { ($0.element, $0.offset) })
        func rank(_ task: TaskItem) -> (Int, Int, Int64) {
            (Priority.all.firstIndex(of: task.priority) ?? Priority.all.count, order[task.projectId] ?? .max, task.sortOrder)
        }
        let open = tasks.filter { $0.status != .done }
        let ranked = open.sorted { rank($0) < rank($1) }
        // A stable order by date keeps the ranking among items due the same day.
        let dated = ranked.filter { $0.dueDate != nil }.enumerated()
            .sorted { ($0.element.dueDate ?? "", $0.offset) < ($1.element.dueDate ?? "", $1.offset) }.map(\.element)
        late = dated.filter { ($0.dueDate ?? "") < day }
        today = dated.filter { $0.dueDate == day }
        week = dated.filter { ($0.dueDate ?? "") > day && ($0.dueDate ?? "") <= horizon }
        let placed = Set((late + today + week).map(\.id))
        let rest = ranked.filter { !placed.contains($0.id) }
        started = rest.filter { $0.status == .doing }
        var waiting = Dictionary(grouping: rest.filter { $0.status == .todo }, by: \.projectId)
        while !waiting.isEmpty {
            let round = projectIDs.compactMap { waiting[$0]?.first }
            guard !round.isEmpty else { break }
            next += round.sorted { rank($0) < rank($1) }
            for task in round {
                waiting[task.projectId]?.removeFirst()
                if waiting[task.projectId]?.isEmpty == true { waiting[task.projectId] = nil }
            }
        }
        openCounts = Dictionary(grouping: open, by: \.projectId).mapValues(\.count)
        if let start = Day.date(from: day).map({ Int64($0.timeIntervalSince1970 * 1000) }) {
            finishedToday = tasks.filter { $0.status == .done && ($0.completedAt ?? 0) >= start }
                .sorted { ($0.completedAt ?? 0) > ($1.completedAt ?? 0) }
        }
    }

    init(_ model: AppModel) {
        let all = model.tasks, filter = model.homeFilter, blocked = model.blockedTaskIDs
        self.init(tasks: filter.isActive ? all.filter { filter.matches($0, blocked: blocked) } : all, projectIDs: model.projects.map(\.id))
        if filter.isActive {
            openCounts = Dictionary(grouping: all.filter { $0.status != .done }, by: \.projectId).mapValues(\.count)
        }
    }

    /// All of it, in the order to do it.
    var queue: [TaskItem] { late + today + started + week + next }

    /// "One thing is late and two are due today. Claude is working on “Write the About page”."
    var summary: String {
        let dates = switch (late.count, today.count) {
        case (0, 0) where queue.isEmpty: String(localized: "Nothing is left to do.")
        case (0, 0) where !started.isEmpty:
            started.count == 1 ? String(localized: "Nothing is due today, and one thing is in progress.")
                : String(localized: "Nothing is due today, and \(started.count) things are in progress.")
        case (0, 0): String(localized: "Nothing is late and nothing is due today.")
        case (0, 1): String(localized: "One thing is due today.")
        case (0, let due): String(localized: "\(due) things are due today.")
        case (1, 0): String(localized: "One thing is late, and nothing is due today.")
        case (let late, 0): String(localized: "\(late) things are late, and nothing is due today.")
        case (1, 1): String(localized: "One thing is late and one is due today.")
        case (1, let due): String(localized: "One thing is late and \(due) are due today.")
        case (let late, 1): String(localized: "\(late) things are late and one is due today.")
        case (let late, let due): String(localized: "\(late) things are late and \(due) are due today.")
        }
        return [Self.spelled(dates), Self.agentSentence(queue)].compactMap(\.self).joined(separator: " ")
    }

    /// What agents are doing now: "Claude is working on “Write the About page”."
    static func agentSentence(_ tasks: [TaskItem]) -> String? {
        let held = tasks.filter { $0.agentSession == .working }
        guard let first = held.first else { return nil }
        return held.count == 1 ? String(localized: "\(name(ofAgentOn: first)) is working on “\(first.title)”.")
            : spelled(String(localized: "Agents are working on \(held.count) things."))
    }

    /// Small numbers as words, as English text has them: "Two things are late and three are due today."
    /// Russian keeps the digits, since its number words change with the sentence.
    static func spelled(_ sentence: String) -> String {
        guard !AppLanguage.isRussian else { return sentence }
        let words = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
        let text = sentence.split(separator: " ", omittingEmptySubsequences: false)
            .map { part in Int(part).flatMap { words.indices.contains($0) ? words[$0] : nil } ?? String(part) }
            .joined(separator: " ")
        return text.prefix(1).uppercased() + text.dropFirst()
    }

    static func name(ofAgentOn task: TaskItem) -> String {
        task.agent.isEmpty ? String(localized: "An agent") : task.agent.prefix(1).uppercased() + task.agent.dropFirst()
    }

    /// Who holds it, in a few words; `nil` when nobody does.
    static func agentNote(_ task: TaskItem) -> String? {
        switch task.agentSession {
        case .working: String(localized: "\(name(ofAgentOn: task)) is on it")
        case .blocked: String(localized: "\(name(ofAgentOn: task)) is stuck")
        default: nil
        }
    }

    /// When it is due, in words that fit its group: "since Friday", "tomorrow", "Wednesday", "12 Jan".
    static func dueNote(_ task: TaskItem) -> String? {
        guard let due = task.dueDate, let date = Day.date(from: due), due < Day.today else { return dueDay(task) }
        if due == Day.string(daysFromToday: -1) { return String(localized: "since yesterday") }
        guard isNear(due) else { return String(localized: "since \(Day.label(for: due))") }
        return since(weekday: Calendar.current.component(.weekday, from: date))
    }

    /// Whole texts, since a weekday changes its form after "since" in other languages.
    private static func since(weekday: Int) -> String {
        switch weekday {
        case 1: String(localized: "since Sunday")
        case 2: String(localized: "since Monday")
        case 3: String(localized: "since Tuesday")
        case 4: String(localized: "since Wednesday")
        case 5: String(localized: "since Thursday")
        case 6: String(localized: "since Friday")
        default: String(localized: "since Saturday")
        }
    }

    /// Within a week, where a weekday says enough.
    private static func isNear(_ due: String) -> Bool {
        due > Day.string(daysFromToday: -7) && due <= Day.string(daysFromToday: 6)
    }

    /// The day it is due: "yesterday", "tomorrow", "Friday", "12 Jan".
    static func dueDay(_ task: TaskItem) -> String? {
        guard let due = task.dueDate, let date = Day.date(from: due) else { return nil }
        if due == Day.today { return String(localized: "today") }
        if due == Day.string(daysFromToday: 1) { return String(localized: "tomorrow") }
        if due == Day.string(daysFromToday: -1) { return String(localized: "yesterday") }
        return isNear(due) ? date.formatted(.dateTime.weekday(.wide)) : Day.label(for: due)
    }
}
