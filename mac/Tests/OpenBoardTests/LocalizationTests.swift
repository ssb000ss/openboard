import Foundation
import XCTest
@testable import OpenBoard

/// The Russian files themselves, as the app's bundle has them.
final class LocalizationTests: XCTestCase {
    private static let folder = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appending(path: "Resources/ru.lproj")
    private let russian = Locale(identifier: "ru_RU")

    private func bundle() throws -> Bundle { try XCTUnwrap(Bundle(url: Self.folder)) }

    @MainActor func testCountedTextsUseTheRussianForms() throws {
        let bundle = try bundle()
        func tasks(_ count: Int) -> String { String(localized: "\(count) tasks", bundle: bundle, locale: russian) }
        XCTAssertEqual([1, 2, 5, 11, 21, 104].map(tasks), ["1 задача", "2 задачи", "5 задач", "11 задач", "21 задача", "104 задачи"])
    }

    @MainActor func testValuesKeepTheirPlacesInCountedTexts() throws {
        let bundle = try bundle()
        let done = 2, total = 7, late = 3, due = 4, lane = "Review"
        XCTAssertEqual(String(localized: "\(done) of \(total) things are done.", bundle: bundle, locale: russian), "Готовы 2 задачи из 7.")
        XCTAssertEqual(String(localized: "\(late) things are late and \(due) are due today.", bundle: bundle, locale: russian),
                       "Просрочены 3 задачи, и ещё 4 на сегодня.")
        XCTAssertEqual(String(localized: "Fold \(lane), \(total) work items", bundle: bundle, locale: russian), "Свернуть «Review», 7 задач")
        XCTAssertEqual(String(localized: "\(total) older hidden · \(lane) shown", bundle: bundle, locale: russian), "Скрыто 7 старых · показано: Review")
    }

    @MainActor func testCoreMessagesAreTranslatedWithWhatTheyName() throws {
        let file = Self.folder.appending(path: "Core.strings")
        let text = CoreText(try XCTUnwrap(NSDictionary(contentsOf: file) as? [String: String]))
        XCTAssertEqual(text.localized("Wrong password."), "Неверный пароль.")
        XCTAssertEqual(text.localized("Another project already uses the key WEB."), "Ключ WEB уже занят другим проектом.")
        XCTAssertEqual(text.localized("Task title cannot be empty."), "Поле «Название задачи» не может быть пустым.")
        XCTAssertEqual(text.localized("WEB-1 is held by codex, not claude."), "Задачу WEB-1 держит codex, а не claude.")
        XCTAssertEqual(text.localized("claude · Working"), "claude · работает")
        XCTAssertEqual(text.localized("Something new in the core."), "Something new in the core.")
    }

    @MainActor func testAPeriodTheCoreAddsDoesNotHideATranslation() {
        let text = CoreText(["'%@' never comes round": "«%1$@» никогда не наступит"])
        XCTAssertEqual(text.localized("'0 0 31 2 *' never comes round."), "«0 0 31 2 *» никогда не наступит.")
    }

    @MainActor func testAConnectorsOwnWordsStayAsTheyAre() {
        let text = CoreText(["Needs %@.": "Нужно заполнить: %1$@.", "%@ couldn't start: %@": "«%1$@» не запустился: %2$@", "Connected.": "Подключено."])
        XCTAssertEqual(text.localized(run: "Needs a new token.", of: "Inbox"), "Needs a new token.")
        XCTAssertEqual(text.localized(run: "The server couldn't start: disk full", of: "Inbox"), "The server couldn't start: disk full")
        XCTAssertEqual(text.localized(run: "Inbox couldn't start: no file", of: "Inbox"), "«Inbox» не запустился: no file")
        XCTAssertEqual(text.localized(run: "Connected.", of: "Inbox"), "Подключено.")
    }

    @MainActor func testWhatAMessageNamesIsNeverReadAsAFormat() {
        let text = CoreText(["Lost %@ of %@.": "Из %2$@ пропало %1$@.", "Full: %@": "100% занято: %1$@"])
        XCTAssertEqual(text.localized("Lost 50%2$@ (a+b) of x%1$@y."), "Из x%1$@y пропало 50%2$@ (a+b).")
        XCTAssertEqual(text.localized("Full: disk"), "100% занято: disk")
    }

    @MainActor func testTheSavedLanguageIsReadBack() {
        XCTAssertEqual(AppLanguage.choice(from: nil), .system)
        XCTAssertEqual(AppLanguage.choice(from: ["ru-KZ", "en"]), .russian)
        XCTAssertEqual(AppLanguage.choice(from: ["en"]), .english)
        XCTAssertEqual(AppLanguage.choice(from: ["de-DE"]), .system)
    }
}
