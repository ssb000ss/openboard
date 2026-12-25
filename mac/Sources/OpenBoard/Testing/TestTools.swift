import OpenBoardCore
import SwiftUI

/// The snapshot runner (`APP_SNAPSHOT`), the stress runner (`APP_STRESS`), and sample data (`APP_SEED`)
/// are compiled only with test tools: `./build.sh` has them, a shipped build (`--dmg`) leaves them out.
enum TestTools {
    /// Fills an empty store with the sample projects.
    static func seed(_ store: ProjectStore) throws {
        #if TEST_TOOLS
        try SeedData.fillIfEmpty(store)
        #else
        unavailable("APP_SEED")
        #endif
    }

    /// A test run asked for a tool this build doesn't have: say so and stop, rather than sit open.
    static func unavailable(_ variable: String) -> Never {
        FileHandle.standardError.write(Data("\(variable) needs test tools: build with ./build.sh, not --dmg\n".utf8))
        exit(2)
    }
}

extension View {
    /// Starts the snapshot or stress runner when a test run asks for one.
    func runsTestTools(_ model: AppModel) -> some View {
        #if TEST_TOOLS
        task { await SnapshotRunner.runIfRequested(model: model) }
            .task { await StressRunner.runIfRequested(model: model) }
            .task { await DragProfile.runIfRequested(model: model) }
            .task { LockChecks.runIfRequested() }
            .task { SecretsChecks.runIfRequested() }
        #else
        task {
            let environment = ProcessInfo.processInfo.environment
            for variable in ["APP_SNAPSHOT", "APP_STRESS", "APP_DRAG_PROFILE", "APP_LOCK_CHECK", "APP_SECRETS_CHECK"] where environment[variable] != nil {
                TestTools.unavailable(variable)
            }
        }
        #endif
    }
}
