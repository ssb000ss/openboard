import Foundation

/// Which app this is: OpenBoard, or OpenBoard Dev (`mac/build.sh --dev`), which is installed beside it
/// to try out changes. Decided when compiling, not from the bundle, so a Dev build can't fall back to
/// the real data.
enum AppVariant {
    #if OPENBOARD_DEV
    static let isDev = true
    /// The folder in Application Support that holds the store, backups, and connectors.
    static let dataFolder = "OpenBoard Dev"
    /// Black, so the two apps are easy to tell apart in the Dock.
    static let defaultIconLook = AppIconLook.dark
    #else
    static let isDev = false
    static let dataFolder = "OpenBoard"
    static let defaultIconLook = AppIconLook.light
    #endif

    static var defaultStorePath: String {
        URL.applicationSupportDirectory
            .appending(path: dataFolder, directoryHint: .isDirectory)
            .appending(path: "OpenBoard.sqlite")
            .path(percentEncoded: false)
    }

    /// Points the core, which only knows OpenBoard's own places, at the Dev build's: its store for the
    /// agent command, and a file beside the store for connector secrets, since the Keychain item is
    /// shared by name. Values the caller set stay.
    static func prepareEnvironment() {
        guard isDev else { return }
        setenv("OPENBOARD_STORE", defaultStorePath, 0)
        setenv("OPENBOARD_SECRETS", "file", 0)
    }
}
