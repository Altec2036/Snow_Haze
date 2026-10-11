import SwiftUI

@main
struct SnowHazeApp: App {
    @AppStorage(PrefKey.theme) private var themeRaw = AppTheme.system.rawValue

    init() {
        GothicFont.registerBundledFonts()
        snow_set_log_callback(snowLogTrampoline)
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .preferredColorScheme(currentTheme.colorScheme)
        }
    }

    private var currentTheme: AppTheme {
        AppTheme(rawValue: themeRaw) ?? .system
    }
}

private let snowLogTrampoline: @convention(c) (UnsafePointer<CChar>?) -> Void = { cStr in
    guard let cStr else { return }
    let line = String(cString: cStr)
    LogCapture.shared.append(line)
}
