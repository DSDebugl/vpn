import SwiftUI
import UIKit

enum DSTheme {
    /// Adapts automatically: #007AFF in Light Mode, brighter #0A84FF in Dark Mode for crisp OLED contrast.
    static let sapphire = Color(UIColor.systemBlue)
    static let cyan = Color(UIColor.systemCyan)
    static let emerald = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.18, green: 0.83, blue: 0.58, alpha: 1)
            : UIColor(red: 0.06, green: 0.73, blue: 0.51, alpha: 1)
    })

    static func latencyColor(_ ms: Int?) -> Color {
        guard let ms else { return .secondary }
        if ms < 0 { return .red }
        if ms < 120 { return emerald }
        if ms < 250 { return .orange }
        return .red
    }

    static func latencyQualityLabel(_ ms: Int?) -> LocalizedText {
        guard let ms else { return "未测" }
        if ms < 0 { return "超时" }
        if ms < 120 { return "极佳" }
        if ms < 250 { return "良好" }
        return "较慢"
    }
}

extension UserSettings.Theme {
    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}
