import Foundation

enum RoutingMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case split, global
    var id: String { rawValue }
    var label: LocalizedText { self == .split ? "分流" : "全局" }
}

enum RoutingRegion: String, Codable, CaseIterable, Identifiable, Sendable {
    case cn, ir, ru
    var id: String { rawValue }
    var label: LocalizedText {
        switch self {
        case .cn: return "中国"
        case .ir: return "伊朗"
        case .ru: return "俄罗斯"
        }
    }
}

struct RoutingPreferences: Codable, Equatable, Sendable {
    var mode: RoutingMode = .split
    var region: RoutingRegion = .cn
}

/// Digest helper retained for split-rule revision validation.
enum RoutingManifest {
    static let host = "raw.githubusercontent.com"

    static func isDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

}
