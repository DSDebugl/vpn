import Foundation
import os

enum AppLanguage: String, Codable, CaseIterable, Identifiable, Sendable {
    case system, simplifiedChinese = "zh-Hans", english = "en", traditionalChinese = "zh-Hant", persian = "fa"
    static let supported: [Self] = [.simplifiedChinese, .english, .traditionalChinese, .persian]
    var id: String { rawValue }
    func resolved(preferredLanguages: [String]) -> Self {
        guard self == .system else { return self }
        let code = preferredLanguages.first?.lowercased() ?? ""
        if code.hasPrefix("zh") {
            return code.contains("hant") || code.contains("tw") || code.contains("hk") || code.contains("mo") ? .traditionalChinese : .simplifiedChinese
        }
        if code.hasPrefix("fa") { return .persian }
        if code.hasPrefix("en") { return .english }
        return .english
    }
    var resolved: Self { resolved(preferredLanguages: Locale.preferredLanguages) }
    var locale: Locale { Locale(identifier: resolved.rawValue) }
    var isRightToLeft: Bool { resolved == .persian }
    private static let didCheckLegacyLanguage = OSAllocatedUnfairLock(initialState: false)

    // Shared with the provider via App Group JSON store so language survives p12 Bundle ID resigning.
    static var current: Self {
        if let stored = AppGroupPreferences.shared.string(forKey: "appLanguage").flatMap(Self.init(rawValue:)) {
            return stored.resolved
        }
        let shouldCheckLegacy: Bool = didCheckLegacyLanguage.withLock { checked in
            guard !checked else { return false }
            checked = true
            return true
        }
        if shouldCheckLegacy,
           let legacy = UserDefaults(suiteName: AppIdentity.effectiveAppGroup)?.string(forKey: "appLanguage"),
           let parsed = Self(rawValue: legacy) {
            AppGroupPreferences.shared.set(legacy, forKey: "appLanguage")
            return parsed.resolved
        }
        return Self.system.resolved
    }
    func persistSelection() {
        AppGroupPreferences.shared.set(rawValue, forKey: "appLanguage")
    }
    var bundle: Bundle {
        guard let path = Bundle.main.path(forResource: resolved.rawValue, ofType: "lproj"), let bundle = Bundle(path: path) else { return .main }
        return bundle
    }
}

/// Retains the translation key and interpolation values, including in persisted progress.
/// Rendering at the view boundary lets an in-flight scan change languages immediately.
struct LocalizedText: Equatable, Codable, Sendable, ExpressibleByStringLiteral, ExpressibleByStringInterpolation, CustomStringConvertible {
    let key: String
    let arguments: [LocalizedText]
    init(_ key: String) { self.key = key; arguments = [] }
    private init(key: String, arguments: [LocalizedText]) { self.key = key; self.arguments = arguments }
    init(stringLiteral value: String) { self.init(value) }
    init(stringInterpolation: StringInterpolation) { key = stringInterpolation.key; arguments = stringInterpolation.arguments }
    struct StringInterpolation: StringInterpolationProtocol {
        var key = ""
        var arguments: [LocalizedText] = []
        init(literalCapacity: Int, interpolationCount: Int) { key.reserveCapacity(literalCapacity); arguments.reserveCapacity(interpolationCount) }
        mutating func appendLiteral(_ literal: String) { key += literal.replacingOccurrences(of: "%", with: "%%") }
        mutating func appendInterpolation(_ value: LocalizedText) { arguments.append(value); key += "%\(arguments.count)$@" }
        mutating func appendInterpolation<T>(_ value: T) { appendInterpolation(LocalizedText(String(describing: value))) }
    }
    var source: String { render(key, arguments: arguments.map(\.source), locale: Locale(identifier: "zh-Hans")) }
    var description: String { source }
    func localized(in language: AppLanguage = .current) -> String {
        let format = language.bundle.localizedString(forKey: key, value: key, table: "Localizable")
        let values = arguments.map { argument -> String in
            let value = argument.localized(in: language)
            return language.isRightToLeft ? "\u{2068}" + value + "\u{2069}" : value
        }
        return render(format, arguments: values, locale: language.locale)
    }
    private func render(_ format: String, arguments: [String], locale _: Locale) -> String {
        guard !arguments.isEmpty else { return format }
        var out = ""
        out.reserveCapacity(format.count + arguments.reduce(0) { $0 + $1.count })
        var i = format.startIndex
        var nextSequential = 0
        while i < format.endIndex {
            let ch = format[i]
            if ch != "%" {
                out.append(ch)
                i = format.index(after: i)
                continue
            }
            let next = format.index(after: i)
            guard next < format.endIndex else {
                out.append("%")
                break
            }
            let nch = format[next]
            if nch == "%" {
                out.append("%")
                i = format.index(after: next)
                continue
            }
            if nch == "@" {
                if nextSequential < arguments.count {
                    out.append(arguments[nextSequential])
                    nextSequential += 1
                    i = format.index(after: next)
                    continue
                }
                out.append("%")
                i = next
                continue
            }
            if nch.isASCII, nch.isNumber {
                var j = next
                var posVal = 0
                var overflow = false
                while j < format.endIndex, let d = format[j].wholeNumberValue, format[j].isASCII {
                    if posVal > 10_000 {
                        overflow = true
                    } else {
                        posVal = posVal * 10 + d
                    }
                    j = format.index(after: j)
                }
                if !overflow,
                   posVal >= 1,
                   posVal <= arguments.count,
                   j < format.endIndex,
                   format[j] == "$" {
                    let afterDollar = format.index(after: j)
                    if afterDollar < format.endIndex, format[afterDollar] == "@" {
                        out.append(arguments[posVal - 1])
                        i = format.index(after: afterDollar)
                        continue
                    }
                }
            }
            // Malformed or unsupported specifier: preserve literal '%' safely without invoking C varargs.
            out.append("%")
            i = next
        }
        return out
    }
    private enum CodingKeys: CodingKey { case key, arguments }
    init(from decoder: Decoder) throws {
        // Progress written by older versions stored plain strings.
        if let value = try? decoder.singleValueContainer().decode(String.self) { self.init(value); return }
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(key: try container.decode(String.self, forKey: .key), arguments: try container.decode([LocalizedText].self, forKey: .arguments))
    }
    func encode(to encoder: Encoder) throws {
        if arguments.isEmpty { var container = encoder.singleValueContainer(); try container.encode(key) }
        else {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(key, forKey: .key); try container.encode(arguments, forKey: .arguments)
        }
    }
}
