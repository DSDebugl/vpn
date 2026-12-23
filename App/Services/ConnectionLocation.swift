import Foundation

/// Metadata observed through the current WARP tunnel, never inferred from the ingress IP.
struct ConnectionLocation: Equatable, Sendable {
    let country: String
    let colo: String
    let ip: String?

    private struct ColoInfo {
        let countryCode: String
        let zhHans: String
        let zhHant: String
        let en: String
    }

    private static let coloTable: [String: ColoInfo] = [
        // Asia-Pacific
        "SIN": .init(countryCode: "SG", zhHans: "新加坡", zhHant: "新加坡", en: "Singapore"),
        "HKG": .init(countryCode: "HK", zhHans: "中国香港", zhHant: "中國香港", en: "Hong Kong"),
        "TPE": .init(countryCode: "TW", zhHans: "中国台湾 · 台北", zhHant: "中國台灣 · 台北", en: "Taipei"),
        "KHH": .init(countryCode: "TW", zhHans: "中国台湾 · 高雄", zhHant: "中國台灣 · 高雄", en: "Kaohsiung"),
        "MFM": .init(countryCode: "MO", zhHans: "中国澳门", zhHant: "中國澳門", en: "Macau"),
        "NRT": .init(countryCode: "JP", zhHans: "日本 · 东京", zhHant: "日本 · 東京", en: "Tokyo"),
        "HND": .init(countryCode: "JP", zhHans: "日本 · 东京", zhHant: "日本 · 東京", en: "Tokyo"),
        "KIX": .init(countryCode: "JP", zhHans: "日本 · 大阪", zhHant: "日本 · 大阪", en: "Osaka"),
        "FUK": .init(countryCode: "JP", zhHans: "日本 · 福冈", zhHant: "日本 · 福岡", en: "Fukuoka"),
        "ICN": .init(countryCode: "KR", zhHans: "韩国 · 首尔", zhHant: "韓國 · 首爾", en: "Seoul"),
        "BKK": .init(countryCode: "TH", zhHans: "曼谷", zhHant: "曼谷", en: "Bangkok"),
        "KUL": .init(countryCode: "MY", zhHans: "吉隆坡", zhHant: "吉隆坡", en: "Kuala Lumpur"),
        "MNL": .init(countryCode: "PH", zhHans: "马尼拉", zhHant: "馬尼拉", en: "Manila"),
        "CGK": .init(countryCode: "ID", zhHans: "雅加达", zhHant: "雅加達", en: "Jakarta"),
        "SGN": .init(countryCode: "VN", zhHans: "胡志明市", zhHant: "胡志明市", en: "Ho Chi Minh"),
        "HAN": .init(countryCode: "VN", zhHans: "河内", zhHant: "河內", en: "Hanoi"),
        "BOM": .init(countryCode: "IN", zhHans: "孟买", zhHant: "孟買", en: "Mumbai"),
        "DEL": .init(countryCode: "IN", zhHans: "新德里", zhHant: "新德里", en: "New Delhi"),
        "SYD": .init(countryCode: "AU", zhHans: "悉尼", zhHant: "雪梨", en: "Sydney"),
        "MEL": .init(countryCode: "AU", zhHans: "墨尔本", zhHant: "墨爾本", en: "Melbourne"),
        "AKL": .init(countryCode: "NZ", zhHans: "奥克兰", zhHant: "奧克蘭", en: "Auckland"),
        // North America
        "LAX": .init(countryCode: "US", zhHans: "美国 · 洛杉矶", zhHant: "美國 · 洛杉磯", en: "Los Angeles"),
        "SJC": .init(countryCode: "US", zhHans: "美国 · 圣何塞", zhHant: "美國 · 聖荷西", en: "San Jose"),
        "SFO": .init(countryCode: "US", zhHans: "美国 · 旧金山", zhHant: "美國 · 舊金山", en: "San Francisco"),
        "SEA": .init(countryCode: "US", zhHans: "美国 · 西雅图", zhHant: "美國 · 西雅圖", en: "Seattle"),
        "ORD": .init(countryCode: "US", zhHans: "芝加哥", zhHant: "芝加哥", en: "Chicago"),
        "DFW": .init(countryCode: "US", zhHans: "达拉斯", zhHant: "達拉斯", en: "Dallas"),
        "IAD": .init(countryCode: "US", zhHans: "华盛顿", zhHant: "華盛頓", en: "Ashburn"),
        "EWR": .init(countryCode: "US", zhHans: "纽约", zhHant: "紐約", en: "Newark"),
        "JFK": .init(countryCode: "US", zhHans: "纽约", zhHant: "紐約", en: "New York"),
        "MIA": .init(countryCode: "US", zhHans: "迈阿密", zhHant: "邁阿密", en: "Miami"),
        "ATL": .init(countryCode: "US", zhHans: "亚特兰大", zhHant: "亞特蘭大", en: "Atlanta"),
        "DEN": .init(countryCode: "US", zhHans: "丹佛", zhHant: "丹佛", en: "Denver"),
        "PHX": .init(countryCode: "US", zhHans: "凤凰城", zhHant: "鳳凰城", en: "Phoenix"),
        "YVR": .init(countryCode: "CA", zhHans: "温哥华", zhHant: "溫哥華", en: "Vancouver"),
        "YYZ": .init(countryCode: "CA", zhHans: "多伦多", zhHant: "多倫多", en: "Toronto"),
        // Europe & Middle East
        "LHR": .init(countryCode: "GB", zhHans: "伦敦", zhHant: "倫敦", en: "London"),
        "FRA": .init(countryCode: "DE", zhHans: "法兰克福", zhHant: "法蘭克福", en: "Frankfurt"),
        "AMS": .init(countryCode: "NL", zhHans: "阿姆斯特丹", zhHant: "阿姆斯特丹", en: "Amsterdam"),
        "CDG": .init(countryCode: "FR", zhHans: "巴黎", zhHant: "巴黎", en: "Paris"),
        "ZRH": .init(countryCode: "CH", zhHans: "苏黎世", zhHant: "蘇黎世", en: "Zurich"),
        "ARN": .init(countryCode: "SE", zhHans: "斯德哥尔摩", zhHant: "斯德哥爾摩", en: "Stockholm"),
        "MAD": .init(countryCode: "ES", zhHans: "马德里", zhHant: "馬德里", en: "Madrid"),
        "MXP": .init(countryCode: "IT", zhHans: "米兰", zhHant: "米蘭", en: "Milan"),
        "DXB": .init(countryCode: "AE", zhHans: "迪拜", zhHant: "杜拜", en: "Dubai"),
        "IST": .init(countryCode: "TR", zhHans: "伊斯坦布尔", zhHant: "伊斯坦堡", en: "Istanbul")
    ]

    init(country: String, colo: String, ip: String? = nil) {
        self.country = country
        self.colo = colo
        self.ip = ip
    }

    init?(trace: Data, requireWARP: Bool = true) {
        let fields = Dictionary(String(decoding: trace, as: UTF8.self).split(whereSeparator: \.isNewline).compactMap { line -> (String, String)? in
            let pair = line.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { return nil }
            return (String(pair[0]), String(pair[1]).trimmingCharacters(in: .whitespaces))
        }, uniquingKeysWith: { _, last in last })
        guard (!requireWARP || ["on", "plus"].contains(fields["warp"] ?? "")),
              let country = fields["loc"]?.uppercased(), country.utf8.count == 2,
              country.utf8.allSatisfy({ (65...90).contains($0) }),
              Self.isISORegion(country),
              let colo = fields["colo"]?.uppercased(), colo.utf8.count == 3,
              colo.utf8.allSatisfy({ (65...90).contains($0) }) else { return nil }
        self.country = country
        self.colo = colo
        let rawIP = fields["ip"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.ip = (rawIP?.isEmpty == false) ? rawIP : nil
    }

    private static func isISORegion(_ code: String) -> Bool {
        Locale.Region.isoRegions.contains { $0.identifier == code }
    }

    /// Real edge datacenter country code (e.g. SIN -> SG, LAX -> US), falling back to trace `loc`.
    var effectiveCountryCode: String {
        Self.coloTable[colo]?.countryCode ?? country
    }

    func localizedCountryName(in language: AppLanguage) -> String {
        language.locale.localizedString(forRegionCode: effectiveCountryCode) ?? effectiveCountryCode
    }

    /// Clean airport-style region display (e.g. "新加坡", "洛杉矶", "香港").
    func regionTitle(in language: AppLanguage) -> String {
        if let info = Self.coloTable[colo] {
            switch language.resolved {
            case .simplifiedChinese: return info.zhHans
            case .traditionalChinese: return info.zhHant
            default: return info.en
            }
        }
        return "\(localizedCountryName(in: language)) · \(colo)"
    }

    var label: String { "地区: \(regionTitle(in: .simplifiedChinese))" }
    func localizedLabel(in language: AppLanguage) -> String {
        regionTitle(in: language)
    }
}
