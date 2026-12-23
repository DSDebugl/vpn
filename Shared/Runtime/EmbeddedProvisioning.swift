import Foundation

/// Parses the signed bundle's `embedded.mobileprovision` at runtime to automatically discover
/// the active P12 / Ad Hoc certificate's Team ID, App Groups, and Keychain Access Groups.
enum EmbeddedProvisioning {
    struct Entitlements: Sendable {
        let teamID: String?
        let appGroups: [String]
        let keychainGroups: [String]
    }

    static let current: Entitlements = load()

    private static func load() -> Entitlements {
        for url in candidateProfileURLs() {
            if let parsed = parse(url: url) {
                return parsed
            }
        }
        return Entitlements(teamID: nil, appGroups: [], keychainGroups: [])
    }

    private static func candidateProfileURLs() -> [URL] {
        var urls: [URL] = []
        if let direct = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision") {
            urls.append(direct)
        }
        // When running inside PacketTunnel.appex, also check the containing .app bundle.
        let bundleURL = Bundle.main.bundleURL
        if bundleURL.pathExtension == "appex" {
            let hostProfile = bundleURL
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .appendingPathComponent("embedded.mobileprovision")
            urls.append(hostProfile)
        }
        return urls
    }

    private static func parse(url: URL) -> Entitlements? {
        guard let data = try? Data(contentsOf: url),
              let start = data.range(of: Data("<plist".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex) else {
            return nil
        }
        let plistData = data[start.lowerBound..<end.upperBound]
        guard let root = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil) as? [String: Any],
              let ent = root["Entitlements"] as? [String: Any] else {
            return nil
        }
        let appGroups = ((ent["com.apple.security.application-groups"] as? [String]) ?? []).sorted()
        let keychainGroups = (ent["keychain-access-groups"] as? [String]) ?? []
        // P1-5: Resolve 10-char App ID prefix in strict order:
        // ApplicationIdentifierPrefix -> application-identifier prefix -> com.apple.developer.team-identifier.
        var teamID: String?
        if let prefixes = root["ApplicationIdentifierPrefix"] as? [String],
           let first = prefixes.first, first.count == 10 {
            teamID = first
        }
        if teamID == nil, let appID = ent["application-identifier"] as? String,
           let dot = appID.firstIndex(of: ".") {
            let prefix = String(appID[..<dot])
            if prefix.count == 10 { teamID = prefix }
        }
        if teamID == nil {
            teamID = ent["com.apple.developer.team-identifier"] as? String
        }
        return Entitlements(teamID: teamID, appGroups: appGroups, keychainGroups: keychainGroups)
    }
}
