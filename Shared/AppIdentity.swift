import Foundation
import os

/// Centralized application identifiers with automatic runtime discovery from signed P12 profiles.
enum AppIdentity {
    static let displayName = "DSVPN"
    static let author = "DS"
    static let fallbackVersion = "8.1.2"
    static let bundleID = "com.DSVPN.app"
    static let providerID = "com.DSVPN.app.PacketTunnel"
    static let appGroup = "group.com.DSVPN.app"
    static let keychainService = "com.DSVPN.app.warp.account.v1"
    static var diagnosticsSubsystem: String { effectiveBundleID }
    static var tunnelQueueLabel: String { "\(effectiveBundleID).tunnel" }
    static var controlNotificationName: String { "\(effectiveBundleID).control.updated" }
    static let traceQueueLabel = "DSVPN.trace"
    static let vpnDisplayDescription = "DSVPN · WARP"
    static let sharedKeychainSuffix = ".com.DSVPN.app.shared"
    static var effectiveSharedKeychainSuffix: String { ".\(effectiveBundleID).shared" }

    /// Resolves the actual main app Bundle ID at runtime (inspecting the host `.app` bundle first when inside any `.appex`).
    static var effectiveBundleID: String {
        guard let raw = Bundle.main.bundleIdentifier, !raw.isEmpty, !raw.contains("xctest") else {
            return bundleID
        }
        if Bundle.main.bundleURL.pathExtension == "appex" {
            let hostAppURL = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent()
            if hostAppURL.pathExtension == "app",
               let hostID = Bundle(url: hostAppURL)?.bundleIdentifier,
               !hostID.isEmpty, !hostID.contains("xctest") {
                return hostID
            }
        }
        if raw.hasSuffix(".PacketTunnel") {
            return String(raw.dropLast(".PacketTunnel".count))
        }
        if Bundle.main.bundleURL.pathExtension == "appex", let dot = raw.lastIndex(of: ".") {
            let parent = String(raw[..<dot])
            if !parent.isEmpty { return parent }
        }
        return raw
    }

    /// Resolves the actual signed PacketTunnel extension Bundle ID (inspecting PlugIns/*.appex when in main app).
    static var effectiveProviderID: String {
        if Bundle.main.bundleURL.pathExtension == "appex",
           let ext = Bundle.main.object(forInfoDictionaryKey: "NSExtension") as? [String: Any],
           ext["NSExtensionPointIdentifier"] as? String == "com.apple.networkextension.packet-tunnel",
           let id = Bundle.main.bundleIdentifier, !id.isEmpty {
            return id
        }
        let pluginsURL: URL? = {
            if Bundle.main.bundleURL.pathExtension == "appex" {
                return Bundle.main.bundleURL.deletingLastPathComponent()
            }
            return Bundle.main.builtInPlugInsURL
        }()
        if let pluginsURL,
           let items = try? FileManager.default.contentsOfDirectory(at: pluginsURL, includingPropertiesForKeys: nil) {
            for item in items where item.pathExtension == "appex" {
                if let bundle = Bundle(url: item),
                   let ext = bundle.object(forInfoDictionaryKey: "NSExtension") as? [String: Any],
                   ext["NSExtensionPointIdentifier"] as? String == "com.apple.networkextension.packet-tunnel",
                   let id = bundle.bundleIdentifier, !id.isEmpty {
                    return id
                }
            }
        }
        return "\(effectiveBundleID).PacketTunnel"
    }

    private static let appGroupStateLock = OSAllocatedUnfairLock<(adopted: String?, cachedDefault: String?, mismatch: Bool)>(initialState: (nil, nil, false))

    /// True if PacketTunnel received a host App Group candidate that is inaccessible in the extension's sandbox.
    static var appGroupMismatchDetected: Bool {
        appGroupStateLock.withLock { $0.mismatch }
    }

    /// Adopts the host app's verified App Group inside PacketTunnel to eliminate p12 re-signing split-brain.
    static func adoptProviderAppGroup(_ candidate: String?) {
        guard let candidate, !candidate.isEmpty else { return }
        guard FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: candidate) != nil else {
            appGroupStateLock.withLock { $0.mismatch = true }
            return
        }
        appGroupStateLock.withLock { st in
            st.adopted = candidate
            st.mismatch = false
        }
    }

    static var effectiveAppGroup: String {
        if let existing = appGroupStateLock.withLock({ $0.adopted ?? $0.cachedDefault }) {
            return existing
        }
        let resolved = computeDefaultEffectiveAppGroup()
        return appGroupStateLock.withLock { st in
            if let adopted = st.adopted { return adopted }
            if let cached = st.cachedDefault { return cached }
            st.cachedDefault = resolved
            return resolved
        }
    }

    /// Resolves the default App Group deterministically, prioritizing the bundle-matched group.
    private static func computeDefaultEffectiveAppGroup() -> String {
        let fm = FileManager.default
        let derived = "group.\(effectiveBundleID)"
        if fm.containerURL(forSecurityApplicationGroupIdentifier: derived) != nil {
            return derived
        }
        let provisioningGroups = EmbeddedProvisioning.current.appGroups
        if let lastComp = effectiveBundleID.split(separator: ".").last.map(String.init), !lastComp.isEmpty {
            if let matched = provisioningGroups.first(where: {
                $0.hasSuffix(".\(lastComp)") && fm.containerURL(forSecurityApplicationGroupIdentifier: $0) != nil
            }) {
                return matched
            }
        }
        if fm.containerURL(forSecurityApplicationGroupIdentifier: appGroup) != nil {
            return appGroup
        }
        for candidate in provisioningGroups {
            if fm.containerURL(forSecurityApplicationGroupIdentifier: candidate) != nil {
                return candidate
            }
        }
        return provisioningGroups.first ?? appGroup
    }

    /// All App Group identifiers declared in the embedded mobileprovision profile.
    static var provisioningAppGroups: [String] {
        EmbeddedProvisioning.current.appGroups
    }

    /// Ordered candidate Keychain Access Groups matching the signed P12 Team ID and entitlements.
    /// Probing candidates in order avoids `-34018` lockouts on wildcard p12 + renamed Bundle ID builds.
    static var effectiveKeychainGroupCandidates: [String] {
        let prov = EmbeddedProvisioning.current
        var result: [String] = []
        func appendUnique(_ g: String) {
            if !g.isEmpty && !result.contains(g) { result.append(g) }
        }
        if let team = prov.teamID, !team.isEmpty {
            let preferred = "\(team)\(effectiveSharedKeychainSuffix)"
            let legacy = "\(team)\(sharedKeychainSuffix)"
            let hasWildcard = prov.keychainGroups.contains("\(team).*")
            if hasWildcard || prov.keychainGroups.contains(preferred) {
                appendUnique(preferred)
            }
            if hasWildcard || prov.keychainGroups.contains(legacy) {
                appendUnique(legacy)
            }
            for explicit in prov.keychainGroups where explicit.hasPrefix("\(team).") && !explicit.hasSuffix("*") {
                appendUnique(explicit)
            }
        }
        if let group = Bundle.main.object(forInfoDictionaryKey: "WARPKeychainGroup") as? String,
           !group.contains("$("), !group.isEmpty {
            let teamMatches = prov.teamID.flatMap { $0.isEmpty ? nil : $0 }.map { group.hasPrefix("\($0).") } ?? true
            if teamMatches && group.hasSuffix(effectiveSharedKeychainSuffix) {
                appendUnique(group)
            }
        }
        return result
    }

}
