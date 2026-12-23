import Foundation
import NetworkExtension
import XCTest
@testable import DSVPN

final class SettingsTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_790_000_000)
    private var identities: [WARPProtocol: WARPAccount] = [:]
    private func account(_ kind: WARPProtocol = .wg) -> WARPAccount {
        if let stored = identities[kind] { return stored }
        var value = WARPAccount.make(kind: kind)
        value.id = "settings-test"; value.token = "test-token"; value.state = .registered
        value.peerPublicKey = WARPConfiguration.peerKey
        value.ipv4 = "172.16.0.2"; value.ipv6 = WARPConfiguration.defaultTunnelIPv6
        identities[kind] = value
        return value
    }
    private func cache(settings: UserSettings) throws -> NodeCache {
        let result = ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: Array(repeating: 100, count: settings.strength.minimumRounds), testedAt: now, qualityVersion: 4)
        return try NodeCache(account: account(), results: [result], now: now, settings: settings)
    }
    private func config(_ settings: UserSettings, kind: WARPProtocol = .wg) throws -> [String: Any] {
        let node = settings.addressFamily == .ipv4 ? WARPEndpoint.fixtures(for: kind)[0] : WARPEndpoint(host: "2606:4700:103::1", port: 443, kind: kind)
        let text = try WARPConfiguration.render(endpoints: [node], selected: node, account: account(kind), tunnel: true, family: settings.addressFamily, settings: settings)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    func testSettingsValidationAndCacheDayRange() throws {
        var value = UserSettings()
        for mtu in [0, 1280, 1400, 1500] { value.mtu = mtu; XCTAssertNoThrow(try value.validated()) }
        for mtu in [-1, 1279, 1501] { value.mtu = mtu; XCTAssertThrowsError(try value.validated()) }
        value.mtu = 0
        for timeout in [1, 7, 30] { value.probeTimeout = timeout; XCTAssertNoThrow(try value.validated()) }
        value.probeTimeout = 31; XCTAssertThrowsError(try value.validated())
        value.probeTimeout = 5
        for days in [0, -1, Int.max] {
            value.cacheDays = days
            XCTAssertThrowsError(try value.validated())
        }
        value.cacheDays = 18; XCTAssertNoThrow(try value.validated())
        value.doNotSetDNS = true; XCTAssertThrowsError(try value.validated())
    }

    func testDNSSyntaxAndRoutingInjectionRejection() throws {
        var value = UserSettings()
        value.customDNS = "1.1.1.1\n[2606:4700:4700::1111]:53\ntls://dns.google\nhttps://cloudflare-dns.com/dns-query\n1.1.1.1"
        XCTAssertEqual(try value.dnsServers().count, 4)
        for text in ["999.999.999.999", "https://dns.google/#DIRECT", "https://user:pass@dns.google/dns-query", "https://dns.google/dns-query?route=DIRECT", "1.1.1.1:65536", "http://dns.google", "https://bad-.example/dns-query", "foo://1.1.1.1"] {
            value.customDNS = text; XCTAssertThrowsError(try value.validated(), text)
        }
    }

    func testSettingsFilePersistenceAndIPv6Migration() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try JSONEncoder().encode(NetworkPreferences(addressFamily: .ipv6)).write(to: root.appendingPathComponent("network-preferences.json"))
        XCTAssertEqual(try UserSettings.load(root: root).addressFamily, .ipv6)
        var value = UserSettings(); value.theme = .dark; value.cacheDays = 2; value.mtu = 1400; value.probeTimeout = 7
        value.autoConnectAfterOptimization = true
        try value.save(root: root)
        XCTAssertEqual(try UserSettings.load(root: root), value)
    }

    func testCacheTTLUsesOriginalCompletionTimeAndCanBeShortened() throws {
        let initial = UserSettings()
        let saved = try cache(settings: initial)
        var extended = initial; extended.cacheDays = 12
        XCTAssertTrue(saved.isValid(for: account(), now: now.addingTimeInterval(12 * 86_400 - 1), settings: extended))
        XCTAssertFalse(saved.isValid(for: account(), now: now.addingTimeInterval(12 * 86_400), settings: extended))
        XCTAssertEqual(saved.expiry(settings: extended), now.addingTimeInterval(12 * 86_400))
        XCTAssertEqual(saved.createdAt, now); XCTAssertEqual(saved.expiresAt, now.addingTimeInterval(initial.cacheLifetime))
        XCTAssertFalse(saved.isValid(for: account(), now: now.addingTimeInterval(initial.cacheLifetime), settings: initial))
    }

    func testLegacyCacheSettingsAndStoredExpiryMigrateWithoutLosingNodes() throws {
        for (hours, days) in [(0, UserSettings.defaultCacheDays), (6, UserSettings.defaultCacheDays), (12, 1), (24, 1), (48, 2)] {
            let data = Data("{\"cacheHours\":\(hours)}".utf8)
            let restored = try JSONDecoder().decode(UserSettings.self, from: data)
            XCTAssertEqual(restored.cacheDays, days)
            XCTAssertEqual(restored.cacheNeverExpires, hours == 0)
        }
        var settings = UserSettings()
        XCTAssertFalse(settings.autoConnectAfterOptimization)
        XCTAssertFalse(try JSONDecoder().decode(UserSettings.self, from: Data("{}".utf8)).autoConnectAfterOptimization)
        XCTAssertEqual(settings.cacheDays, UserSettings.defaultCacheDays)
        XCTAssertFalse(settings.cacheNeverExpires)
        XCTAssertEqual(settings.cacheLifetime, TimeInterval(UserSettings.defaultCacheDays) * UserSettings.secondsPerDay)
        settings.cacheDays = 13
        settings.cacheNeverExpires = true
        var restored = try JSONDecoder().decode(UserSettings.self, from: JSONEncoder().encode(settings))
        restored.cacheNeverExpires = false
        XCTAssertEqual(restored.cacheLifetime, 13 * 86_400)

        let saved = try cache(settings: restored)
        var old = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(saved)) as? [String: Any])
        old["expiresAt"] = now.addingTimeInterval(6 * 3600).timeIntervalSinceReferenceDate
        let legacy = try JSONDecoder().decode(NodeCache.self, from: JSONSerialization.data(withJSONObject: old))
        XCTAssertTrue(legacy.isValid(for: account(), now: now.addingTimeInterval(86_400), settings: restored))
        XCTAssertFalse(legacy.isValid(for: account(), now: now.addingTimeInterval(13 * 86_400), settings: restored))
    }

    func testThemeAndTTLDoNotInvalidateMeasurementsButNetworkChangesDo() throws {
        let initial = UserSettings(); let saved = try cache(settings: initial)
        var value = initial; value.theme = .dark; value.cacheDays = 1; value.autoConnectAfterOptimization = true
        XCTAssertTrue(saved.isValid(for: account(), now: now, settings: value))
        value = initial; value.mtu = 1400; XCTAssertFalse(saved.isValid(for: account(), now: now, settings: value))
        value = initial; value.probeTimeout = 7; XCTAssertFalse(saved.isValid(for: account(), now: now, settings: value))
        value = initial; value.customDNS = "8.8.8.8"; XCTAssertTrue(saved.isValid(for: account(), now: now, settings: value))
        value = initial; value.strength = .high; XCTAssertFalse(saved.isValid(for: account(), now: now, settings: value))
    }

    func testStrengthControlsCandidateBudgetAndCompleteSampleCount() throws {
        XCTAssertEqual(UserSettings.Strength.allCases.map(\.candidates), [48, 112, 224])
        XCTAssertEqual(UserSettings.Strength.allCases.map(\.workers), [6, 8, 10])
        XCTAssertEqual(UserSettings.Strength.allCases.map(\.minimumRounds), [2, 2, 3])
        for strength in UserSettings.Strength.allCases {
            var value = UserSettings(); value.strength = strength
            let saved = try cache(settings: value)
            XCTAssertEqual(saved.results[0].samples.count, strength.minimumRounds)
            XCTAssertTrue(saved.isValid(for: account(), now: now, settings: value))
            let candidates = EndpointCatalog.candidates(account: account(), limit: strength.candidates)
            let ipv6Candidates = EndpointCatalog.candidates(account: account(), family: .ipv6, limit: strength.candidates)
            XCTAssertEqual(ipv6Candidates.count, strength.candidates)
            XCTAssertLessThanOrEqual(candidates.count, strength.candidates)
        }
        XCTAssertGreaterThan(EndpointCatalog.candidates(account: account(), limit: 96).count, 48)
    }

    func testDNSLeakProtectionRoutesUpstreamAndBootstrapThroughSelectedProxy() throws {
        var value = UserSettings(); value.customDNS = "https://dns.google/dns-query\n8.8.8.8"
        let result = try config(value)
        let dns = try XCTUnwrap(result["dns"] as? [String: Any])
        for key in ["nameserver", "default-nameserver", "proxy-server-nameserver"] {
            XCTAssertTrue(try XCTUnwrap(dns[key] as? [String]).allSatisfy { $0.hasSuffix("#WG 8.39.125.159:2408") })
        }
        let proxies = try XCTUnwrap(result["proxies"] as? [[String: Any]])
        XCTAssertEqual(proxies[0]["remote-dns-resolve"] as? Bool, false)
        value.dnsLeakProtection = false
        let unprotected = try XCTUnwrap(config(value)["dns"] as? [String: Any])
        XCTAssertTrue(try XCTUnwrap(unprotected["nameserver"] as? [String]).allSatisfy { !$0.contains("#") })
    }


    func testNoDNSIssuedPreservesSystemDNSRoutesAndDisablesHijack() throws {
        var value = UserSettings(); value.doNotSetDNS = true; value.dnsLeakProtection = false; value.customDNS = "ignored#DIRECT"
        let settings = try TunnelNetworkSettings.make(endpoint: WARPEndpoint.fixtures[0], mtu: 1400, dnsAddress: "198.18.0.2", preferences: value,
            systemDNS: ["192.168.1.1", "2606:4700:4700::1111"])
        XCTAssertNil(settings.dnsSettings)
        XCTAssertEqual(settings.ipv4Settings?.includedRoutes?.map(\.destinationAddress), ["0.0.0.0"])
        XCTAssertEqual(settings.ipv6Settings?.includedRoutes?.map(\.destinationNetworkPrefixLength), [0])
        XCTAssertTrue(settings.ipv4Settings!.excludedRoutes!.contains { $0.destinationAddress == "192.168.1.1" })
        XCTAssertTrue(settings.ipv6Settings!.excludedRoutes!.contains { $0.destinationAddress == "2606:4700:4700::1111" })
        let result = try config(value)
        XCTAssertEqual((result["tun"] as? [String: Any])?["dns-hijack"] as? [String], [])
        XCTAssertFalse(String(describing: result).contains("ignored#DIRECT"))
    }

    func testAutomaticSelectionChoosesLowestPositiveLatency() {
        let nodes = WARPEndpoint.fixtures(for: .wg)
        let reliable = ProbeResult(endpoint: nodes[0], samples: [100, 110, 120], testedAt: now)
        let fast = ProbeResult(endpoint: nodes[1], samples: [20, -1, -1], testedAt: now)
        let failed = ProbeResult(endpoint: nodes[2], samples: [-1, -1, -1], testedAt: now)
        XCTAssertEqual(ProbeResult.fastest([reliable, fast, failed]), nodes[1])
        XCTAssertNil(ProbeResult.fastest([failed]))
    }
    func testLanguageMigrationPersistenceAndCacheIndependence() throws {
        let legacy = try JSONDecoder().decode(UserSettings.self, from: Data("{}".utf8))
        XCTAssertEqual(legacy.language, .system)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        var settings = UserSettings()
        let fingerprint = settings.measurementFingerprint
        for language in AppLanguage.supported {
            settings.language = language
            try settings.save(root: root)
            XCTAssertEqual(try UserSettings.load(root: root).language, language)
            XCTAssertEqual(settings.measurementFingerprint, fingerprint)
        }
    }

    func testSystemLanguageResolutionAndPersianDirection() {
        XCTAssertEqual(AppLanguage.system.resolved(preferredLanguages: ["zh-CN"]), .simplifiedChinese)
        for code in ["zh-Hant", "zh-TW", "zh-HK", "zh-MO"] {
            XCTAssertEqual(AppLanguage.system.resolved(preferredLanguages: [code]), .traditionalChinese)
        }
        XCTAssertEqual(AppLanguage.system.resolved(preferredLanguages: ["fa-IR"]), .persian)
        XCTAssertEqual(AppLanguage.system.resolved(preferredLanguages: ["fr-FR", "en-GB"]), .english)
        XCTAssertEqual(AppLanguage.system.resolved(preferredLanguages: ["fr-FR"]), .english)
        XCTAssertEqual(AppLanguage.system.resolved(preferredLanguages: ["fr-FR", "zh-CN"]), .english)
        XCTAssertEqual(AppLanguage.supported, [.simplifiedChinese, .english, .traditionalChinese, .persian])
        XCTAssertTrue(AppLanguage.persian.isRightToLeft)
        XCTAssertFalse(AppLanguage.english.isRightToLeft)
    }

    func testFourTranslationTablesHaveMatchingKeysAndPlaceholders() throws {
        let languages: [AppLanguage] = [.simplifiedChinese, .english, .traditionalChinese, .persian]
        let tables = try languages.map { language -> [String: String] in
            let url = try XCTUnwrap(language.bundle.url(forResource: "Localizable", withExtension: "strings"))
            return try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil) as? [String: String])
        }
        XCTAssertGreaterThan(tables[0].count, 250)
        let pattern = try NSRegularExpression(pattern: #"%[0-9]+\$@"#)
        func placeholders(_ value: String) -> [String] {
            pattern.matches(in: value, range: NSRange(value.startIndex..., in: value)).map { (value as NSString).substring(with: $0.range) }.sorted()
        }
        for table in tables {
            XCTAssertEqual(Set(table.keys), Set(tables[0].keys))
            for (key, translation) in table {
                XCTAssertFalse(translation.isEmpty, key)
                XCTAssertEqual(placeholders(key), placeholders(translation), key)
            }
        }
        XCTAssertEqual(LocalizedText("设置").localized(in: .english), "Settings")
        XCTAssertEqual(LocalizedText("设置").localized(in: .traditionalChinese), "設置")
        XCTAssertEqual(LocalizedText("设置").localized(in: .persian), "تنظیمات")
    }

    func testLocalizedProgressPreservesArgumentsAcrossLanguageChangesAndPersistence() throws {
        let value = PreparationProgress(stage: .candidates, fraction: 0.4, title: "生成候选端点",
            detail: "已汇总 \(12) 个 \("IPv6") 端点，准备分批检查")
        XCTAssertTrue(value.localizedDisplayTitle(in: .english).contains("Generating candidates"))
        XCTAssertTrue(value.detail.localized(in: .english).contains("12 IPv6 endpoints"))
        XCTAssertTrue(value.detail.localized(in: .traditionalChinese).contains("已匯總"))
        XCTAssertTrue(value.detail.localized(in: .persian).contains("IPv6"))
        let restored = try JSONDecoder().decode(PreparationProgress.self, from: JSONEncoder().encode(value))
        XCTAssertEqual(restored, value)
        let legacy = Data(#"{"stage":"retesting","fraction":0.7,"title":"验证 WARP 出口","detail":"节点缓存有效"}"#.utf8)
        let migrated = try JSONDecoder().decode(PreparationProgress.self, from: legacy)
        XCTAssertTrue(migrated.localizedDisplayTitle(in: .english).contains("Verifying WARP egress"))
    }

    func testConnectionLocationUsesASCIIColonsInEveryLanguage() throws {
        let value = try XCTUnwrap(ConnectionLocation(trace: Data("loc=JP\ncolo=NRT\nwarp=on".utf8)))
        XCTAssertEqual(value.label.filter { $0 == ":" }.count, 1)
        XCTAssertFalse(value.label.contains("："))
        for language in [AppLanguage.simplifiedChinese, .english, .traditionalChinese, .persian] {
            let label = value.localizedLabel(in: language)
            XCTAssertFalse(label.contains("："))
            XCTAssertFalse(label.isEmpty)
            XCTAssertFalse(label.unicodeScalars.contains { (0x1F1E6...0x1F1FF).contains($0.value) })
        }
    }


    func testFirstLaunchPinsSystemLanguageAndMigratesLegacySystemChoice() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let initial = try UserSettings.load(root: root)
        XCTAssertEqual(initial.language, AppLanguage.system.resolved)
        let url = root.appendingPathComponent("settings.json")
        let saved = try JSONDecoder().decode(UserSettings.self, from: Data(contentsOf: url))
        XCTAssertTrue(AppLanguage.supported.contains(saved.language))
        var chosen = initial; chosen.language = .english
        try chosen.save(root: root)
        XCTAssertEqual(try UserSettings.load(root: root).language, .english)
        try Data(#"{"language":"system"}"#.utf8).write(to: url)
        let readOnly = try UserSettings.load(root: root)
        XCTAssertEqual(readOnly.language, AppLanguage.system.resolved)
        XCTAssertEqual(try JSONDecoder().decode(UserSettings.self, from: Data(contentsOf: url)).language, .system)

        let migrated = try UserSettings.load(root: root, persistResolvedLanguage: true)
        XCTAssertEqual(migrated.language, AppLanguage.system.resolved)
        XCTAssertNotEqual(try JSONDecoder().decode(UserSettings.self, from: Data(contentsOf: url)).language, .system)
    }


    func testPrivacyProtectionModeMigrationAndDefaults() throws {
        let fresh = UserSettings()
        XCTAssertEqual(fresh.privacyMode, .standard)
        XCTAssertTrue(fresh.dnsLeakProtection)

        let legacyOn = try JSONDecoder().decode(UserSettings.self, from: Data("{\"dnsLeakProtection\":true}".utf8))
        XCTAssertEqual(legacyOn.privacyMode, .standard)
        XCTAssertTrue(legacyOn.dnsLeakProtection)

        let legacyOff = try JSONDecoder().decode(UserSettings.self, from: Data("{\"dnsLeakProtection\":false}".utf8))
        XCTAssertEqual(legacyOff.privacyMode, .off)
        XCTAssertFalse(legacyOff.dnsLeakProtection)

        var strict = UserSettings()
        strict.privacyMode = .strict
        strict.customDNS = "https://dns.adguard-dns.com/dns-query"
        let encoded = try JSONEncoder().encode(strict)
        let decoded = try JSONDecoder().decode(UserSettings.self, from: encoded)
        XCTAssertEqual(decoded.privacyMode, .strict)
        XCTAssertEqual(decoded.preferredProxyDoHURL()?.absoluteString, "https://dns.adguard-dns.com/dns-query")
    }

    func testPersonalAccountModeAndManualImportValidation() throws {
        let fresh = UserSettings()
        XCTAssertEqual(fresh.accountMode, .auto)
        var personal = fresh
        personal.accountMode = .personal
        let decoded = try JSONDecoder().decode(UserSettings.self, from: JSONEncoder().encode(personal))
        XCTAssertEqual(decoded.accountMode, .personal)

        let generated = WARPAccount.make(kind: .awg)
        let imported = try WARPRegistration.importManualAccount(
            privateKey: generated.privateKey,
            ipv4: "172.16.0.2/32",
            ipv6: "",
            reservedText: "12, 34, 56",
            peerPublicKey: "",
            label: "My Team",
            kind: .awg
        )
        XCTAssertTrue(imported.isRegistered)
        XCTAssertEqual(imported.origin, .imported)
        XCTAssertEqual(imported.reserved, [12, 34, 56])
        XCTAssertEqual(imported.accountLabel, "My Team")
        XCTAssertEqual(CloudflareAccessAuth.normalizedTeamName("https://My-Team.cloudflareaccess.com/warp"), "my-team")
        XCTAssertTrue(CloudflareAccessAuth.isValidTeamName("my-team"))
        XCTAssertEqual(
            CloudflareAccessAuth.extractJWT(from: "com.cloudflare.warp://my-team.cloudflareaccess.com/auth?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwMTIzNDU2Nzg5MCJ9.signature1234567890"),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwMTIzNDU2Nzg5MCJ9.signature1234567890"
        )
    }


    func testFakeIPv6PoolAllocationAndLookup() {
        let pool = FakeIPv6Pool()
        let addr = pool.allocate(domain: "example.com")
        XCTAssertEqual(addr.count, 16)
        XCTAssertTrue(FakeIPv6Pool.isFakeIPv6(addr))
        XCTAssertEqual(pool.domain(for: addr), "example.com")
        XCTAssertEqual(pool.allocate(domain: "EXAMPLE.COM."), addr)
    }

    func testInTunnelDoTEndpointMapping() {
        var settings = UserSettings()
        XCTAssertEqual(settings.preferredInTunnelDoTEndpoint().ip, "9.9.9.9")
        XCTAssertEqual(settings.preferredInTunnelDoTEndpoint().port, 853)
        settings.customDNS = "https://dns.google/dns-query"
        XCTAssertEqual(settings.preferredInTunnelDoTEndpoint().ip, "8.8.8.8")
        XCTAssertEqual(settings.preferredInTunnelDoTEndpoint().sni, "dns.google")
    }

    func testAnyTLSQUICPolicyDefaultLegacyFallbackAndRoundTrip() throws {
        let fresh = UserSettings()
        XCTAssertEqual(fresh.anytlsQUICPolicy, .fastFallbackTCP)

        // Legacy settings JSON without `anytlsQUICPolicy` must default to `.fastFallbackTCP`.
        let legacyJSON = Data(#"{"mtu":1280,"autoFailover":true}"#.utf8)
        let decodedLegacy = try JSONDecoder().decode(UserSettings.self, from: legacyJSON)
        XCTAssertEqual(decodedLegacy.anytlsQUICPolicy, .fastFallbackTCP)

        // Unknown raw value must also safely fall back to `.fastFallbackTCP`.
        let unknownJSON = Data(#"{"anytlsQUICPolicy":"future_mode"}"#.utf8)
        let decodedUnknown = try JSONDecoder().decode(UserSettings.self, from: unknownJSON)
        XCTAssertEqual(decodedUnknown.anytlsQUICPolicy, .fastFallbackTCP)

        for mode in UserSettings.AnyTLSQUICPolicy.allCases {
            var s = UserSettings()
            s.anytlsQUICPolicy = mode
            let data = try JSONEncoder().encode(s)
            let restored = try JSONDecoder().decode(UserSettings.self, from: data)
            XCTAssertEqual(restored.anytlsQUICPolicy, mode)
        }
    }

}
