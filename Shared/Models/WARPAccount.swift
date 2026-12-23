import CryptoKit
import Foundation
import Security

enum AccountSlot: String, Codable, Equatable, Sendable {
    case anonymous
    case personal

    static func forMode(_ mode: UserSettings.AccountMode) -> Self {
        mode == .personal ? .personal : .anonymous
    }
}

struct WARPAccount: Codable, Equatable, Sendable {
    enum State: String, Codable { case created, enrolling, registered }
    enum Origin: String, Codable, Equatable, Sendable {
        case anonymous
        case zeroTrust
        case warpPlus
        case imported

        var label: String {
            switch self {
            case .anonymous: return "自动免费"
            case .zeroTrust: return "Zero Trust 专属"
            case .warpPlus: return "WARP+ 专属"
            case .imported: return "手动导入"
            }
        }

        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .anonymous
        }
    }

    private(set) var kind: WARPProtocol
    var id: String
    var token: String
    let privateKey: String
    let publicKey: String
    var peerPublicKey: String
    var ipv4: String
    var ipv6: String
    var reserved: [UInt8]
    var endpoints: [WARPEndpoint]
    var state: State
    let createdAt: Date
    var updatedAt: Date? = nil
    var origin: Origin = .anonymous
    var accountLabel: String = ""
    var teamName: String? = nil
    var licenseKey: String? = nil

    enum CodingKeys: String, CodingKey {
        case kind, id, token, privateKey, publicKey, peerPublicKey, ipv4, ipv6, reserved, endpoints, state, createdAt, updatedAt
        case origin, accountLabel, teamName, licenseKey
    }

    init(
        kind: WARPProtocol,
        id: String,
        token: String,
        privateKey: String,
        publicKey: String,
        peerPublicKey: String,
        ipv4: String,
        ipv6: String,
        reserved: [UInt8],
        endpoints: [WARPEndpoint],
        state: State,
        createdAt: Date,
        updatedAt: Date? = nil,
        origin: Origin = .anonymous,
        accountLabel: String = "",
        teamName: String? = nil,
        licenseKey: String? = nil
    ) {
        self.kind = kind
        self.id = id
        self.token = token
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.peerPublicKey = peerPublicKey
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.reserved = reserved
        self.endpoints = endpoints
        self.state = state
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.origin = origin
        self.accountLabel = accountLabel
        self.teamName = teamName
        self.licenseKey = licenseKey
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        kind = try c.decode(WARPProtocol.self, forKey: .kind)
        id = try c.decode(String.self, forKey: .id)
        token = try c.decode(String.self, forKey: .token)
        privateKey = try c.decode(String.self, forKey: .privateKey)
        publicKey = try c.decode(String.self, forKey: .publicKey)
        peerPublicKey = try c.decode(String.self, forKey: .peerPublicKey)
        ipv4 = try c.decode(String.self, forKey: .ipv4)
        ipv6 = try c.decode(String.self, forKey: .ipv6)
        reserved = try c.decode([UInt8].self, forKey: .reserved)
        endpoints = try c.decode([WARPEndpoint].self, forKey: .endpoints)
        state = try c.decode(State.self, forKey: .state)
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt)
        origin = try c.decodeIfPresent(Origin.self, forKey: .origin) ?? .anonymous
        accountLabel = try c.decodeIfPresent(String.self, forKey: .accountLabel) ?? ""
        teamName = try c.decodeIfPresent(String.self, forKey: .teamName)
        licenseKey = try c.decodeIfPresent(String.self, forKey: .licenseKey)
    }

    var fingerprint: String {
        let value = "\(kind.rawValue):\(origin.rawValue):\(id):\(publicKey)"
        return SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    /// Protocol-agnostic account identity across cloned AWG/WG slots.
    var identityFingerprint: String {
        let value = "\(origin.rawValue):\(id):\(publicKey)"
        return SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    var hasDeviceRegistration: Bool {
        guard state == .registered, !privateKey.isEmpty, !peerPublicKey.isEmpty, IPAddressFamily.ipv4.contains(ipv4) else { return false }
        if origin == .imported { return true }
        return !id.isEmpty && !token.isEmpty
    }
    var isRegistered: Bool { hasDeviceRegistration }

    var displaySummary: String {
        if !accountLabel.isEmpty { return "\(accountLabel) · \(origin.label)" }
        return origin.label
    }

    static func make(kind: WARPProtocol, now: Date = Date(), origin: Origin = .anonymous) -> WARPAccount {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return WARPAccount(kind: kind, id: "", token: "",
            privateKey: key.rawRepresentation.base64EncodedString(),
            publicKey: key.publicKey.rawRepresentation.base64EncodedString(),
            peerPublicKey: "", ipv4: "", ipv6: "", reserved: [], endpoints: [], state: .created, createdAt: now, origin: origin)
    }

    /// Clones a registered Cloudflare WARP device identity for the sibling protocol (AWG <-> WG)
    /// so both protocols share one registration without redundant API calls or 429 rate-limits.
    func cloned(for newKind: WARPProtocol) -> WARPAccount {
        var copy = self
        copy.kind = newKind
        copy.endpoints = endpoints.map { WARPEndpoint(host: $0.host, port: $0.port, kind: newKind) }
        return copy
    }
}

protocol AccountStoring: Sendable {
    func load(_ kind: WARPProtocol) throws -> WARPAccount?
    func save(_ account: WARPAccount) throws
}

struct KeychainAccountStore: AccountStoring {
    let slot: AccountSlot

    init(slot: AccountSlot = .anonymous) {
        self.slot = slot
    }

    static func forSettings(_ settings: UserSettings) -> Self {
        Self(slot: AccountSlot.forMode(settings.accountMode))
    }

    private func storageKey(_ kind: WARPProtocol) -> String {
        slot == .anonymous ? kind.rawValue : "personal.\(kind.rawValue)"
    }

    private func fallbackFilename(_ kind: WARPProtocol) -> String {
        slot == .anonymous ? "\(kind.rawValue).json" : "personal-\(kind.rawValue).json"
    }

    private func keychainQueries(_ kind: WARPProtocol) -> [[String: Any]] {
        var queries: [[String: Any]] = AppIdentity.effectiveKeychainGroupCandidates.map { group in
            [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: AppIdentity.keychainService,
                kSecAttrAccount as String: storageKey(kind),
                kSecAttrAccessGroup as String: group
            ]
        }
        queries.append([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: AppIdentity.keychainService,
            kSecAttrAccount as String: storageKey(kind)
        ])
        return queries
    }

    private func fallbackDirectory() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("warp-accounts", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication, .posixPermissions: 0o700]
        )
        return dir
    }

    private func fallbackURL(_ kind: WARPProtocol) throws -> URL {
        try fallbackDirectory().appendingPathComponent(fallbackFilename(kind))
    }

    private func loadFromFallback(_ kind: WARPProtocol) throws -> WARPAccount? {
        let url = try fallbackURL(kind)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let data = try Data(contentsOf: url)
        let account = try JSONDecoder().decode(WARPAccount.self, from: data)
        guard account.kind == kind else { throw WARPError.message("注册身份的协议不匹配。") }
        return account
    }

    private func fallbackLockURL() throws -> URL {
        try fallbackDirectory().appendingPathComponent(".\(slot.rawValue)-account.lock")
    }

    private func saveToFallback(_ account: WARPAccount) throws {
        let url = try fallbackURL(account.kind)
        let lockURL = try fallbackLockURL()
        let data = try JSONEncoder().encode(account)
        try CrossProcessFileLock.withRMWLockStrict(at: lockURL) {
            try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
    }

    private func healKeychainIfNeeded(_ account: WARPAccount) {
        guard let encoded = try? JSONEncoder().encode(account) else { return }
        let isExtension = Bundle.main.bundleURL.pathExtension == "appex"
        let attributes: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        for request in keychainQueries(account.kind) {
            // P1-4: Never heal into an extension's private (accessGroup == nil) keychain,
            // which would become unreachable from the host app after p12 resigning.
            if isExtension && request[kSecAttrAccessGroup as String] == nil {
                continue
            }
            var status = SecItemUpdate(request as CFDictionary, attributes as CFDictionary)
            if status == errSecItemNotFound {
                status = SecItemAdd(request.merging(attributes, uniquingKeysWith: { _, new in new }) as CFDictionary, nil)
            }
            if status == errSecSuccess {
                return
            }
        }
    }

    func loadSafe(_ kind: WARPProtocol) -> WARPAccount? {
        try? load(kind)
    }

    func load(_ kind: WARPProtocol) throws -> WARPAccount? {
        let mirrored = try? loadFromFallback(kind)
        var firstFatalStatus: OSStatus?
        var lastDecodeData: Data?
        var newestKeychainAccount: WARPAccount?
        for baseRequest in keychainQueries(kind) {
            var request = baseRequest
            request[kSecReturnData as String] = true
            request[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(request as CFDictionary, &item)
            if status == errSecSuccess, let data = item as? Data {
                if let account = try? JSONDecoder().decode(WARPAccount.self, from: data), account.kind == kind {
                    if let current = newestKeychainAccount {
                        let curStamp = current.updatedAt ?? current.createdAt
                        let nextStamp = account.updatedAt ?? account.createdAt
                        if nextStamp > curStamp {
                            newestKeychainAccount = account
                        }
                    } else {
                        newestKeychainAccount = account
                    }
                } else {
                    lastDecodeData = data
                }
            } else if status != errSecItemNotFound && status != errSecMissingEntitlement && status != errSecInteractionNotAllowed {
                if firstFatalStatus == nil {
                    firstFatalStatus = status
                }
            }
        }
        if let account = newestKeychainAccount {
            if let mirrored {
                let kcStamp = account.updatedAt ?? account.createdAt
                let mirrorStamp = mirrored.updatedAt ?? mirrored.createdAt
                if mirrorStamp > kcStamp {
                    healKeychainIfNeeded(mirrored)
                    return mirrored
                }
            }
            return account
        }
        if let mirrored {
            healKeychainIfNeeded(mirrored)
            return mirrored
        }
        if let data = lastDecodeData {
            let account = try JSONDecoder().decode(WARPAccount.self, from: data)
            guard account.kind == kind else { throw WARPError.message("注册身份的协议不匹配。") }
            return account
        }
        if let status = firstFatalStatus {
            throw WARPError.message("无法读取注册身份（钥匙串 \(status)）。")
        }
        return try loadFromFallback(kind)
    }

    func save(_ account: WARPAccount) throws {
        var stamped = account
        stamped.updatedAt = Date()
        let encoded = try JSONEncoder().encode(stamped)
        let attributes: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let isExtension = Bundle.main.bundleURL.pathExtension == "appex"
        for request in keychainQueries(account.kind) {
            if isExtension && request[kSecAttrAccessGroup as String] == nil {
                continue
            }
            var status = SecItemUpdate(request as CFDictionary, attributes as CFDictionary)
            if status == errSecItemNotFound {
                status = SecItemAdd(request.merging(attributes, uniquingKeysWith: { _, new in new }) as CFDictionary, nil)
            }
            if status == errSecSuccess {
                // P1-4: Mirror-write to App Group container is mandatory when only private keychain
                // (accessGroup == nil) succeeded so the extension can always read the account under p12 resigning.
                if request[kSecAttrAccessGroup as String] == nil {
                    try saveToFallback(stamped)
                } else {
                    do {
                        try saveToFallback(stamped)
                    } catch {
                        let proc = Bundle.main.bundleURL.pathExtension == "appex" ? "tunnel" : "app"
                        Diagnostics.record("WARPAccount mirror fallback write failed: \(error.localizedDescription)", process: proc)
                    }
                }
                return
            }
            // Any Keychain error under p12 resigning or background lock continues to next candidate or App Group mirror.
        }
        // Self-signed IPA without matching keychain-access-groups: persist safely in App Group container.
        try saveToFallback(stamped)
    }

    func deleteSlot() throws {
        var firstKeychainError: OSStatus?
        for kind in WARPProtocol.allCases {
            if let url = try? fallbackURL(kind) {
                if let lurl = try? fallbackLockURL() {
                    CrossProcessFileLock.withRMWLock(at: lurl) {
                        try? FileManager.default.removeItem(at: url)
                    }
                } else {
                    try? FileManager.default.removeItem(at: url)
                }
            }
            for request in keychainQueries(kind) {
                let status = SecItemDelete(request as CFDictionary)
                if status != errSecSuccess && status != errSecItemNotFound && status != errSecMissingEntitlement && status != errSecInteractionNotAllowed {
                    if firstKeychainError == nil { firstKeychainError = status }
                }
            }
        }
        if let err = firstKeychainError {
            throw WARPError.message("无法清除注册身份（钥匙串 \(err)）。")
        }
    }

    func deleteAll() throws {
        for s in [AccountSlot.anonymous, AccountSlot.personal] {
            try KeychainAccountStore(slot: s).deleteSlot()
        }
        try PersonalAccountLibraryStore().clear()
        if let dir = try? WARPConfiguration.container().appendingPathComponent("warp-accounts", isDirectory: true) {
            try? FileManager.default.removeItem(at: dir)
        }
    }
}

struct PersonalAccountLibraryStore: Sendable {
    private static let processLock = NSLock()
    private let storageKey = "personal.library"
    private let fallbackFilename = "personal-library.json"
    private func lockURL() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("warp-accounts", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication, .posixPermissions: 0o700]
        )
        return dir.appendingPathComponent(".personal-library.lock")
    }

    private func keychainQueries() -> [[String: Any]] {
        var queries: [[String: Any]] = AppIdentity.effectiveKeychainGroupCandidates.map { group in
            [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: AppIdentity.keychainService,
                kSecAttrAccount as String: storageKey,
                kSecAttrAccessGroup as String: group
            ]
        }
        queries.append([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: AppIdentity.keychainService,
            kSecAttrAccount as String: storageKey
        ])
        return queries
    }

    private func fallbackURL() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("warp-accounts", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication, .posixPermissions: 0o700]
        )
        return dir.appendingPathComponent(fallbackFilename)
    }

    func loadAllSafe() -> [WARPAccount] {
        (try? loadAll()) ?? []
    }

    private struct StoredLibraryEnvelope: Codable {
        var updatedAt: TimeInterval
        var accounts: [WARPAccount]
    }

    private static func decodeLibrary(_ data: Data) throws -> StoredLibraryEnvelope {
        if let envelope = try? JSONDecoder().decode(StoredLibraryEnvelope.self, from: data) {
            return envelope
        }
        let legacy = try JSONDecoder().decode([WARPAccount].self, from: data)
        return StoredLibraryEnvelope(updatedAt: 0, accounts: legacy)
    }

    func loadAll() throws -> [WARPAccount] {
        var kcEnvelope: StoredLibraryEnvelope?
        var kcFatalStatus: OSStatus?
        for baseRequest in keychainQueries() {
            var request = baseRequest
            request[kSecReturnData as String] = true
            request[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(request as CFDictionary, &item)
            if status == errSecSuccess, let data = item as? Data {
                if let decoded = try? Self.decodeLibrary(data) {
                    if let existing = kcEnvelope {
                        if decoded.updatedAt > existing.updatedAt {
                            kcEnvelope = decoded
                        }
                    } else {
                        kcEnvelope = decoded
                    }
                }
            } else if status != errSecItemNotFound && status != errSecMissingEntitlement && status != errSecInteractionNotAllowed {
                if kcFatalStatus == nil {
                    kcFatalStatus = status
                }
            }
        }

        var mirrorEnvelope: StoredLibraryEnvelope?
        if let url = try? fallbackURL(),
           FileManager.default.fileExists(atPath: url.path),
           let data = try? Data(contentsOf: url) {
            mirrorEnvelope = try? Self.decodeLibrary(data)
        }

        if let kc = kcEnvelope, let mirror = mirrorEnvelope {
            return mirror.updatedAt > kc.updatedAt ? mirror.accounts : kc.accounts
        }
        if let kc = kcEnvelope { return kc.accounts }
        if let mirror = mirrorEnvelope { return mirror.accounts }
        if let status = kcFatalStatus {
            throw WARPError.message("无法读取个人账号列表（钥匙串 \(status)）。")
        }
        return []
    }

    private func saveAllLocked(_ accounts: [WARPAccount]) throws {
        let envelope = StoredLibraryEnvelope(updatedAt: Date().timeIntervalSince1970, accounts: accounts)
        let data = try JSONEncoder().encode(envelope)
        func writeFallbackLocked() throws {
            let url = try fallbackURL()
            try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let isExtension = Bundle.main.bundleURL.pathExtension == "appex"
        for query in keychainQueries() {
            if isExtension && query[kSecAttrAccessGroup as String] == nil {
                continue
            }
            var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
            if status == errSecItemNotFound {
                status = SecItemAdd(query.merging(attributes, uniquingKeysWith: { _, new in new }) as CFDictionary, nil)
            }
            if status == errSecSuccess {
                if query[kSecAttrAccessGroup as String] == nil {
                    try writeFallbackLocked()
                } else {
                    try? writeFallbackLocked()
                }
                return
            }
            // Continue to next candidate group or App Group mirror on Keychain write failure.
        }
        try writeFallbackLocked()
    }

    @discardableResult
    func upsert(_ account: WARPAccount) throws -> [WARPAccount] {
        Self.processLock.lock()
        defer { Self.processLock.unlock() }
        let lurl = try lockURL()
        return try CrossProcessFileLock.withRMWLockStrict(at: lurl) {
            var list = try loadAll()
            list.removeAll { existing in
                if existing.identityFingerprint == account.identityFingerprint { return true }
                if !account.id.isEmpty && existing.id == account.id { return true }
                if existing.privateKey == account.privateKey && existing.origin == account.origin { return true }
                return false
            }
            list.insert(account, at: 0)
            try saveAllLocked(list)
            return list
        }
    }

    @discardableResult
    func remove(identityFingerprint: String) throws -> [WARPAccount] {
        Self.processLock.lock()
        defer { Self.processLock.unlock() }
        let lurl = try lockURL()
        return try CrossProcessFileLock.withRMWLockStrict(at: lurl) {
            var list = try loadAll()
            list.removeAll { $0.identityFingerprint == identityFingerprint || $0.fingerprint == identityFingerprint }
            try saveAllLocked(list)
            return list
        }
    }

    func clear() throws {
        Self.processLock.lock()
        defer { Self.processLock.unlock() }
        var firstFatal: OSStatus?
        for query in keychainQueries() {
            let status = SecItemDelete(query as CFDictionary)
            if status != errSecSuccess && status != errSecItemNotFound && status != errSecMissingEntitlement && status != errSecInteractionNotAllowed {
                if firstFatal == nil { firstFatal = status }
            }
        }
        if let url = try? fallbackURL() {
            if let lurl = try? lockURL() {
                CrossProcessFileLock.withRMWLock(at: lurl) {
                    try? FileManager.default.removeItem(at: url)
                }
            } else {
                try? FileManager.default.removeItem(at: url)
            }
        }
        if let err = firstFatal {
            throw WARPError.message("无法清除个人账号列表（钥匙串 \(err)）。")
        }
    }
}
