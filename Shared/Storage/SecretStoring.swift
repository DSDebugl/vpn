import Darwin
import Foundation
import os
import Security

enum SecretStoreError: Error, Equatable, LocalizedError {
    case keychainStatus(OSStatus)

    var errorDescription: String? {
        switch self {
        case .keychainStatus(let status):
            return "钥匙串访问失败 (OSStatus \(status))"
        }
    }
}

/// Injectable secret storage abstraction so CI simulator tests (without Keychain Sharing
/// entitlements) can run against `InMemorySecretStore` while production uses Keychain
/// with an App Group protected fallback for p12 re-signed builds.
protocol SecretStoring: Sendable {
    func readSecret(account: String) throws -> Data?
    func writeSecret(_ data: Data, account: String) throws
    func deleteSecret(account: String) throws
}

final class InMemorySecretStore: SecretStoring, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<[String: Data]>(initialState: [:])

    func readSecret(account: String) throws -> Data? {
        lock.withLock { $0[account] }
    }

    func writeSecret(_ data: Data, account: String) throws {
        lock.withLock { $0[account] = data }
    }

    func deleteSecret(account: String) throws {
        lock.withLock { _ = $0.removeValue(forKey: account) }
    }
}

struct KeychainSecretStore: SecretStoring {
    let service: String
    private let fallbackDirectoryProvider: @Sendable () -> URL?
    private let usesCustomFallback: Bool
    var fallbackDirectory: URL? { fallbackDirectoryProvider() }

    private struct StoredSecretEnvelope: Codable {
        var updatedAt: TimeInterval
        var payload: Data
    }

    private static let loggedMissingAppGroup = OSAllocatedUnfairLock(initialState: false)

    static func defaultFallbackDirectory() -> URL {
        if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppIdentity.effectiveAppGroup) {
            return groupURL.appendingPathComponent(".dsvpn-secrets", isDirectory: true)
        }
        let shouldLog = loggedMissingAppGroup.withLock { already in
            if already { return false }
            already = true
            return true
        }
        if shouldLog {
            let proc = Bundle.main.bundleURL.pathExtension == "appex" ? "tunnel" : "app"
            Diagnostics.record("App Group container unavailable (\(AppIdentity.effectiveAppGroup)); SecretStoring falling back to local sandbox", process: proc)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent(".dsvpn-secrets", isDirectory: true)
    }

    init(service: String = "\(AppIdentity.effectiveBundleID).secrets.v1") {
        self.service = service
        self.fallbackDirectoryProvider = { KeychainSecretStore.defaultFallbackDirectory() }
        self.usesCustomFallback = false
    }

    init(
        service: String = "\(AppIdentity.effectiveBundleID).secrets.v1",
        fallbackDirectory: URL?
    ) {
        self.service = service
        self.fallbackDirectoryProvider = { fallbackDirectory }
        self.usesCustomFallback = true
    }

    func readSecret(account: String) throws -> Data? {
        if let _ = try? ensureFallbackDirectory(), let lurl = fallbackLockURL(account: account) {
            return try CrossProcessFileLock.withRMWLockStrict(at: lurl) {
                try self.readSecretUnlocked(account: account)
            }
        }
        return try readSecretUnlocked(account: account)
    }

    private func readSecretUnlocked(account: String) throws -> Data? {
        var kcFatalStatus: OSStatus?
        var kcEnvelope: StoredSecretEnvelope?

        for group in AppIdentity.effectiveKeychainGroupCandidates {
            let (env, status) = readFromKeychain(account: account, accessGroup: group)
            if let env {
                if kcEnvelope.map({ env.updatedAt > $0.updatedAt }) ?? true {
                    kcEnvelope = env
                }
            } else if kcFatalStatus == nil && isUnexpectedKeychainError(status) {
                kcFatalStatus = status
            }
        }

        let (localEnv, localStatus) = readFromKeychain(account: account, accessGroup: nil)
        if let localEnv {
            if kcEnvelope.map({ localEnv.updatedAt > $0.updatedAt }) ?? true {
                kcEnvelope = localEnv
            }
        } else if kcFatalStatus == nil && isUnexpectedKeychainError(localStatus) {
            kcFatalStatus = localStatus
        }

        var fallbackEnvelope: StoredSecretEnvelope?
        var fallbackReadError: Error?
        do {
            fallbackEnvelope = try readFromFallback(account: account)
        } catch {
            fallbackReadError = error
        }

        if let kc = kcEnvelope, let fb = fallbackEnvelope {
            if fb.updatedAt > kc.updatedAt {
                return fb.payload
            }
            return kc.payload
        }
        if let kc = kcEnvelope {
            return kc.payload
        }
        if let fb = fallbackEnvelope {
            return fb.payload
        }
        if !usesCustomFallback, let migrated = readLegacyResignedSecret(account: account) {
            try? writeSecretUnlocked(migrated, account: account)
            return migrated
        }
        if let fallbackReadError {
            throw fallbackReadError
        }
        if let status = kcFatalStatus {
            throw SecretStoreError.keychainStatus(status)
        }
        return nil
    }

    private func currentMaxUpdatedAtUnlocked(account: String) -> TimeInterval {
        var maxTs: TimeInterval = 0
        for group in AppIdentity.effectiveKeychainGroupCandidates {
            if let env = readFromKeychain(account: account, accessGroup: group).0, env.updatedAt > maxTs {
                maxTs = env.updatedAt
            }
        }
        if let localEnv = readFromKeychain(account: account, accessGroup: nil).0, localEnv.updatedAt > maxTs {
            maxTs = localEnv.updatedAt
        }
        if let fb = try? readFromFallback(account: account), fb.updatedAt > maxTs {
            maxTs = fb.updatedAt
        }
        return maxTs
    }

    private func writeSecretUnlocked(_ data: Data, account: String) throws {
        let now = Date().timeIntervalSince1970
        let prevMax = currentMaxUpdatedAtUnlocked(account: account)
        let monotonicTs = max(now, prevMax + 0.001)
        let envelope = StoredSecretEnvelope(updatedAt: monotonicTs, payload: data)
        let encoded = try JSONEncoder().encode(envelope)

        var lastKeychainStatus: OSStatus?
        var sharedKeychainSucceeded = false
        var writtenGroup: String?

        for group in AppIdentity.effectiveKeychainGroupCandidates {
            let status = self.writeToKeychain(encoded, account: account, accessGroup: group)
            if status == errSecSuccess {
                sharedKeychainSucceeded = true
                writtenGroup = group
                break
            } else if lastKeychainStatus == nil {
                lastKeychainStatus = status
            }
        }

        if sharedKeychainSucceeded {
            // Keep remaining candidate groups and local keychain consistent so stale entries never win.
            for group in AppIdentity.effectiveKeychainGroupCandidates where group != writtenGroup {
                _ = SecItemDelete(self.baseQuery(account: account, accessGroup: group) as CFDictionary)
            }
            if let writtenGroup {
                var allQuery = self.baseQuery(account: account, accessGroup: nil)
                allQuery[kSecReturnAttributes as String] = true
                allQuery[kSecMatchLimit as String] = kSecMatchLimitAll
                var allItems: CFTypeRef?
                if SecItemCopyMatching(allQuery as CFDictionary, &allItems) == errSecSuccess,
                   let rows = allItems as? [[String: Any]] {
                    for row in rows {
                        guard let itemGroup = row[kSecAttrAccessGroup as String] as? String,
                              !itemGroup.isEmpty,
                              itemGroup != writtenGroup else { continue }
                        let delQuery = self.baseQuery(account: account, accessGroup: itemGroup)
                        _ = SecItemDelete(delQuery as CFDictionary)
                    }
                }
            }
            // Mirror to protected App Group container so p12 Team ID rotation / extension locks never lose secrets.
            do {
                try self.writeToFallbackUnlocked(encoded, account: account)
            } catch {
                Diagnostics.record("secret fallback mirror write failed account=\(account): \(error.localizedDescription)", process: "app")
            }
            return
        }

        // Shared Keychain failed (e.g. -34018 on p12 re-signed builds): write App Group fallback FIRST
        // so a fallback I/O failure never leaves a newer timestamp in private local Keychain.
        if self.fallbackDirectory != nil {
            try self.writeToFallbackUnlocked(encoded, account: account)
            _ = self.writeToKeychain(encoded, account: account, accessGroup: nil)
            return
        }

        let status = self.writeToKeychain(encoded, account: account, accessGroup: nil)
        if status == errSecSuccess {
            return
        } else if lastKeychainStatus == nil {
            lastKeychainStatus = status
        }

        throw SecretStoreError.keychainStatus(lastKeychainStatus ?? errSecParam)
    }

    func writeSecret(_ data: Data, account: String) throws {
        if let _ = try? ensureFallbackDirectory(), let lurl = fallbackLockURL(account: account) {
            try CrossProcessFileLock.withRMWLockStrict(at: lurl) {
                try self.writeSecretUnlocked(data, account: account)
            }
        } else {
            try writeSecretUnlocked(data, account: account)
        }
    }

    func deleteSecret(account: String) throws {
        let performDelete: () throws -> Void = {
            var fatalStatus: OSStatus?

            for group in AppIdentity.effectiveKeychainGroupCandidates {
                let status = SecItemDelete(self.baseQuery(account: account, accessGroup: group) as CFDictionary)
                if status != errSecSuccess && self.isUnexpectedDeleteKeychainError(status) && fatalStatus == nil {
                    fatalStatus = status
                }
            }

            let localStatus = SecItemDelete(self.baseQuery(account: account, accessGroup: nil) as CFDictionary)
            if localStatus != errSecSuccess && self.isUnexpectedDeleteKeychainError(localStatus) && fatalStatus == nil {
                fatalStatus = localStatus
            }

            if let url = self.fallbackFileURL(account: account) {
                do {
                    try FileManager.default.removeItem(at: url)
                } catch let err as NSError where err.domain == NSCocoaErrorDomain && err.code == NSFileNoSuchFileError {
                    // Already absent.
                } catch let err as NSError where err.domain == NSPOSIXErrorDomain && err.code == Int(ENOENT) {
                    // Already absent.
                } catch {
                    throw error
                }
            }

            if !self.usesCustomFallback {
                self.deleteLegacyResignedSecrets(account: account)
            }

            if let status = fatalStatus {
                throw SecretStoreError.keychainStatus(status)
            }
        }

        if let _ = try? ensureFallbackDirectory(), let lurl = fallbackLockURL(account: account) {
            try CrossProcessFileLock.withRMWLockStrict(at: lurl, performDelete)
        } else {
            try performDelete()
        }
    }

    // MARK: - Keychain Helpers

    private func baseQuery(account: String, accessGroup: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func readFromKeychain(account: String, accessGroup: String?) -> (StoredSecretEnvelope?, OSStatus) {
        var query = baseQuery(account: account, accessGroup: accessGroup)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = accessGroup == nil ? kSecMatchLimitAll : kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            return (nil, status)
        }
        if let items = item as? [Data] {
            var newest: StoredSecretEnvelope?
            for raw in items {
                let env = Self.decodeEnvelope(raw)
                if newest.map({ env.updatedAt > $0.updatedAt }) ?? true {
                    newest = env
                }
            }
            return (newest, status)
        }
        guard let data = item as? Data else {
            return (nil, status)
        }
        return (Self.decodeEnvelope(data), status)
    }

    private func writeToKeychain(_ encoded: Data, account: String, accessGroup: String?) -> OSStatus {
        let query = baseQuery(account: account, accessGroup: accessGroup)
        let updateAttributes: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return errSecSuccess
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = encoded
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus == errSecDuplicateItem {
                return SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
            }
            return addStatus
        }
        return updateStatus
    }

    private func isUnexpectedKeychainError(_ status: OSStatus) -> Bool {
        status != errSecItemNotFound
            && status != errSecMissingEntitlement
            && status != errSecInteractionNotAllowed
    }

    private func isUnexpectedDeleteKeychainError(_ status: OSStatus) -> Bool {
        status != errSecItemNotFound
            && status != errSecMissingEntitlement
    }

    private static func decodeEnvelope(_ data: Data) -> StoredSecretEnvelope {
        if let env = try? JSONDecoder().decode(StoredSecretEnvelope.self, from: data) {
            return env
        }
        return StoredSecretEnvelope(updatedAt: 0, payload: data)
    }

    // MARK: - App Group Fallback Helpers

    private func sanitizedFilename(for account: String) -> String {
        let safe = account.map { ch -> Character in
            if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "." || ch == "_" || ch == "-") {
                return ch
            }
            return "_"
        }
        return String(safe)
    }

    private func ensureFallbackDirectory() throws -> URL? {
        guard let dir = fallbackDirectory else { return nil }
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [
                    .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
                    .posixPermissions: 0o700,
                ]
            )
        } catch {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            do {
                try FileManager.default.setAttributes(
                    [
                        .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
                        .posixPermissions: 0o700,
                    ],
                    ofItemAtPath: dir.path
                )
            } catch let attrErr {
                Diagnostics.record("SecretStoring fallback dir setAttributes failed: \(attrErr.localizedDescription)", process: "shared")
            }
        }
        return dir
    }

    private func fallbackFileURL(account: String) -> URL? {
        fallbackDirectory?.appendingPathComponent("\(sanitizedFilename(for: account)).sec")
    }

    private func fallbackLockURL(account: String) -> URL? {
        fallbackDirectory?.appendingPathComponent(".\(sanitizedFilename(for: account)).lock")
    }

    private func readLegacyResignedSecret(account: String) -> Data? {
        // 1. Search any prior Bundle ID's `.secrets.v1` Keychain entry for this account
        //    (handles repeated Bundle ID renames, not just com.DSVPN.app).
        let wildcardQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var best: StoredSecretEnvelope?
        var items: CFTypeRef?
        if SecItemCopyMatching(wildcardQuery as CFDictionary, &items) == errSecSuccess,
           let rows = items as? [[String: Any]] {
            for row in rows {
                guard let svc = row[kSecAttrService as String] as? String,
                      svc != service,
                      svc.hasSuffix(".secrets.v1"),
                      let data = row[kSecValueData as String] as? Data else { continue }
                let env = Self.decodeEnvelope(data)
                if best.map({ env.updatedAt > $0.updatedAt }) ?? true {
                    best = env
                }
            }
        }
        // 2. Search legacy & provisioning App Group containers for fallback secret files (deterministic order, max updatedAt).
        let candidateGroups = Array(Set(["group.com.DSVPN.app"] + AppIdentity.provisioningAppGroups)).sorted()
        for group in candidateGroups where group != AppIdentity.effectiveAppGroup {
            if let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) {
                let legacyURL = base
                    .appendingPathComponent(".dsvpn-secrets", isDirectory: true)
                    .appendingPathComponent("\(sanitizedFilename(for: account)).sec")
                if FileManager.default.fileExists(atPath: legacyURL.path),
                   let data = try? Data(contentsOf: legacyURL) {
                    let env = Self.decodeEnvelope(data)
                    if best.map({ env.updatedAt > $0.updatedAt }) ?? true {
                        best = env
                    }
                }
            }
        }
        return best?.payload
    }

    private func deleteLegacyResignedSecrets(account: String) {
        let wildcardQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var items: CFTypeRef?
        if SecItemCopyMatching(wildcardQuery as CFDictionary, &items) == errSecSuccess,
           let rows = items as? [[String: Any]] {
            for row in rows {
                guard let svc = row[kSecAttrService as String] as? String,
                      svc != service,
                      svc.hasSuffix(".secrets.v1") else { continue }
                var delQuery: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: svc,
                    kSecAttrAccount as String: account,
                ]
                if let agrp = row[kSecAttrAccessGroup as String] as? String, !agrp.isEmpty {
                    delQuery[kSecAttrAccessGroup as String] = agrp
                }
                _ = SecItemDelete(delQuery as CFDictionary)
            }
        }
        let candidateGroups = Array(Set(["group.com.DSVPN.app"] + AppIdentity.provisioningAppGroups))
        for group in candidateGroups where group != AppIdentity.effectiveAppGroup {
            if let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) {
                let legacyURL = base
                    .appendingPathComponent(".dsvpn-secrets", isDirectory: true)
                    .appendingPathComponent("\(sanitizedFilename(for: account)).sec")
                if FileManager.default.fileExists(atPath: legacyURL.path) {
                    try? FileManager.default.removeItem(at: legacyURL)
                }
            }
        }
    }

    private func readFromFallback(account: String) throws -> StoredSecretEnvelope? {
        guard let url = fallbackFileURL(account: account) else {
            return nil
        }
        do {
            let data = try Data(contentsOf: url)
            return Self.decodeEnvelope(data)
        } catch let err as NSError where (err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoSuchFileError)
            || (err.domain == NSPOSIXErrorDomain && err.code == Int(ENOENT)) {
            return nil
        }
    }

    private func writeToFallbackUnlocked(_ encoded: Data, account: String) throws {
        guard let _ = try ensureFallbackDirectory(),
              let url = fallbackFileURL(account: account) else {
            throw SecretStoreError.keychainStatus(errSecIO)
        }
        try encoded.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
