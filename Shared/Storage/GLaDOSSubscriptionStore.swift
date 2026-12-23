import Foundation
import os

struct GLaDOSStoreSnapshot: Codable, Equatable, Sendable {
    var subscriptions: [GLaDOSSubscriptionBundle]
    var manualNodes: [AnyTLSNode]
    /// Maps OutboundPool slot (`1...4`) to `AnyTLSNode.id`. Slot 0 is always the Primary tunnel.
    var slotAssignments: [UInt16: String]
    var activeSubscriptionID: String?
    var customGroups: [AnyTLSNodeGroup] = []
    var nodeGroupOverrides: [String: String] = [:]
    var selectionMode: AnyTLSSelectionMode?
    var ruleBindings: [String: AnyTLSRuleTarget] = [:]
    var hiddenNodeIDs: Set<String> = []

    enum CodingKeys: String, CodingKey {
        case subscriptions, manualNodes, slotAssignments, activeSubscriptionID
        case customGroups, nodeGroupOverrides, selectionMode, ruleBindings, hiddenNodeIDs
    }

    init(
        subscriptions: [GLaDOSSubscriptionBundle],
        manualNodes: [AnyTLSNode],
        slotAssignments: [UInt16: String],
        activeSubscriptionID: String?,
        customGroups: [AnyTLSNodeGroup] = [],
        nodeGroupOverrides: [String: String] = [:],
        selectionMode: AnyTLSSelectionMode? = nil,
        ruleBindings: [String: AnyTLSRuleTarget] = [:],
        hiddenNodeIDs: Set<String> = []
    ) {
        self.subscriptions = subscriptions
        self.manualNodes = manualNodes
        self.slotAssignments = slotAssignments
        self.activeSubscriptionID = activeSubscriptionID
        self.customGroups = customGroups
        self.nodeGroupOverrides = nodeGroupOverrides
        self.selectionMode = selectionMode
        self.ruleBindings = ruleBindings
        self.hiddenNodeIDs = hiddenNodeIDs
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        subscriptions = try c.decodeIfPresent([GLaDOSSubscriptionBundle].self, forKey: .subscriptions) ?? []
        manualNodes = try c.decodeIfPresent([AnyTLSNode].self, forKey: .manualNodes) ?? []
        slotAssignments = try c.decodeIfPresent([UInt16: String].self, forKey: .slotAssignments) ?? [:]
        activeSubscriptionID = try c.decodeIfPresent(String.self, forKey: .activeSubscriptionID)
        customGroups = try c.decodeIfPresent([AnyTLSNodeGroup].self, forKey: .customGroups) ?? []
        nodeGroupOverrides = try c.decodeIfPresent([String: String].self, forKey: .nodeGroupOverrides) ?? [:]
        selectionMode = try c.decodeIfPresent(AnyTLSSelectionMode.self, forKey: .selectionMode)
        ruleBindings = try c.decodeIfPresent([String: AnyTLSRuleTarget].self, forKey: .ruleBindings) ?? [:]
        hiddenNodeIDs = try c.decodeIfPresent(Set<String>.self, forKey: .hiddenNodeIDs) ?? []
    }
}

private struct GLaDOSSecretPayload: Codable, Sendable {
    var subscriptionURLs: [String: String]
    var nodePasswords: [String: String]
}

final class GLaDOSSubscriptionStore: @unchecked Sendable {
    static let filename = "glados-subscriptions.json"
    static let secretAccount = "glados.subscriptions.secrets.v1"
    /// Shared read-oriented instance used by route planning; stays fresh via `DiskFingerprint` checks.
    static let sharedForRoutingRead = GLaDOSSubscriptionStore()

    private let customHome: URL?
    var home: URL { customHome ?? Self.defaultHomeURL() }
    private let secretStore: SecretStoring
    private final class LockedState<T>: @unchecked Sendable {
        private let mutex = NSLock()
        private var value: T
        init(initialState: T) { self.value = initialState }
        func withLock<R>(_ body: (inout T) throws -> R) rethrows -> R {
            mutex.lock()
            defer { mutex.unlock() }
            return try body(&value)
        }
    }

    private let lock = LockedState<GLaDOSStoreSnapshot>(
        initialState: GLaDOSStoreSnapshot(
            subscriptions: [],
            manualNodes: [],
            slotAssignments: [:],
            activeSubscriptionID: nil
        )
    )
    private var secretPayload = GLaDOSSecretPayload(subscriptionURLs: [:], nodePasswords: [:])
    private var secretsLoadedAuthoritatively = true
    private struct DiskFingerprint: Equatable {
        let inode: UInt64?
        let size: UInt64?
        let modDate: Date?
    }
    private var lastLoadedDiskFingerprint: DiskFingerprint?
    private static let routingSnapshotQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).routing-snapshot", qos: .utility)
    private let outboundHostSnapshot = OSAllocatedUnfairLock<[String]>(initialState: [])

    static let maxSubscriptionCount = 20
    static let maxTotalSubscriptionBytes = 16 * 1024 * 1024
    private static let containerFallbackLogger = Logger(subsystem: AppIdentity.effectiveBundleID, category: "GLaDOSSubscriptionStore")
    private static let containerFallbackLogged = OSAllocatedUnfairLock<Bool>(initialState: false)

    static func defaultHomeURL() -> URL {
        if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppIdentity.effectiveAppGroup) {
            return container
        }
        let shouldLog = containerFallbackLogged.withLock { logged -> Bool in
            if logged { return false }
            logged = true
            return true
        }
        if shouldLog {
            containerFallbackLogger.error("App Group container unavailable (\(AppIdentity.effectiveAppGroup, privacy: .public)); falling back to local Application Support")
            Diagnostics.record("GLaDOSSubscriptionStore: App Group container unavailable (\(AppIdentity.effectiveAppGroup)); falling back to local Application Support", process: "shared")
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
    }

    init(
        home: URL? = nil,
        secretStore: SecretStoring = KeychainSecretStore()
    ) {
        self.customHome = home
        self.secretStore = secretStore
        loadFromDisk()
        let initialHosts = boundOutboundServerHosts()
        outboundHostSnapshot.withLock { $0 = initialHosts }
    }

    var snapshot: GLaDOSStoreSnapshot {
        lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            return state
        }
    }

    func allNodes() -> [AnyTLSNode] {
        lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
            let activeSubNodes = (state.subscriptions.first(where: { $0.id == activeID })?.nodes ?? [])
                .filter { !state.hiddenNodeIDs.contains($0.id) }
            let visibleManualNodes = state.manualNodes.filter { !state.hiddenNodeIDs.contains($0.id) }
            return activeSubNodes + visibleManualNodes
        }
    }

    func setActiveSubscription(id: String) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            guard state.subscriptions.contains(where: { $0.id == id }) else { return }
            var nextState = state
            nextState.activeSubscriptionID = id
            pruneDanglingSlotsLocked(&nextState)
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func node(withID id: String) -> AnyTLSNode? {
        allNodes().first { $0.id == id }
    }

    func node(forSlot slot: UInt16) -> AnyTLSNode? {
        guard slot > 0 else { return nil }
        return lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            guard let nodeID = state.slotAssignments[slot],
                  !state.hiddenNodeIDs.contains(nodeID) else { return nil }
            for sub in state.subscriptions {
                if let match = sub.nodes.first(where: { $0.id == nodeID }) {
                    return match
                }
            }
            return state.manualNodes.first(where: { $0.id == nodeID })
        }
    }

    func subscriptionURL(for id: String) -> URL? {
        lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            guard let raw = secretPayload.subscriptionURLs[id] else { return nil }
            return URL(string: raw)
        }
    }

    @discardableResult
    func importContent(
        _ content: String,
        subscriptionID: String? = nil,
        name: String? = nil,
        subscriptionURL: URL? = nil,
        formatHint: GLaDOSSubscriptionFormat? = nil,
        userinfoHeader: String? = nil
    ) throws -> GLaDOSSubscriptionBundle {
        let targetID = subscriptionID ?? UUID().uuidString
        let bundle = try GLaDOSSubscriptionParser.parse(
            text: content,
            subscriptionID: targetID,
            subscriptionName: name,
            formatHint: formatHint,
            userinfoHeader: userinfoHeader
        )

        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            var nextSecrets = secretPayload

            if let idx = nextState.subscriptions.firstIndex(where: { $0.id == targetID }) {
                nextState.subscriptions[idx] = bundle
            } else {
                if nextState.subscriptions.count >= Self.maxSubscriptionCount {
                    throw NSError(
                        domain: "GLaDOSSubscriptionStore",
                        code: -101,
                        userInfo: [NSLocalizedDescriptionKey: "订阅数量已达上限（最多 20 个），请先删除不用的订阅。"]
                    )
                }
                nextState.subscriptions.append(bundle)
            }
            if nextState.activeSubscriptionID == nil {
                nextState.activeSubscriptionID = bundle.id
            }
            if let urlStr = subscriptionURL?.absoluteString {
                nextSecrets.subscriptionURLs[bundle.id] = urlStr
            }
            for node in bundle.nodes {
                if node.password.isEmpty {
                    nextSecrets.nodePasswords.removeValue(forKey: node.id)
                } else {
                    nextSecrets.nodePasswords[node.id] = node.password
                }
            }
            pruneDanglingSlotsLocked(&nextState, secrets: &nextSecrets)
            let committedSecrets = try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = committedSecrets
        }
        return bundle
    }

    func fetchAndImport(
        url: URL,
        subscriptionID: String? = nil,
        name: String? = nil,
        session: URLSession = .shared
    ) async throws -> GLaDOSSubscriptionBundle {
        var req = URLRequest(url: url)
        req.timeoutInterval = 20
        req.setValue("clash.meta/1.18.0", forHTTPHeaderField: "User-Agent")
        req.setValue("identity", forHTTPHeaderField: "Accept-Encoding")

        let maxSubscriptionBytes = 4 * 1024 * 1024
        let (data, response) = try await Self.fetchBoundedData(
            for: req,
            maxBytes: maxSubscriptionBytes,
            baseSession: session
        )
        let http = response as? HTTPURLResponse
        if let code = http?.statusCode, !(200...299).contains(code) {
            throw NSError(
                domain: "GLaDOSSubscriptionStore",
                code: code,
                userInfo: [NSLocalizedDescriptionKey: "订阅请求失败 (HTTP \(code))"]
            )
        }
        let userinfo = http?.value(forHTTPHeaderField: "Subscription-Userinfo")
        guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .ascii) else {
            throw GLaDOSParserError.unrecognizedFormat
        }
        return try importContent(
            text,
            subscriptionID: subscriptionID,
            name: name,
            subscriptionURL: url,
            userinfoHeader: userinfo
        )
    }

    private static func fetchBoundedData(
        for request: URLRequest,
        maxBytes: Int,
        baseSession: URLSession
    ) async throws -> (Data, URLResponse) {
        let delegate = BoundedSubscriptionDownload(maxBytes: maxBytes)
        let config: URLSessionConfiguration
        if baseSession === URLSession.shared {
            config = .ephemeral
        } else {
            config = (baseSession.configuration.copy() as? URLSessionConfiguration) ?? .ephemeral
        }
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        let task = session.dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(task: task, session: session, continuation: continuation)
            }
        } onCancel: {
            delegate.cancel()
        }
    }

    private final class BoundedSubscriptionDownload: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private struct State: @unchecked Sendable {
            var data = Data()
            var response: URLResponse?
            var continuation: CheckedContinuation<(Data, URLResponse), Error>?
            var task: URLSessionDataTask?
            var session: URLSession?
            var finished = false
            var cancelled = false
        }

        private let maxBytes: Int
        private let state = OSAllocatedUnfairLock(initialState: State())

        init(maxBytes: Int) {
            self.maxBytes = maxBytes
        }

        func start(
            task: URLSessionDataTask,
            session: URLSession,
            continuation: CheckedContinuation<(Data, URLResponse), Error>
        ) {
            let alreadyCancelled = state.withLock { s -> Bool in
                if s.cancelled || s.finished {
                    s.finished = true
                    return true
                }
                s.task = task
                s.session = session
                s.continuation = continuation
                return false
            }
            if alreadyCancelled {
                task.cancel()
                session.invalidateAndCancel()
                continuation.resume(throwing: CancellationError())
                return
            }
            task.resume()
        }

        func cancel() {
            let (task, session, cont) = state.withLock { s -> (URLSessionDataTask?, URLSession?, CheckedContinuation<(Data, URLResponse), Error>?) in
                s.cancelled = true
                guard !s.finished else { return (nil, nil, nil) }
                s.finished = true
                let t = s.task
                let sess = s.session
                let c = s.continuation
                s.task = nil
                s.session = nil
                s.continuation = nil
                s.data.removeAll(keepingCapacity: false)
                return (t, sess, c)
            }
            task?.cancel()
            session?.invalidateAndCancel()
            cont?.resume(throwing: CancellationError())
        }

        private func finish(with result: Result<(Data, URLResponse), Error>) {
            let (task, session, cont) = state.withLock { s -> (URLSessionDataTask?, URLSession?, CheckedContinuation<(Data, URLResponse), Error>?) in
                guard !s.finished else { return (nil, nil, nil) }
                s.finished = true
                let t = s.task
                let sess = s.session
                let c = s.continuation
                s.task = nil
                s.session = nil
                s.continuation = nil
                if case .failure = result {
                    s.data.removeAll(keepingCapacity: false)
                }
                return (t, sess, c)
            }
            if case .failure = result {
                task?.cancel()
                session?.invalidateAndCancel()
            } else {
                session?.finishTasksAndInvalidate()
            }
            cont?.resume(with: result)
        }

        private func oversizeError() -> NSError {
            NSError(
                domain: "GLaDOSSubscriptionStore",
                code: -1001,
                userInfo: [NSLocalizedDescriptionKey: "订阅响应体积超过 4 MiB 安全上限，已中止导入。"]
            )
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            if response.expectedContentLength > Int64(maxBytes) {
                completionHandler(.cancel)
                finish(with: .failure(oversizeError()))
                return
            }
            state.withLock { s in
                s.response = response
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            let overflow = state.withLock { s -> Bool in
                guard !s.finished else { return false }
                if data.count > maxBytes - s.data.count {
                    s.data.removeAll(keepingCapacity: false)
                    return true
                }
                s.data.append(data)
                return false
            }
            if overflow {
                finish(with: .failure(oversizeError()))
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            if let error {
                finish(with: .failure(error))
                return
            }
            let payload: (Data, URLResponse)? = state.withLock { s in
                guard let response = s.response else { return nil }
                return (s.data, response)
            }
            if let payload {
                finish(with: .success(payload))
            } else {
                finish(with: .failure(URLError(.badServerResponse)))
            }
        }
    }

    func addManualNode(_ node: AnyTLSNode) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            var nextSecrets = secretPayload

            if let idx = nextState.manualNodes.firstIndex(where: { $0.id == node.id }) {
                nextState.manualNodes[idx] = node
            } else {
                nextState.manualNodes.append(node)
            }
            if node.password.isEmpty {
                nextSecrets.nodePasswords.removeValue(forKey: node.id)
            } else {
                nextSecrets.nodePasswords[node.id] = node.password
            }
            let committedSecrets = try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = committedSecrets
        }
    }

    func deleteNode(id: String) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            var nextSecrets = secretPayload

            for idx in nextState.subscriptions.indices {
                nextState.subscriptions[idx].nodes.removeAll { $0.id == id }
            }
            nextState.manualNodes.removeAll { $0.id == id }
            nextSecrets.nodePasswords.removeValue(forKey: id)
            pruneDanglingSlotsLocked(&nextState, secrets: &nextSecrets)
            let committedSecrets = try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = committedSecrets
        }
    }

    func deleteSubscription(id: String) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            var nextSecrets = secretPayload

            nextState.subscriptions.removeAll { $0.id == id }
            nextSecrets.subscriptionURLs.removeValue(forKey: id)
            if nextState.activeSubscriptionID == id {
                nextState.activeSubscriptionID = nextState.subscriptions.first?.id
            }
            let removedCustomGroupIDs = Set(
                nextState.customGroups.filter { $0.subscriptionID == id }.map(\.id)
            )
            nextState.customGroups.removeAll { $0.subscriptionID == id }
            if !removedCustomGroupIDs.isEmpty {
                nextState.nodeGroupOverrides = nextState.nodeGroupOverrides.filter { !removedCustomGroupIDs.contains($0.value) }
            }
            let subPrefix = "sub:\(id):"
            nextState.ruleBindings = nextState.ruleBindings.filter { _, target in
                if case .group(let gid) = target {
                    return !removedCustomGroupIDs.contains(gid) && !gid.hasPrefix(subPrefix)
                }
                return true
            }
            if case .groupAutoFastest(let gid) = nextState.selectionMode,
               (removedCustomGroupIDs.contains(gid) || gid.hasPrefix(subPrefix)) {
                nextState.selectionMode = nil
            }
            pruneDanglingSlotsLocked(&nextState, secrets: &nextSecrets)
            let committedSecrets = try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = committedSecrets
        }
    }

    func updateSubscription(id: String, name: String, urlString: String?) throws {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedURL = urlString?.trimmingCharacters(in: .whitespacesAndNewlines)
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            guard let idx = state.subscriptions.firstIndex(where: { $0.id == id }) else { return }
            var nextState = state
            var nextSecrets = secretPayload
            if !trimmedName.isEmpty {
                nextState.subscriptions[idx].name = trimmedName
            }
            var secretsChanged = false
            if let trimmedURL {
                let newURL: String? = trimmedURL.isEmpty ? nil : trimmedURL
                if nextSecrets.subscriptionURLs[id] != newURL {
                    nextSecrets.subscriptionURLs[id] = newURL
                    secretsChanged = true
                }
            }
            let committedSecrets = try persistLocked(nextState, secrets: nextSecrets, writeSecrets: secretsChanged)
            state = nextState
            secretPayload = committedSecrets
        }
    }

    func hideSubscriptionNode(id: String) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            nextState.hiddenNodeIDs.insert(id)
            if case .pinnedNode(let nid) = nextState.selectionMode, nid == id {
                nextState.selectionMode = nil
            }
            pruneDanglingSlotsLocked(&nextState)
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func restoreHiddenNodes(forSubscriptionID subscriptionID: String? = nil) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            if let subscriptionID,
               let sub = nextState.subscriptions.first(where: { $0.id == subscriptionID }) {
                let ids = Set(sub.nodes.map(\.id))
                nextState.hiddenNodeIDs.subtract(ids)
            } else {
                nextState.hiddenNodeIDs.removeAll()
            }
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func updateManualNode(oldID: String, replacement: AnyTLSNode) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            var nextSecrets = secretPayload
            if let idx = nextState.manualNodes.firstIndex(where: { $0.id == oldID }) {
                nextState.manualNodes[idx] = replacement
                if oldID != replacement.id {
                    nextState.manualNodes = nextState.manualNodes.enumerated().compactMap { offset, node in
                        (offset != idx && node.id == replacement.id) ? nil : node
                    }
                }
            } else {
                nextState.manualNodes.removeAll { $0.id == replacement.id }
                nextState.manualNodes.append(replacement)
            }
            if oldID != replacement.id {
                if let override = nextState.nodeGroupOverrides.removeValue(forKey: oldID) {
                    nextState.nodeGroupOverrides[replacement.id] = override
                }
                for (ruleID, target) in nextState.ruleBindings {
                    if case .node(let nid) = target, nid == oldID {
                        nextState.ruleBindings[ruleID] = .node(id: replacement.id)
                    }
                }
                for (slotKey, nid) in nextState.slotAssignments where nid == oldID {
                    nextState.slotAssignments[slotKey] = replacement.id
                }
                if case .pinnedNode(let nid) = nextState.selectionMode, nid == oldID {
                    nextState.selectionMode = .pinnedNode(nodeID: replacement.id)
                }
            }
            if replacement.password.isEmpty {
                nextSecrets.nodePasswords.removeValue(forKey: replacement.id)
            } else {
                nextSecrets.nodePasswords[replacement.id] = replacement.password
            }
            pruneDanglingSlotsLocked(&nextState, secrets: &nextSecrets)
            let committedSecrets = try persistLocked(nextState, secrets: nextSecrets)
            state = nextState
            secretPayload = committedSecrets
        }
    }

    func assignSlot(_ slot: UInt16, nodeID: String?) throws {
        guard slot > 0 else { return }
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            if let nodeID {
                let visibleIDs = Set(
                    (nextState.subscriptions.flatMap(\.nodes).map(\.id) + nextState.manualNodes.map(\.id))
                        .filter { !nextState.hiddenNodeIDs.contains($0) }
                )
                if visibleIDs.contains(nodeID) {
                    nextState.slotAssignments[slot] = nodeID
                }
            } else {
                nextState.slotAssignments.removeValue(forKey: slot)
            }
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)

            state = nextState
        }
    }

    func buildRustOutboundSlots(nonBlocking: Bool = false) -> [RustOutboundSlotConfig] {
        // Snapshot bound nodes inside the unfair lock and perform DNS resolution outside the lock
        // so slow network lookups never stall UI readers or cause priority inversion.
        let snapshotPairs: [(slot: UInt16, node: AnyTLSNode)] = lock.withLock { state in
            if !nonBlocking {
                syncFromDiskIfChangedLocked(&state)
            }
            let allSubNodes = state.subscriptions.flatMap(\.nodes).filter { !state.hiddenNodeIDs.contains($0.id) }
            let visibleManual = state.manualNodes.filter { !state.hiddenNodeIDs.contains($0.id) }
            let nodesByID = Dictionary(
                (allSubNodes + visibleManual).map { ($0.id, $0) },
                uniquingKeysWith: { first, _ in first }
            )
            var pairs: [(slot: UInt16, node: AnyTLSNode)] = []
            for slot in state.slotAssignments.keys.sorted() where slot > 0 {
                guard let nodeID = state.slotAssignments[slot], let node = nodesByID[nodeID] else {
                    continue
                }
                pairs.append((slot: slot, node: node))
            }
            return pairs
        }
        var resolvedCache: [String: [String]] = [:]
        return snapshotPairs.map { pair in
            let node = pair.node
            let ips: [String]
            if let cached = resolvedCache[node.server] {
                ips = cached
            } else {
                let fresh = nonBlocking ? TunnelNetworkSettings.cachedServerIPs(node.server) : TunnelNetworkSettings.resolveServerIPs(node.server)
                resolvedCache[node.server] = fresh
                ips = fresh
            }
            return RustOutboundSlotConfig(
                slot: pair.slot,
                id: node.id,
                label: node.tag,
                kind: "anytls",
                server: node.server,
                port: UInt16(clamping: node.port),
                password: node.password,
                sni: node.sni,
                alpn: node.alpn,
                insecure: node.insecure,
                udp: node.udp,
                idleCheckSecs: UInt64(clamping: min(86_400, max(1, node.keepaliveCheckIntervalSeconds))),
                idleTimeoutSecs: UInt64(clamping: min(86_400, max(1, node.keepaliveTimeoutSeconds))),
                minIdleSession: UInt32(clamping: min(64, max(0, node.minIdleSession))),
                resolvedIPs: ips
            )
        }
    }

    private var latenciesFileURL: URL {
        home.appendingPathComponent("glados-latencies.json")
    }

    func saveLatencies(_ latencies: [String: Int]) {
        let validIDs: Set<String> = lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var ids = Set(state.subscriptions.flatMap(\.nodes).map(\.id))
            ids.formUnion(state.manualNodes.map(\.id))
            return ids
        }
        let filtered = latencies.filter { $0.value > 0 && (validIDs.isEmpty || validIDs.contains($0.key)) }
        let target = latenciesFileURL
        if filtered.isEmpty {
            if !validIDs.isEmpty {
                CrossProcessFileLock.withLock(at: target.appendingPathExtension("lock")) {
                    try? FileManager.default.removeItem(at: target)
                }
            }
            return
        }
        guard let data = try? JSONEncoder().encode(filtered) else { return }
        CrossProcessFileLock.withLock(at: target.appendingPathExtension("lock")) {
            _ = try? data.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    func loadLatencies() -> [String: Int] {
        let target = latenciesFileURL
        return CrossProcessFileLock.withLock(at: target.appendingPathExtension("lock")) {
            guard let data = try? Data(contentsOf: target),
                  let map = try? JSONDecoder().decode([String: Int].self, from: data) else {
                return [:]
            }
            return map
        }
    }

    /// Returns unique hostnames for all currently bound non-primary AnyTLS outbounds (`slot > 0`).
    func boundOutboundServerHosts() -> [String] {
        lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            let allSubNodes = state.subscriptions.flatMap(\.nodes).filter { !state.hiddenNodeIDs.contains($0.id) }
            let visibleManual = state.manualNodes.filter { !state.hiddenNodeIDs.contains($0.id) }
            let nodesByID = Dictionary(
                (allSubNodes + visibleManual).map { ($0.id, $0) },
                uniquingKeysWith: { first, _ in first }
            )
            var result: [String] = []
            var seen = Set<String>()
            for slot in state.slotAssignments.keys.sorted() where slot > 0 {
                guard let nodeID = state.slotAssignments[slot], let node = nodesByID[nodeID] else {
                    continue
                }
                let host = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
                if !host.isEmpty && seen.insert(host).inserted {
                    result.append(host)
                }
            }
            return result
        }
    }

    /// Pure in-memory read of bound non-primary AnyTLS outbound hosts (zero disk I/O, zero `flock`, zero Keychain).
    /// Safe to call directly on `PacketTunnelProvider.queue`.
    func boundOutboundServerHostsNonBlocking() -> [String] {
        outboundHostSnapshot.withLock { $0 }
    }

    /// Synchronizes `outboundHostSnapshot` from disk when `DiskFingerprint` changes.
    /// Must be called on a background queue (never on `PacketTunnelProvider.queue`).
    @discardableResult
    func refreshOutboundHostSnapshotFromDisk() -> [String] {
        let hosts = boundOutboundServerHosts()
        outboundHostSnapshot.withLock { $0 = hosts }
        return hosts
    }

    /// Asynchronously refreshes `outboundHostSnapshot` on a dedicated `.utility` queue.
    func refreshOutboundHostSnapshotAsync(callbackQueue: DispatchQueue? = nil, completion: (@Sendable ([String]) -> Void)? = nil) {
        Self.routingSnapshotQueue.async { [weak self] in
            let hosts = self?.refreshOutboundHostSnapshotFromDisk() ?? []
            if let completion {
                if let callbackQueue {
                    callbackQueue.async { completion(hosts) }
                } else {
                    completion(hosts)
                }
            }
        }
    }

    /// Non-blocking lookup of resolved server IPs for bound non-primary AnyTLS outbounds, safe for `PacketTunnelProvider.queue`:
    /// reads only the in-memory `outboundHostSnapshot` and `dnsCache` without touching disk, `flock`, Keychain, or `DispatchSemaphore.wait`.
    func boundOutboundServerIPsNonBlocking() -> [String] {
        let servers = boundOutboundServerHostsNonBlocking()
        var out: [String] = []
        for host in servers {
            for ip in TunnelNetworkSettings.cachedServerIPs(host) where !ip.isEmpty && !out.contains(ip) {
                out.append(ip)
            }
        }
        return out
    }

    // MARK: - Persistence

    private var fileURL: URL {
        home.appendingPathComponent(Self.filename)
    }

    @discardableResult
    func createCustomGroup(name: String, subscriptionID: String? = nil) throws -> AnyTLSNodeGroup {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw NSError(domain: "GLaDOSSubscriptionStore", code: 1, userInfo: [NSLocalizedDescriptionKey: "分组名称不能为空。"])
        }
        return try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            let targetSubID = subscriptionID ?? nextState.activeSubscriptionID ?? nextState.subscriptions.first?.id ?? AnyTLSNode.manualScopeID
            let group = AnyTLSNodeGroup(
                id: "custom:\(UUID().uuidString)",
                name: trimmed,
                isSystem: false,
                regionCode: nil,
                sortOrder: 500 + nextState.customGroups.count,
                subscriptionID: targetSubID
            )
            nextState.customGroups.append(group)
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
            return group
        }
    }

    func renameCustomGroup(id: String, name: String) throws {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            guard let idx = nextState.customGroups.firstIndex(where: { $0.id == id }) else { return }
            nextState.customGroups[idx].name = trimmed
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func deleteCustomGroup(id: String) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            nextState.customGroups.removeAll { $0.id == id }
            nextState.nodeGroupOverrides = nextState.nodeGroupOverrides.filter { $0.value != id }
            if case .groupAutoFastest(let gid) = nextState.selectionMode, gid == id {
                nextState.selectionMode = nil
            }
            nextState.ruleBindings = nextState.ruleBindings.filter {
                if case .group(let gid) = $0.value { return gid != id }
                return true
            }
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func moveNode(id: String, toGroupID groupID: String?) throws {
        try moveNodes(ids: [id], toGroupID: groupID)
    }

    func moveNodes(ids: [String], toGroupID groupID: String?) throws {
        guard !ids.isEmpty else { return }
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            for id in ids {
                if let groupID {
                    nextState.nodeGroupOverrides[id] = groupID
                } else {
                    nextState.nodeGroupOverrides.removeValue(forKey: id)
                }
            }
            pruneDanglingSlotsLocked(&nextState)
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func updateRuleBindings(for target: AnyTLSRuleTarget, selectedRuleIDs: Set<String>) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            // Remove previous bindings pointing to this target if unselected
            nextState.ruleBindings = nextState.ruleBindings.filter { ruleID, existingTarget in
                if existingTarget == target {
                    return selectedRuleIDs.contains(ruleID)
                }
                return true
            }
            // Assign/transfer selected rules strictly 1-to-1 to this target
            for ruleID in selectedRuleIDs {
                nextState.ruleBindings[ruleID] = target
            }
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func replaceSlotAssignments(_ assignments: [UInt16: String]) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            nextState.slotAssignments = assignments.filter { $0.key > 0 }
            pruneDanglingSlotsLocked(&nextState)
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    func setSelectionMode(_ mode: AnyTLSSelectionMode?) throws {
        try lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            var nextState = state
            nextState.selectionMode = mode
            try persistLocked(nextState, secrets: secretPayload, writeSecrets: false)
            state = nextState
        }
    }

    struct ResolvedSubscriptionSection {
        let scopeID: String
        let title: String
        let isManual: Bool
        let groups: [(group: AnyTLSNodeGroup, nodes: [AnyTLSNode])]
    }

    func resolvedSubscriptionSections() -> [ResolvedSubscriptionSection] {
        lock.withLock { state in
            syncFromDiskIfChangedLocked(&state)
            let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
            let activeSubs = state.subscriptions.filter { $0.id == activeID }
            var scopes: [(scopeID: String, title: String, isManual: Bool, nodes: [AnyTLSNode])] = activeSubs.map { sub in
                let trimmed = sub.name.trimmingCharacters(in: .whitespacesAndNewlines)
                return (
                    scopeID: sub.id,
                    title: trimmed.isEmpty ? "AnyTLS 订阅" : trimmed,
                    isManual: false,
                    nodes: sub.nodes.filter { !state.hiddenNodeIDs.contains($0.id) }
                )
            }
            let visibleManualNodes = state.manualNodes.filter { !state.hiddenNodeIDs.contains($0.id) }
            if !visibleManualNodes.isEmpty {
                scopes.append((
                    scopeID: AnyTLSNode.manualScopeID,
                    title: "自建 / 手动节点",
                    isManual: true,
                    nodes: visibleManualNodes
                ))
            }

            let firstScopeID = scopes.first?.scopeID
            return scopes.map { scope in
                let scopeCustomGroups: [AnyTLSNodeGroup] = state.customGroups.filter { grp in
                    if let subID = grp.subscriptionID {
                        return subID == scope.scopeID
                    }
                    // Legacy global custom group migration: attach to first scope
                    return scope.scopeID == firstScopeID
                }
                let customByID = Dictionary(scopeCustomGroups.map { ($0.id, $0) }, uniquingKeysWith: { _, latest in latest })

                var buckets: [String: [AnyTLSNode]] = [:]
                var systemGroups: [String: AnyTLSNodeGroup] = [:]

                for node in scope.nodes {
                    let overrideID = state.nodeGroupOverrides[node.id]
                    let scopedPendingID = AnyTLSNode.scopedPendingGroupID(scopeID: scope.scopeID)
                    let regionPrefix = "sub:\(scope.scopeID):region:"

                    let targetGroupID: String
                    if let overrideID, customByID[overrideID] != nil {
                        targetGroupID = overrideID
                    } else if let overrideID, overrideID == scopedPendingID || overrideID == AnyTLSNode.pendingGroupID {
                        targetGroupID = scopedPendingID
                    } else if let overrideID, overrideID.hasPrefix(regionPrefix) {
                        targetGroupID = overrideID
                    } else if let overrideID, overrideID.hasPrefix("region:") {
                        let code = String(overrideID.dropFirst("region:".count))
                        targetGroupID = AnyTLSNode.scopedRegionGroupID(scopeID: scope.scopeID, regionCode: code)
                    } else if let code = node.effectiveRegionCode {
                        targetGroupID = AnyTLSNode.scopedRegionGroupID(scopeID: scope.scopeID, regionCode: code)
                    } else {
                        targetGroupID = scopedPendingID
                    }

                    if targetGroupID.hasPrefix(regionPrefix) {
                        let code = String(targetGroupID.dropFirst(regionPrefix.count))
                        if systemGroups[targetGroupID] == nil {
                            systemGroups[targetGroupID] = AnyTLSNodeGroup(
                                id: targetGroupID,
                                name: AnyTLSNode.regionDisplayName(for: code),
                                isSystem: true,
                                regionCode: code,
                                sortOrder: AnyTLSNode.regionSortOrder(for: code),
                                subscriptionID: scope.scopeID
                            )
                        }
                    } else if targetGroupID == scopedPendingID {
                        systemGroups[targetGroupID] = AnyTLSNodeGroup.pendingGroup(scopeID: scope.scopeID)
                    }

                    buckets[targetGroupID, default: []].append(node)
                }

                var orderedGroups: [AnyTLSNodeGroup] = []
                orderedGroups.append(contentsOf: systemGroups.values.filter { !$0.isPendingGroup }.sorted {
                    if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                    return $0.name < $1.name
                })
                orderedGroups.append(contentsOf: scopeCustomGroups.sorted { $0.sortOrder < $1.sortOrder })
                let scopedPendingID = AnyTLSNode.scopedPendingGroupID(scopeID: scope.scopeID)
                if systemGroups[scopedPendingID] != nil || !(buckets[scopedPendingID] ?? []).isEmpty {
                    orderedGroups.append(AnyTLSNodeGroup.pendingGroup(scopeID: scope.scopeID))
                }

                let resolved = orderedGroups.map { grp in
                    (group: grp, nodes: buckets[grp.id] ?? [])
                }
                return ResolvedSubscriptionSection(
                    scopeID: scope.scopeID,
                    title: scope.title,
                    isManual: scope.isManual,
                    groups: resolved
                )
            }
        }
    }

    func resolvedGroups() -> [(group: AnyTLSNodeGroup, nodes: [AnyTLSNode])] {
        resolvedSubscriptionSections().flatMap(\.groups)
    }

    private func pruneDanglingSlotsLocked(_ state: inout GLaDOSStoreSnapshot, secrets: inout GLaDOSSecretPayload) {
        pruneDanglingSlotsLocked(&state)
        let allExistingIDs = Set(state.subscriptions.flatMap { $0.nodes.map(\.id) } + state.manualNodes.map(\.id))
        let allSubIDs = Set(state.subscriptions.map(\.id))
        secrets.nodePasswords = secrets.nodePasswords.filter { allExistingIDs.contains($0.key) }
        secrets.subscriptionURLs = secrets.subscriptionURLs.filter { allSubIDs.contains($0.key) }
    }

    private func pruneDanglingSlotsLocked(_ state: inout GLaDOSStoreSnapshot) {
        let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
        let activeSubNodes = state.subscriptions.first(where: { $0.id == activeID })?.nodes ?? []
        let validIDs = Set(activeSubNodes.map(\.id) + state.manualNodes.map(\.id))
        let allExistingIDs = Set(state.subscriptions.flatMap { $0.nodes.map(\.id) } + state.manualNodes.map(\.id))
        state.hiddenNodeIDs = state.hiddenNodeIDs.intersection(allExistingIDs)
        let visibleExistingIDs = allExistingIDs.subtracting(state.hiddenNodeIDs)
        let visibleValidIDs = validIDs.subtracting(state.hiddenNodeIDs)
        state.slotAssignments = state.slotAssignments.filter { slot, nodeID in
            slot > 0 && visibleExistingIDs.contains(nodeID)
        }
        let validCustomGroupIDs = Set(state.customGroups.map(\.id))
        state.nodeGroupOverrides = state.nodeGroupOverrides.filter { key, value in
            guard allExistingIDs.contains(key) else { return false }
            if value.hasPrefix("custom:") {
                return validCustomGroupIDs.contains(value)
            }
            return true
        }
        let activeVisibleGroupIDs = computeVisibleGroupIDs(state, activeOnly: true)
        let allVisibleGroupIDs = computeVisibleGroupIDs(state, activeOnly: false)
        if case .pinnedNode(let nid) = state.selectionMode, !visibleValidIDs.contains(nid) {
            state.selectionMode = nil
        } else if case .groupAutoFastest(let gid) = state.selectionMode, !activeVisibleGroupIDs.contains(gid) {
            state.selectionMode = nil
        }
        state.ruleBindings = state.ruleBindings.filter { _, target in
            switch target {
            case .node(let nid):
                return visibleExistingIDs.contains(nid)
            case .group(let gid):
                return allVisibleGroupIDs.contains(gid)
            }
        }
    }

    private func computeVisibleGroupIDs(_ state: GLaDOSStoreSnapshot, activeOnly: Bool) -> Set<String> {
        let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
        var scopes: [(scopeID: String, nodes: [AnyTLSNode])] = []
        for sub in state.subscriptions {
            if activeOnly && sub.id != activeID { continue }
            let visibleNodes = sub.nodes.filter { !state.hiddenNodeIDs.contains($0.id) }
            scopes.append((sub.id, visibleNodes))
        }
        let visibleManual = state.manualNodes.filter { !state.hiddenNodeIDs.contains($0.id) }
        if !visibleManual.isEmpty || state.customGroups.contains(where: { $0.subscriptionID == AnyTLSNode.manualScopeID }) {
            scopes.append((AnyTLSNode.manualScopeID, visibleManual))
        }
        let firstScopeID = scopes.first?.scopeID
        var valid = Set<String>()
        for scope in scopes {
            let scopeCustomGroups = state.customGroups.filter { grp in
                if let subID = grp.subscriptionID { return subID == scope.scopeID }
                return scope.scopeID == firstScopeID
            }
            let customIDs = Set(scopeCustomGroups.map(\.id))
            valid.formUnion(customIDs)
            let scopedPendingID = AnyTLSNode.scopedPendingGroupID(scopeID: scope.scopeID)
            let regionPrefix = "sub:\(scope.scopeID):region:"
            for node in scope.nodes {
                let overrideID = state.nodeGroupOverrides[node.id]
                let targetGroupID: String
                if let overrideID, customIDs.contains(overrideID) {
                    targetGroupID = overrideID
                } else if let overrideID, overrideID == scopedPendingID || overrideID == AnyTLSNode.pendingGroupID {
                    targetGroupID = scopedPendingID
                } else if let overrideID, overrideID.hasPrefix(regionPrefix) {
                    targetGroupID = overrideID
                } else if let overrideID, overrideID.hasPrefix("region:") {
                    let code = String(overrideID.dropFirst("region:".count))
                    targetGroupID = AnyTLSNode.scopedRegionGroupID(scopeID: scope.scopeID, regionCode: code)
                } else if let code = node.effectiveRegionCode {
                    targetGroupID = AnyTLSNode.scopedRegionGroupID(scopeID: scope.scopeID, regionCode: code)
                } else {
                    targetGroupID = scopedPendingID
                }
                valid.insert(targetGroupID)
                if targetGroupID.hasPrefix(regionPrefix) {
                    let code = String(targetGroupID.dropFirst(regionPrefix.count))
                    valid.insert("region:\(code)")
                } else if targetGroupID == scopedPendingID {
                    valid.insert(AnyTLSNode.pendingGroupID)
                }
            }
        }
        return valid
    }

    private func currentDiskFingerprint() -> DiskFingerprint? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: fileURL.path) else { return nil }
        return DiskFingerprint(
            inode: (attrs[.systemFileNumber] as? NSNumber)?.uint64Value,
            size: (attrs[.size] as? NSNumber)?.uint64Value,
            modDate: attrs[.modificationDate] as? Date
        )
    }

    /// Reloads from disk inside `lock` if another process/instance updated `glados-subscriptions.json`.
    private func syncFromDiskIfChangedLocked(_ state: inout GLaDOSStoreSnapshot) {
        let onDisk = currentDiskFingerprint()
        if onDisk != lastLoadedDiskFingerprint {
            loadFromDiskInsideLock(&state)
        }
    }

    @discardableResult
    private func persistLocked(_ state: GLaDOSStoreSnapshot, secrets: GLaDOSSecretPayload, writeSecrets: Bool = true) throws -> GLaDOSSecretPayload {
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])

        // Redact passwords from disk JSON; store all secrets in SecretStoring first so disk/state stay atomic.
        var sanitized = state
        sanitized.subscriptions = state.subscriptions.map { sub in
            var copy = sub
            copy.nodes = sub.nodes.map { $0.redactedForDisk() }
            return copy
        }
        sanitized.manualNodes = state.manualNodes.map { $0.redactedForDisk() }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let diskData = try encoder.encode(sanitized)
        if diskData.count > Self.maxTotalSubscriptionBytes {
            throw NSError(
                domain: "GLaDOSSubscriptionStore",
                code: -102,
                userInfo: [NSLocalizedDescriptionKey: "订阅总数据量超过上限（最大 16 MiB），请删减部分订阅后重试。"]
            )
        }

        let lockURL = home.appendingPathComponent(".glados-subscriptions.lock")
        var committedSecrets = secrets
        try CrossProcessFileLock.withRMWLockStrict(at: lockURL) {
            var previousSecretData: Data?
            if writeSecrets {
                var effectiveSecrets = secrets
                if !secretsLoadedAuthoritatively {
                    // Re-read authoritative secrets before writing so a prior transient Keychain error
                    // can never wipe existing passwords/URLs.
                    let existingRaw = try secretStore.readSecret(account: Self.secretAccount)
                    if let existingRaw {
                        let existing = try JSONDecoder().decode(GLaDOSSecretPayload.self, from: existingRaw)
                        let liveSubIDs = Set(state.subscriptions.map(\.id))
                        let liveNodeIDs = Set(
                            state.subscriptions.flatMap { $0.nodes.map(\.id) }
                                + state.manualNodes.map(\.id)
                        )
                        var merged = existing
                        merged.subscriptionURLs = merged.subscriptionURLs.filter { liveSubIDs.contains($0.key) }
                        merged.nodePasswords = merged.nodePasswords.filter { liveNodeIDs.contains($0.key) }
                        // Propagate explicit clears of previously-known keys as well as updates.
                        for k in secretPayload.subscriptionURLs.keys where secrets.subscriptionURLs[k] == nil {
                            merged.subscriptionURLs.removeValue(forKey: k)
                        }
                        for k in secretPayload.nodePasswords.keys where secrets.nodePasswords[k] == nil {
                            merged.nodePasswords.removeValue(forKey: k)
                        }
                        for (k, v) in secrets.subscriptionURLs { merged.subscriptionURLs[k] = v }
                        for (k, v) in secrets.nodePasswords { merged.nodePasswords[k] = v }
                        effectiveSecrets = merged
                        previousSecretData = existingRaw
                    }
                } else if !secretPayload.subscriptionURLs.isEmpty || !secretPayload.nodePasswords.isEmpty {
                    previousSecretData = try? encoder.encode(secretPayload)
                }
                let secretData = try encoder.encode(effectiveSecrets)
                try secretStore.writeSecret(secretData, account: Self.secretAccount)
                committedSecrets = effectiveSecrets
            }
            do {
                try diskData.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                lastLoadedDiskFingerprint = currentDiskFingerprint()
                if writeSecrets {
                    secretsLoadedAuthoritatively = true
                }
            } catch {
                if writeSecrets {
                    if let previousSecretData {
                        try? secretStore.writeSecret(previousSecretData, account: Self.secretAccount)
                    } else {
                        try? secretStore.deleteSecret(account: Self.secretAccount)
                    }
                }
                throw error
            }
        }
        return committedSecrets
    }

    func reloadFromDisk() {
        loadFromDisk()
    }

    private func loadFromDisk() {
        lock.withLock { state in
            loadFromDiskInsideLock(&state)
        }
    }

    private func loadFromDiskInsideLock(_ state: inout GLaDOSStoreSnapshot) {
        let lockURL = home.appendingPathComponent(".glados-subscriptions.lock")
        enum SecretReadResult {
            case ok(Data?)
            case failed(Error)
        }
        guard let readResult: (SecretReadResult, Data?, DiskFingerprint?) = CrossProcessFileLock.tryWithRMWLock(at: lockURL, timeoutMs: 500, {
            let secRes: SecretReadResult
            do {
                secRes = .ok(try secretStore.readSecret(account: Self.secretAccount))
            } catch {
                secRes = .failed(error)
            }
            let disk = try? Data(contentsOf: fileURL)
            let fp = currentDiskFingerprint()
            return (secRes, disk, fp)
        }) else {
            secretsLoadedAuthoritatively = false
            return
        }
        var authoritative = true
        let nextSecrets: GLaDOSSecretPayload
        switch readResult.0 {
        case .ok(let secretData):
            if let secretData {
                if let decodedSecrets = try? JSONDecoder().decode(GLaDOSSecretPayload.self, from: secretData) {
                    nextSecrets = decodedSecrets
                } else {
                    authoritative = false
                    nextSecrets = secretPayload
                }
            } else {
                nextSecrets = GLaDOSSecretPayload(subscriptionURLs: [:], nodePasswords: [:])
            }
        case .failed(let err):
            authoritative = false
            Diagnostics.record("GLaDOS secretStore read failed: \(err.localizedDescription)", process: "shared")
            nextSecrets = secretPayload
        }

        guard let data = readResult.1,
              var decoded = try? JSONDecoder().decode(GLaDOSStoreSnapshot.self, from: data) else {
            if !FileManager.default.fileExists(atPath: fileURL.path) {
                lastLoadedDiskFingerprint = nil
            }
            secretsLoadedAuthoritatively = authoritative
            return
        }
        lastLoadedDiskFingerprint = readResult.2

        var missingSecrets = 0
        for idx in decoded.subscriptions.indices {
            for nIdx in decoded.subscriptions[idx].nodes.indices {
                let id = decoded.subscriptions[idx].nodes[nIdx].id
                if let pw = nextSecrets.nodePasswords[id], !pw.isEmpty {
                    decoded.subscriptions[idx].nodes[nIdx].password = pw
                } else if decoded.subscriptions[idx].nodes[nIdx].password.isEmpty {
                    missingSecrets += 1
                }
            }
        }
        for nIdx in decoded.manualNodes.indices {
            let id = decoded.manualNodes[nIdx].id
            if let pw = nextSecrets.nodePasswords[id], !pw.isEmpty {
                decoded.manualNodes[nIdx].password = pw
            } else if decoded.manualNodes[nIdx].password.isEmpty {
                missingSecrets += 1
            }
        }
        if missingSecrets > 0 {
            authoritative = false
            Diagnostics.record("GLaDOS store loaded \(missingSecrets) node(s) without password secret; re-import may be required", process: "shared")
        }
        pruneDanglingSlotsLocked(&decoded)
        secretsLoadedAuthoritatively = authoritative
        secretPayload = nextSecrets
        state = decoded
    }
}
