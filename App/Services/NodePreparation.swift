import Foundation

enum PreparationUpdate: Sendable {
    case status(LocalizedText)
    case progress(PreparationProgress)
    case sample(ProbeResult)
}

struct PreparedNodes: Sendable {
    let cache: NodeCache
    let reusedCache: Bool
}

protocol NodeOptimizing: Sendable {
    func optimize(account: WARPAccount, previous: NodeCache?,
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult]
    func optimize(account: WARPAccount, previous: NodeCache?, steps: [PreparationProgress.Stage],
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult]
}
extension NodeOptimizing {
    func optimize(account: WARPAccount, previous: NodeCache?, steps: [PreparationProgress.Stage],
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        try await optimize(account: account, previous: previous, progress: progress)
    }
}

actor MihomoOptimizer: NodeOptimizing {
    private let checkpoints: any OptimizationCheckpointStoring
    private let caches: NodeCacheStore
    private let userInitiated: Bool
    private let bindInterface: String?
    private let isExpensiveNetwork: Bool
    let configuration: UserSettings
    init(family: IPAddressFamily = .ipv4, settings: UserSettings? = nil,
        checkpoints: any OptimizationCheckpointStoring = OptimizationCheckpointStore(),
        caches: NodeCacheStore = NodeCacheStore(), userInitiated: Bool = false,
        bindInterface: String? = nil, isExpensiveNetwork: Bool = false) {
        var value = settings ?? UserSettings(); value.addressFamily = family; configuration = value
        self.checkpoints = checkpoints
        self.caches = caches
        self.userInitiated = userInitiated
        self.bindInterface = bindInterface
        self.isExpensiveNetwork = isExpensiveNetwork
    }
    func optimize(account: WARPAccount, previous: NodeCache?,
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        try await optimize(account: account, previous: previous, steps: PreparationProgress.plan(existing: account), progress: progress)
    }
    func optimize(account: WARPAccount, previous: NodeCache?, steps: [PreparationProgress.Stage],
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        let config = configuration.forProtocol(account.kind).connectionSettings
        let saved = try checkpoints.load(for: config)
        var initial: OptimizationCheckpoint
        if let saved, saved.isValid(account: account, settings: config, now: Date()) {
            initial = saved
        } else {
            initial = try makeCheckpoint(account: account, settings: config, previous: previous)
            try checkpoints.save(initial)
            Diagnostics.record("optimization started id=\(initial.id) candidates=\(initial.candidates.count)", process: "app")
        }
        initial.progress.steps = initial.progress.steps ?? steps
        try checkpoints.save(initial)

        let journal = OptimizationJournal(initial, store: checkpoints)
        let publish: @Sendable (PreparationUpdate) async -> Void = { await journal.publish($0, to: progress) }
        await publish(.progress(initial.progress))
        for result in initial.completed { await publish(.sample(result)) }
        let measured = try await EndpointProbe.run(journal: journal, account: account, settings: config, bindInterface: bindInterface, isExpensiveNetwork: isExpensiveNetwork, progress: publish)
        guard !measured.isEmpty, let previous, previous.schema == 5,
              previous.isValid(for: account, now: Date(), family: config.addressFamily, settings: config) else { return measured }
        let state = await journal.snapshot()
        var seen = Set(state.candidates.prefix(state.cursor).map(\.id))
        seen.formUnion(measured.map(\.endpoint.id))
        let history = previous.results.filter {
            !seen.contains($0.endpoint.id) && $0.qualifies(settings: config)
                && NodeCache.isRecentHistory($0, now: Date())
                && (config.cacheNeverExpires || Date() < config.cacheExpiry(from: $0.testedAt))
        }
        return ProbeResult.selectDiverseTop(
            measured + history,
            limit: config.strength.cacheSize,
            preference: config.popPreference,
            excludedPoPs: config.excludedPoPCodes
        )

    }

    private func makeCheckpoint(account: WARPAccount, settings: UserSettings, previous: NodeCache?) throws -> OptimizationCheckpoint {
        let hints = caches.optimizationHints(for: account, family: settings.addressFamily, strength: settings.strength,
            previous: previous)
        let candidates = EndpointCatalog.candidates(account: account, history: hints,
            family: settings.addressFamily, strength: settings.strength)
        return OptimizationCheckpoint(account: account, settings: settings, candidates: candidates, userInitiated: userInitiated)
    }
}

struct NodePreparation: Sendable {
    let accounts: any AccountStoring
    let caches: any NodeCacheStoring
    let registration: any WARPRegistering
    let optimizer: any NodeOptimizing
    var family: IPAddressFamily = .ipv4
    var settings: UserSettings? = nil
    var checkpoints: (any OptimizationCheckpointStoring)? = nil
    var now: @Sendable () -> Date = { Date() }

    func prepare(kind: WARPProtocol, force: Bool = false,
        progress sink: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> PreparedNodes {
        let started = Date()
        try Task.checkCancellation()
        var preferences = try (settings ?? UserSettings()).validated().forProtocol(kind)
        preferences.addressFamily = family
        let config = preferences.connectionSettings
        let family = config.addressFamily
        var existing = try accounts.load(kind)
        if existing == nil || existing?.isRegistered != true {
            let siblingKind: WARPProtocol = (kind == .awg) ? .wg : .awg
            if let sibling = try? accounts.load(siblingKind), sibling.isRegistered {
                let shared = sibling.cloned(for: kind)
                try? accounts.save(shared)
                existing = shared
            }
        }
        let previous = try caches.load(for: config)
        if force { try checkpoints?.remove(for: config) }
        let saved = try checkpoints?.load(for: config)
        let pending = !force && existing.map { account in saved?.isValid(account: account, settings: config, now: now()) == true } == true ? saved : nil
        let steps = pending?.progress.steps ?? PreparationProgress.plan(existing: existing, kind: kind)
        let progress: @Sendable (PreparationUpdate) async -> Void = { update in
            if case .progress(var value) = update { value.steps = steps; await sink(.progress(value)) }
            else { await sink(update) }
        }
        let validCache = existing.flatMap { account in previous.flatMap { $0.isValid(for: account, now: now(), family: family, settings: config) ? $0 : nil } }
        // A kill after cache.save but before checkpoint deletion must not refresh the cache timestamp.
        if !force, let previous = validCache,
           pending.map({ previous.createdAt >= $0.startedAt || (config.cacheNeverExpires && !($0.userInitiated ?? false)) }) ?? true {
            try checkpoints?.remove(for: config)
            await progress(.progress(.init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "已恢复有效缓存，无需重复注册或优选")))
            return PreparedNodes(cache: previous, reusedCache: true)
        }
        if let pending { await progress(.progress(pending.progress)) }
        else { await progress(.progress(.init(stage: .checking, fraction: 0.02, title: "检查注册与缓存", detail: "\(kind.label) · \(family.label) · 缓存\(config.cacheDurationText)"))) }
        let store = accounts
        let account: WARPAccount
        if config.accountMode == .personal {
            guard let bound = existing, bound.isRegistered else {
                throw WARPError.message("当前已切换为「我的账号」模式，请先前往「高级选项 → 节点账号」登录或导入专属账号。")
            }
            await progress(.progress(.init(stage: .registered, fraction: PreparationProgress.registrationMilestone, title: "专属账号已就绪", detail: "使用 \(bound.displaySummary)")))
            account = bound
        } else {
            account = try await registration.ensureRegistered(kind: kind, existing: existing,
                checkpoint: { account in try store.save(account) }, progress: { update in
                    if pending == nil { await progress(.progress(update)) }
                })
        }
        try Task.checkCancellation()
        let results = try await optimizer.optimize(account: account, previous: previous, steps: steps, progress: progress)
        try Task.checkCancellation()
        await progress(.progress(.init(stage: .ranking, fraction: 0.96, title: "整理优选结果", detail: "按成功率、抖动和延迟排序")))
        guard results.contains(where: { $0.qualifies(settings: config) }) else {
            try checkpoints?.remove(for: config)
            if config.accountMode == .personal {
                Diagnostics.record("personal warp probe failed origin=\(account.origin.rawValue) endpoints=\(account.endpoints.count) reservedBytes=\(account.reserved.count)", process: "app")
                throw WARPError.message("没有节点通过 WARP 出口验证，注册身份已保留。若使用 Zero Trust / 个人账号，请确认组织未强制仅用 MASQUE 协议或手动导入的 Reserved/公钥正确。")
            }
            throw WARPError.message("没有节点通过 WARP 出口验证，注册身份已保留。")
        }
        let cache = try NodeCache(account: account, results: results, now: now(), family: family, settings: config, previous: previous)
        await progress(.progress(.init(stage: .saving, fraction: 0.98, title: "保存节点缓存", detail: "写入 \(cache.results.count) 个可用节点，缓存\(config.cacheDurationText)")))
        try Task.checkCancellation()
        try caches.save(cache)
        await progress(.progress(.init(stage: .finalizing, fraction: 0.99, title: "完成优选", detail: "节点缓存已写入，清理已完成的优选进度")))
        try checkpoints?.remove(for: config)
        Diagnostics.record("preparation completed protocol=\(kind.rawValue) family=\(family.rawValue) nodes=\(cache.results.count) cacheDays=\(config.cacheDays) neverExpires=\(config.cacheNeverExpires) elapsed=\(Int(Date().timeIntervalSince(started)))s", process: "app")
        await progress(.progress(.init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "优选完成，已保存 \(cache.results.count) 个节点")))
        return PreparedNodes(cache: cache, reusedCache: false)
    }
}
