import Darwin
import Foundation

/// Coordinates foreground WARP endpoint screening & exit-location verification using the pure-Rust
/// BoringTun + smoltcp engine (`FastHandshakeScreener` + `RustWARPProbeBridge`), with zero Go/Clash dependencies.
actor AppProbeCore {
    static let shared = AppProbeCore()
    private var busy = false

    func use<T>(_ work: () async throws -> T) async throws -> T {
        while busy { try await Task.sleep(for: .milliseconds(150)) }
        try Task.checkCancellation()
        busy = true
        defer { busy = false }
        return try await work()
    }
}

enum EndpointProbe {
    struct BudgetReached: Error {}
    static let confirmDelay: TimeInterval = 0.5
    private static var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    static func run(journal: OptimizationJournal, account: WARPAccount, settings: UserSettings,
                    bindInterface: String? = nil,
                    isExpensiveNetwork: Bool = false,
                    progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        try await AppProbeCore.shared.use { try await scan(journal: journal, account: account, settings: settings, bindInterface: bindInterface, isExpensiveNetwork: isExpensiveNetwork, progress: progress) }
    }

    private static func scan(journal: OptimizationJournal, account: WARPAccount, settings: UserSettings,
        bindInterface: String? = nil,
        isExpensiveNetwork: Bool = false,
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        let tier = settings.strength
        let deadline = now + Double(tier.budgetSeconds)
        var state = await journal.snapshot()
        let targetCount = tier.desiredResults
        let maxWorkers = min(8, max(4, tier.workers))
        Diagnostics.record("selection protocol=\(account.kind.rawValue) tier=\(tier.rawValue) candidates=\(state.candidates.count) cursor=\(state.cursor) workers=\(maxWorkers) engine=rust-pure", process: "probe")
        var waves = 0
        var didResetCursorForSupplement = state.didResetCursorForSupplement ?? false
        var consecutiveSocketUnavailable = 0
        var waveController = AdaptiveWaveController(isCellular: isExpensiveNetwork)
        let minimumDesiredNodes = min(3, targetCount)
        while state.completed.count < targetCount {
            try Task.checkCancellation()
            var remaining = state.candidates.dropFirst(state.cursor)
            if state.pending.isEmpty && remaining.isEmpty {
                if !didResetCursorForSupplement,
                   consecutiveSocketUnavailable == 0,
                   state.completed.count < minimumDesiredNodes,
                   !state.candidates.isEmpty,
                   now + 6 < deadline {
                    didResetCursorForSupplement = true
                    try await journal.resetCursorForSupplement()
                    state = await journal.snapshot()
                    remaining = state.candidates.dropFirst(state.cursor)
                    Diagnostics.record("selection supplement reset cursor=0 completed=\(state.completed.count)/\(targetCount)", process: "probe")
                } else {
                    break
                }
            }
            do {
                guard now < deadline else { throw BudgetReached() }
                if state.pending.isEmpty || (waves == 1 && state.pending.count < targetCount && !remaining.isEmpty) {
                    let profile = waveController.currentProfile
                    let udpBatchSize = min(profile.batchSize, remaining.count)
                    let rawBatch = Array(remaining.prefix(udpBatchSize))
                    var excludedIDs = Set(state.completed.map(\.endpoint.id))
                    excludedIDs.formUnion(state.pending.map(\.id))
                    let nodes = rawBatch.filter { !excludedIDs.contains($0.id) }
                    if nodes.isEmpty {
                        try await journal.advance(waveSize: rawBatch.count, passed: [])
                        state = await journal.snapshot()
                        continue
                    }
                    let fraction = Double(state.cursor) / Double(state.candidates.count)
                    await progress(.progress(.init(stage: .screening,
                        fraction: 0.38 + 0.32 * fraction,
                        title: "极速 UDP 握手初筛", detail: "Rust 引擎并发筛选 \(nodes.count) 个候选节点",
                        substep: state.cursor + nodes.count, substepTotal: state.candidates.count, substepLabel: "候选节点")))
                    let waveStart = now
                    let udpMatches: [FastHandshakeScreener.Match]
                    do {
                        udpMatches = try await FastHandshakeScreener.screen(
                            endpoints: nodes,
                            account: account,
                            timeout: min(profile.timeoutSeconds, max(0.9, deadline - now)),
                            maxWinners: max(targetCount * 2, 12),
                            bindInterface: bindInterface,
                            pacingMicroseconds: profile.pacingMicroseconds,
                            awgI1Preset: settings.awgI1Preset
                        )
                    } catch let err as FastHandshakeScreener.ScreeningUnavailableError {
                        consecutiveSocketUnavailable += 1
                        Diagnostics.record("Rust UDP wave unavailable attempt=\(consecutiveSocketUnavailable) error=\(err.localizedDescription)", process: "probe")
                        if consecutiveSocketUnavailable >= 3 || now + 1.0 >= deadline {
                            throw err
                        }
                        try await Task.sleep(for: .milliseconds(consecutiveSocketUnavailable * 400))
                        continue
                    }
                    try Task.checkCancellation()
                    let passed = WARPEndpoint.prioritizeSubnetDiversity(udpMatches.map(\.endpoint))
                    let ms = Int((now - waveStart) * 1000)
                    Diagnostics.record("Rust UDP wave tested=\(nodes.count) passed=\(passed.count) best=\(udpMatches.first?.rttMS ?? -1)ms elapsed=\(ms)ms tier=\(profile.tier) pacing=\(profile.pacingMicroseconds)us", process: "probe")
                    if passed.isEmpty && ms < 25 {
                        consecutiveSocketUnavailable += 1
                        if consecutiveSocketUnavailable >= 3 {
                            throw FastHandshakeScreener.ScreeningUnavailableError(errnoCode: ENETUNREACH)
                        }
                        try await Task.sleep(for: .milliseconds(consecutiveSocketUnavailable * 350))
                        continue
                    }
                    consecutiveSocketUnavailable = 0
                    let needsCooldown = waveController.recordWave(tested: nodes.count, passed: passed.count, elapsedMs: ms)
                    if needsCooldown && now + 0.5 < deadline {
                        try await Task.sleep(for: .milliseconds(350))
                    }
                    try await journal.advance(waveSize: rawBatch.count, passed: passed)
                    waves += 1
                } else {
                    // Sliding-window concurrent pool: each slot launches and tears down its own Rust bridge independently,
                    // refilling immediately on completion and cancelling remaining slow tasks as soon as targetCount is met.
                    var queue = state.pending
                    var completedCount = state.completed.count
                    var launchedOffset = 0
                    try await withThrowingTaskGroup(of: Bool.self) { group in
                        func enqueueNext() {
                            guard !queue.isEmpty, completedCount < targetCount, now < deadline else { return }
                            let endpoint = queue.removeFirst()
                            let slotIndex = completedCount + launchedOffset
                            launchedOffset += 1
                            group.addTask {
                                let bridge: RustWARPProbeBridge
                                let port: UInt16
                                do {
                                    (bridge, port) = try await RustWARPProbeBridge.start(endpoint: endpoint, account: account, bindInterface: bindInterface, awgI1Preset: settings.awgI1Preset)
                                } catch is CancellationError {
                                    throw CancellationError()
                                } catch {
                                    try Task.checkCancellation()
                                    try await journal.finish(nil, endpoint: endpoint, maxCompleted: targetCount)
                                    Diagnostics.record("trace \(endpoint.id) bridge start failed: \(error.localizedDescription)", process: "probe")
                                    return false
                                }
                                defer { bridge.close() }
                                let session = NodeQualityProbeSession(port: port)
                                defer { session.close() }
                                return try await retest(
                                    endpoint,
                                    bridge: bridge,
                                    session: session,
                                    settings: settings,
                                    deadline: deadline,
                                    count: min(slotIndex, max(0, targetCount - 1)),
                                    targetCount: targetCount,
                                    journal: journal,
                                    progress: progress
                                )
                            }
                        }

                        let initialSlots = min(maxWorkers, queue.count, max(1, (targetCount - completedCount) * 2))
                        for _ in 0..<initialSlots {
                            enqueueNext()
                        }

                        while let passed = try await group.next() {
                            if passed {
                                completedCount += 1
                                if completedCount >= targetCount {
                                    group.cancelAll()
                                    break
                                }
                            }
                            enqueueNext()
                        }
                    }
                }
                state = await journal.snapshot()
            } catch is BudgetReached {
                try Task.checkCancellation()
                state = await journal.snapshot()
                guard !state.completed.isEmpty else {
                    throw BudgetReached()
                }
                break
            }
        }
        return state.completed
    }

    private static func retest(_ endpoint: WARPEndpoint, bridge: RustWARPProbeBridge, session: NodeQualityProbeSession, settings: UserSettings, deadline: TimeInterval, count: Int,
        targetCount: Int, journal: OptimizationJournal,
        progress: @Sendable (PreparationUpdate) async -> Void) async throws -> Bool {
        let tier = settings.strength
        let observedLocation = LockedBox<ConnectionLocation?>(nil)
        let verifiedResult = try await verify(endpoint: endpoint, tier: tier, configured: Double(settings.probeTimeout), deadline: deadline) { round, timeout in
            let fraction = min(1.0, max(0.0, (Double(count) + Double(round) / Double(tier.minimumRounds)) / Double(max(1, targetCount))))
            await progress(.progress(.init(stage: .retesting,
                fraction: min(0.94, 0.55 + 0.39 * fraction),
                title: "验证 WARP 出口",
                detail: "\(endpoint.address) · \(count)/\(targetCount)",
                substep: round, substepTotal: tier.minimumRounds, substepLabel: "出口验证")))
            let outcome = try await session.runWithLocation(timeout: timeout)
            if let loc = outcome.location { observedLocation.set(loc) }
            return outcome.latencyMS
        }
        var result = verifiedResult
        if let loc = observedLocation.get() {
            result?.exitCountry = loc.country
            result?.exitColo = loc.colo
            result?.exitIP = loc.ip
        }
        try Task.checkCancellation()
        try await journal.finish(result, endpoint: endpoint, maxCompleted: targetCount)
        let extra = session.lastDiagnosticNote.map { " \($0)" } ?? ""
        let suffix = result == nil ? " (\(bridge.diagnosticSummary)\(extra))" : ""
        Diagnostics.record("trace \(endpoint.id) verified=\(result?.successes.count ?? 0)/\(tier.minimumRounds)\(suffix)", process: "probe")
        if let result { await progress(.sample(result)) }
        return result != nil
    }

    static func measureLatency(nodes: [WARPEndpoint], account: WARPAccount, settings: UserSettings,
                               started: @escaping @Sendable ([WARPEndpoint]) async -> Void,
                               measured: @escaping @Sendable (WARPEndpoint, Int, ConnectionLocation?) async throws -> Void) async throws {
        try await AppProbeCore.shared.use {
            try await measure(nodes: nodes, account: account, settings: settings, started: started, measured: measured)
        }
    }

    private static func measure(nodes: [WARPEndpoint], account: WARPAccount, settings: UserSettings,
        started: @escaping @Sendable ([WARPEndpoint]) async -> Void,
        measured: @escaping @Sendable (WARPEndpoint, Int, ConnectionLocation?) async throws -> Void) async throws {
        let workers = 6
        for offset in stride(from: 0, to: nodes.count, by: workers) {
            try Task.checkCancellation()
            let wave = Array(nodes.dropFirst(offset).prefix(workers))
            await started(wave)
            try await withThrowingTaskGroup(of: (WARPEndpoint, Int, ConnectionLocation?).self) { group in
                for endpoint in wave {
                    group.addTask {
                        let bridge: RustWARPProbeBridge
                        let port: UInt16
                        do {
                            (bridge, port) = try await RustWARPProbeBridge.start(endpoint: endpoint, account: account, awgI1Preset: settings.awgI1Preset)
                        } catch is CancellationError {
                            throw CancellationError()
                        } catch {
                            try Task.checkCancellation()
                            Diagnostics.record("measure \(endpoint.id) bridge start failed: \(error.localizedDescription)", process: "probe")
                            return (endpoint, -1, nil)
                        }
                        defer { bridge.close() }
                        let session = NodeQualityProbeSession(port: port)
                        defer { session.close() }
                        var outcome = try? await session.runWithLocation(timeout: Double(settings.probeTimeout))
                        if outcome == nil {
                            try Task.checkCancellation()
                            try? await Task.sleep(for: .milliseconds(150))
                            outcome = try? await session.runWithLocation(timeout: Double(settings.probeTimeout))
                        }
                        try Task.checkCancellation()
                        return (endpoint, outcome.map { Int($0.latencyMS) } ?? -1, outcome?.location)
                    }
                }
                for try await (endpoint, delay, location) in group { try await measured(endpoint, delay, location) }
            }
        }
    }

    struct Handshake {
        let index: Int
        let elapsed: Int32
        let retried: Bool
    }

    static func handshake(index: Int, kind: WARPProtocol, configured: TimeInterval, deadline: TimeInterval,
                          probe: (TimeInterval) async throws -> Int32) async throws -> Handshake? {
        try Task.checkCancellation()
        let remaining = deadline - now
        guard remaining > 0 else { throw BudgetReached() }
        do {
            let latency = try await probe(min(remaining, configured))
            guard now < deadline else { throw BudgetReached() }
            return Handshake(index: index, elapsed: latency, retried: false)
        } catch {
            try Task.checkCancellation()
            guard now < deadline, !(error is BudgetReached) else { throw BudgetReached() }
            guard NodeQualityProbe.transient(error) else { return nil }
            guard remaining >= configured else { throw BudgetReached() }
            return nil
        }
    }

    static func verify(endpoint: WARPEndpoint, tier: UserSettings.Strength, configured: TimeInterval, deadline: TimeInterval,
                       clock: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
                       pause: (TimeInterval) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
                       probe: (Int, TimeInterval) async throws -> Int32) async throws -> ProbeResult? {
        let rounds = tier.minimumRounds
        let cap = min(min(configured, 5.0), Double(tier.budgetSeconds - 2) / Double(rounds + 1))
        var confirmAt: TimeInterval?
        var samples: [Int32] = []
        var successes = 0
        for round in 1...rounds {
            try Task.checkCancellation()
            if round == rounds, let confirmAt {
                guard confirmAt < deadline else { throw BudgetReached() }
                let wait = confirmAt - clock()
                if wait > 0 { try await pause(wait) }
            }
            let remaining = deadline - clock()
            guard remaining > 0 else { throw BudgetReached() }
            let value: Int32
            do { value = try await probe(round, min(cap, remaining)) }
            catch { try Task.checkCancellation(); value = -1 }
            try Task.checkCancellation()
            guard clock() < deadline, remaining >= cap || value > 0 else { throw BudgetReached() }
            samples.append(value)
            if value > 0 {
                successes += 1
                if round == 1 { confirmAt = clock() + confirmDelay }
            }
            let left = rounds - round
            if successes + left < 2 { return nil }
        }
        guard successes >= 2, (samples.last ?? -1) > 0 else { return nil }
        return ProbeResult(endpoint: endpoint, samples: samples, testedAt: Date(), qualityVersion: 4)
    }
}

final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) { self.value = value }

    func get() -> T {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }

    func withLock<R>(_ body: (inout T) -> R) -> R {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}
