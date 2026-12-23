import Foundation
import XCTest
@testable import DSVPN

final class OptimizationResumeTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_790_000_000)
    private var settings: UserSettings { var value = UserSettings().forProtocol(.wg); value.strength = .low; return value }
    private func account(_ kind: WARPProtocol = .wg) -> WARPAccount {
        var value = WARPAccount.make(kind: kind)
        value.id = "resume-test"; value.token = "mock"; value.ipv4 = "172.16.0.2"
        value.peerPublicKey = WARPConfiguration.peerKey; value.state = .registered
        return value
    }
    private func initial(_ account: WARPAccount, settings: UserSettings, at date: Date? = nil) -> OptimizationCheckpoint {
        let endpoints = settings.addressFamily == .ipv4 ? Array(WARPEndpoint.fixtures(for: account.kind).prefix(2))
            : [WARPEndpoint(host: "2606:4700:d0::1", port: 2408, kind: account.kind)]
        return OptimizationCheckpoint(account: account, settings: settings, candidates: endpoints, now: date ?? start)
    }
    private func directory() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString) }

    func testCompletedWavesAndVerifiedNodesSurviveRelaunch() async throws {
        let root = directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let files = OptimizationCheckpointStore(root: root)
        let identity = account()
        let state = initial(identity, settings: settings)
        let journal = OptimizationJournal(state, store: files)
        try await journal.advance(waveSize: 2, passed: state.candidates)
        var saved = try XCTUnwrap(files.load(.wg, family: .ipv4))
        XCTAssertEqual(saved.cursor, 2)
        XCTAssertEqual(saved.pending, state.candidates)
        XCTAssertTrue(saved.isValid(account: identity, settings: settings, now: start))
        let result = ProbeResult(endpoint: state.candidates[0], samples: [100, 120], testedAt: start, qualityVersion: 4)
        try await journal.finish(result)
        saved = try XCTUnwrap(files.load(.wg, family: .ipv4))
        XCTAssertEqual(saved.pending, [state.candidates[1]])
        XCTAssertEqual(saved.completed, [result])
        XCTAssertTrue(saved.isValid(account: identity, settings: settings, now: start))
    }

    func testCheckpointExpiryAlwaysUsesOriginalStartForEveryCacheDuration() throws {
        let root = directory(); defer { try? FileManager.default.removeItem(at: root) }
        let files = OptimizationCheckpointStore(root: root); let identity = account()
        for days in [1, 2, 7, 30] {
            var config = settings; config.cacheDays = days
            let state = initial(identity, settings: config)
            try files.save(state)
            let restored = try XCTUnwrap(files.load(.wg, family: .ipv4))
            try files.save(restored)
            XCTAssertEqual(try files.load(.wg, family: .ipv4)?.startedAt, start)
            XCTAssertTrue(restored.isValid(account: identity, settings: config, now: start.addingTimeInterval(config.cacheLifetime - 1)))
            XCTAssertFalse(restored.isValid(account: identity, settings: config, now: start.addingTimeInterval(config.cacheLifetime)))
            XCTAssertFalse(restored.isValid(account: identity, settings: config, now: start.addingTimeInterval(-1)))
        }
    }

    func testIdentityAndMeasurementChangesRejectOldProgressButThemeDoesNot() {
        let identity = account(); let state = initial(identity, settings: settings)
        XCTAssertFalse(state.isValid(account: account(), settings: settings, now: start))
        for field in 0..<5 {
            var changed = settings
            switch field {
            case 0: changed.mtu = 1400
            case 1: changed.addressFamily = .ipv6
            case 2: changed.strength = .high
            case 3: changed.probeTimeout = 8
            default: changed.tunnelProtocol = .awg
            }
            XCTAssertFalse(state.isValid(account: identity, settings: changed, now: start))
        }
        var theme = settings; theme.theme = .dark
        XCTAssertTrue(state.isValid(account: identity, settings: theme, now: start))
        var dnsChanged = settings; dnsChanged.customDNS = "8.8.8.8"
        XCTAssertTrue(state.isValid(account: identity, settings: dnsChanged, now: start))
    }

    func testMalformedOrCrossEndpointMeasurementsCannotBeResumed() throws {
        let identity = account(); var state = initial(identity, settings: settings)
        state.pending = [state.candidates[0]]
        XCTAssertFalse(state.isValid(account: identity, settings: settings, now: start))
        state.cursor = 1
        state.pending.append(state.candidates[0])
        XCTAssertFalse(state.isValid(account: identity, settings: settings, now: start))
        let root = directory(); defer { try? FileManager.default.removeItem(at: root) }
        let files = OptimizationCheckpointStore(root: root)
        try files.save(initial(identity, settings: settings))
        try Data("incomplete write".utf8).write(to: root.appendingPathComponent("wg-ipv4.json"))
        XCTAssertNil(try files.load(.wg, family: .ipv4))
    }

    func testProtocolAndAddressFamilyProgressAreIndependent() throws {
        let root = directory(); defer { try? FileManager.default.removeItem(at: root) }
        let files = OptimizationCheckpointStore(root: root); let identity = account()
        let v4 = initial(identity, settings: settings)
        var config6 = settings; config6.addressFamily = .ipv6
        let v6 = initial(identity, settings: config6)
        let awg = account(.awg); var awgSettings = settings; awgSettings.tunnelProtocol = .awg
        let other = initial(awg, settings: awgSettings)
        try files.save(v4); try files.save(v6); try files.save(other)
        XCTAssertEqual(try files.load(.wg, family: .ipv4)?.id, v4.id)
        XCTAssertEqual(try files.load(.wg, family: .ipv6)?.id, v6.id)
        XCTAssertEqual(try files.load(.awg, family: .ipv4)?.id, other.id)
        try files.remove(.wg, family: .ipv4)
        XCTAssertNil(try files.load(.wg, family: .ipv4))
        XCTAssertEqual(try files.load(.wg, family: .ipv6)?.id, v6.id)
    }

    func testRestoringConnectionsCannotMoveProgressBarBackwards() async throws {
        let root = directory(); defer { try? FileManager.default.removeItem(at: root) }
        var state = initial(account(), settings: settings)
        state.progress = .init(stage: .retesting, fraction: 0.92, title: "下载测速", detail: "已完成一轮")
        let files = OptimizationCheckpointStore(root: root)
        let journal = OptimizationJournal(state, store: files)
        await journal.publish(.progress(.init(stage: .retesting, fraction: 0.72, title: "恢复节点测速连接", detail: "重新预热",
            substep: 2, substepTotal: 4, substepLabel: "测速节点")), to: { _ in })
        let snapshot = await journal.snapshot()
        XCTAssertEqual(snapshot.progress.fraction, 0.92)
        XCTAssertEqual(snapshot.progress.title, "恢复节点测速连接")
        XCTAssertEqual(snapshot.progress.displayTitle, "9/12 恢复节点测速连接 · 2/4 测速节点")
        XCTAssertEqual(try files.load(.wg, family: .ipv4)?.progress, snapshot.progress)
    }

    func testPendingManualRefreshTakesPriorityOverOlderFreshCache() async throws {
        let root = directory(); defer { try? FileManager.default.removeItem(at: root) }
        let files = OptimizationCheckpointStore(root: root)
        let accounts = MemoryAccounts(); let caches = MemoryCaches(); let registration = MockRegistration(); let optimizer = MockOptimizer()
        let first = try await NodePreparation(accounts: accounts, caches: caches, registration: registration,
            optimizer: optimizer, now: { self.start }).prepare(kind: .wg) { _ in }
        let identity = try XCTUnwrap(accounts.load(.wg))
        let config = UserSettings()
        try files.save(initial(identity, settings: config, at: start.addingTimeInterval(1)))
        let second = try await NodePreparation(accounts: accounts, caches: caches, registration: registration, optimizer: optimizer,
            checkpoints: files, now: { self.start.addingTimeInterval(10) }).prepare(kind: .wg) { _ in }
        XCTAssertFalse(second.reusedCache)
        XCTAssertNotEqual(first.cache.createdAt, second.cache.createdAt)
        let calls = await optimizer.calls; XCTAssertEqual(calls, 2)
        XCTAssertNil(try files.load(.wg, family: .ipv4))
    }

    func testKillAfterFinalCacheSaveCannotExtendItsExpiryOnRelaunch() async throws {
        let root = directory(); defer { try? FileManager.default.removeItem(at: root) }
        let files = OptimizationCheckpointStore(root: root)
        let accounts = MemoryAccounts(); let caches = MemoryCaches(); let registration = MockRegistration(); let optimizer = MockOptimizer()
        let first = try await NodePreparation(accounts: accounts, caches: caches, registration: registration,
            optimizer: optimizer, now: { self.start }).prepare(kind: .wg) { _ in }
        let identity = try XCTUnwrap(accounts.load(.wg))
        try files.save(initial(identity, settings: UserSettings(), at: start.addingTimeInterval(-60)))
        let reopened = try await NodePreparation(accounts: accounts, caches: caches, registration: registration, optimizer: optimizer,
            checkpoints: files, now: { self.start.addingTimeInterval(300) }).prepare(kind: .wg) { _ in }
        XCTAssertTrue(reopened.reusedCache)
        XCTAssertEqual(reopened.cache.expiresAt, first.cache.expiresAt)
        let calls = await optimizer.calls; XCTAssertEqual(calls, 1)
        XCTAssertNil(try files.load(.wg, family: .ipv4))
    }
}
