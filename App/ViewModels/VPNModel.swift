import Foundation
import Network
import NetworkExtension
import Observation
import os
import UIKit

@Observable
@MainActor
final class VPNModel {
    static let shared = VPNModel()
    var status: NEVPNStatus = .invalid
    var selected = WARPEndpoint.placeholder(for: UserSettings())
    var settings = UserSettings()
    var splitRuleConfig: SplitRuleConfig = SplitRuleStore.shared.loadConfig()
    var updatingSplitRules = false
    var compilingSplitRules = false
    var splitRuleIssue: String?
    var publishedSplitRevision: String?
    @ObservationIgnored var splitPublishTask: Task<String?, Never>?
    @ObservationIgnored var splitRefreshTask: Task<SplitRuleRefreshResult, Never>?
    @ObservationIgnored var splitRefreshTaskToken = UUID()
    @ObservationIgnored var splitRefreshOnlyDue = true
    @ObservationIgnored var personalAccountHomeSyncTask: Task<Void, Never>?
    @ObservationIgnored var onDemandSaveToken = UUID()
    @ObservationIgnored var splitPublishID = UUID()
    static let pendingSplitKey = "split-index-needs-publication-v1"
    var needsInitialSplitRuleSync: Bool {
        settings.routing.mode == .split && splitRuleConfig.finalAction == .direct && splitRuleConfig.enabledRuleCount == 0
    }
    var splitStatusText: String {
        if compilingSplitRules || updatingSplitRules { return "正在同步规则…" }
        if splitRuleIssue != nil { return "分流更新未完成" }
        guard let revision = publishedSplitRevision else { return "规则尚未发布" }
        if active && settings.routing.mode == .split {
            return runtimeState?.routingRevision == revision ? "分流已生效" : "等待隧道确认"
        }
        return "分流索引已就绪"
    }
    @ObservationIgnored var routingSyncPending = false
    @ObservationIgnored var routingSyncTask: Task<Void, Never>?
    var progress = PreparationProgress.initial
    var completedOptimizationStage: PreparationProgress?
    var hideOptimizationStatus = false
    var connectionProgress: LocalizedText?
    var automaticSelection = true
    var switching = false
    var disconnectingForOptimization = false
    var measuring = false
    var testingNodeIDs = Set<String>()
    var verifiedRuntime: ActiveTunnelState?
    var isConnectionTaskActive = false
    @ObservationIgnored var connectionTask: Task<Void, Never>? {
        didSet { isConnectionTaskActive = (connectionTask != nil) }
    }
    @ObservationIgnored var stopTask: Task<Void, Never>?
    @ObservationIgnored var stopTaskToken = UUID()
    @ObservationIgnored var trafficPollTaskToken = UUID()
    @ObservationIgnored var switchingTaskToken = UUID()
    @ObservationIgnored var gladosWorkTaskToken = UUID()
    @ObservationIgnored var gladosMeasureToken = UUID()
    @ObservationIgnored var gladosImportToken = UUID()
    @ObservationIgnored var stoppingConnection = false
    @ObservationIgnored var lastLoggedVPNStatusLabel: String?
    var measurements: [String: NodeMeasurement] = [:]
    var connectionLocation: ConnectionLocation?
    var connectionLatency: Int?
    var connectedAt: Date?
    var trafficStats: TrafficStats = TrafficStatsStore.shared.load()
    var todayTrafficBytes: UInt64 = 0
    var totalTrafficBytes: UInt64 = 0

    var todayRxBytes: UInt64 = 0
    var todayTxBytes: UInt64 = 0

    init() {
        self.todayTrafficBytes = trafficStats.todayBytes
        self.totalTrafficBytes = trafficStats.totalBytes
        self.todayRxBytes = trafficStats.todayRxBytes
        self.todayTxBytes = trafficStats.todayTxBytes
    }

    var configuredTrafficSummary: TrafficSummary {
        trafficStats.summary(for: settings.trafficDisplayPeriod, billingDay: settings.trafficBillingDay)
    }
    var networkTypeLabel: String = "Wi-Fi"
    var nodeLocations: [String: ConnectionLocation] = [:]
    var switchingTargetID: String?
    var nodeSwitchError: String?
    var nodeRefreshNotice: LocalizedText?
    struct GLaDOSGroupSection: Identifiable, Equatable, Sendable {
        let group: AnyTLSNodeGroup
        let nodes: [AnyTLSNode]
        var id: String { group.id }
    }

    struct GLaDOSSubscriptionGroupSection: Identifiable, Equatable, Sendable {
        let scopeID: String
        let title: String
        let isManual: Bool
        let groups: [GLaDOSGroupSection]
        var id: String { scopeID }
        var totalNodeCount: Int { groups.reduce(0) { $0 + $1.nodes.count } }
    }

    var gladosSubscriptions: [GLaDOSSubscriptionBundle] = []
    var gladosActiveSubscriptionID: String?
    var gladosManualNodes: [AnyTLSNode] = []
    var gladosSlotAssignments: [UInt16: String] = [:]
    var gladosGroups: [GLaDOSGroupSection] = []
    var gladosSubscriptionSections: [GLaDOSSubscriptionGroupSection] = []
    var gladosSelectionMode: AnyTLSSelectionMode?
    var gladosRuleBindings: [String: AnyTLSRuleTarget] = [:]
    var gladosHiddenNodeIDs: Set<String> = []
    struct AnyTLSRefreshProgress: Equatable {
        enum Stage: Equatable {
            case idle
            case fetching
            case parsing
            case measuring
            case ready
            case failed
        }

        var stage: Stage = .idle
        var fraction: Double = 0
        var measuredCount: Int = 0
        var totalCount: Int = 0
        var bestLatencyMs: Int?
        var detail: LocalizedText = ""
        var isMeasureOnly: Bool = false

        var isActive: Bool {
            stage == .fetching || stage == .parsing || stage == .measuring
        }

        var isVisible: Bool {
            stage != .idle
        }
    }

    var gladosLatenciesMs: [String: Int] = [:]
    var gladosMeasuring = false
    var gladosImporting = false
    var gladosError: String?
    var gladosRefreshProgress = AnyTLSRefreshProgress()
    @ObservationIgnored var gladosWorkTask: Task<Void, Never>?

    var isAnyTLSBusy: Bool {
        gladosRefreshProgress.isActive || gladosImporting || gladosMeasuring
    }

    var isAnyTLSWorking: Bool {
        settings.protocolPreference == .glados && isAnyTLSBusy
    }
    @ObservationIgnored lazy var gladosStore: GLaDOSSubscriptionStore = GLaDOSSubscriptionStore()
    @ObservationIgnored let notificationService = NotificationCenterService()
    struct RefreshBenchmark {
        let endpoint: WARPEndpoint
        let latencyMS: Int
        let probeResult: ProbeResult?
        let measurement: NodeMeasurement?
    }
    @ObservationIgnored var pendingRefreshBenchmark: RefreshBenchmark?
    @ObservationIgnored private var trafficPollTask: Task<Void, Never>?
    @ObservationIgnored private var pathMonitor: NWPathMonitor?
    @ObservationIgnored private var hasReceivedInitialPathUpdate = false
    @ObservationIgnored var currentPhysicalInterface: String?
    var isPhysicalNetworkSatisfied = true
    @ObservationIgnored var connectionTaskToken = UUID()
    @ObservationIgnored var silentVerifyTask: Task<Void, Never>?
    @ObservationIgnored var silentVerifyTaskToken = UUID()
    @ObservationIgnored var resetIdentityTaskToken = UUID()
    @ObservationIgnored var personalAccountHomeSyncTaskToken = UUID()
    @ObservationIgnored var resetIdentityTask: Task<Void, Never>?
    @ObservationIgnored var completionDismissTask: Task<Void, Never>?
    var registrationCooldownSeconds: Int = 0
    @ObservationIgnored var registrationCooldownTask: Task<Void, Never>?

    /// Synchronous physical-network check against NWPathMonitor.currentPath to avoid Airplane Mode race windows.
    func isCurrentPhysicalPathSatisfiedNow() -> Bool {
        guard let monitor = pathMonitor else { return isPhysicalNetworkSatisfied }
        let path = monitor.currentPath
        let hasPhysical = path.availableInterfaces.contains {
            $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet
        }
        return path.status == .satisfied && hasPhysical
    }

    /// Synchronous check for expensive/cellular physical paths so UDP screening starts at a carrier-safe wave size.
    var isCurrentPhysicalPathExpensive: Bool {
        pathMonitor?.currentPath.isExpensive ?? false
    }
    @ObservationIgnored var lastRestoredVerifyFailureUptime: TimeInterval = 0
    var restoredVerifyFailCount = 0
    var isCheckingRestoredTunnelHealth = false
    @ObservationIgnored var rapidDisconnectTimestamps: [TimeInterval] = []
    var preparingApp = false
    @ObservationIgnored var lastPreparedUptime: TimeInterval = 0
    @ObservationIgnored var gladosReloadGeneration: UInt64 = 0
    @ObservationIgnored var splitRulesReloadGeneration: UInt64 = 0
    @ObservationIgnored var trafficStatsGeneration: UInt64 = 0
    var hasLoadedVPNStatus = false
    var authorizingVPN = false
    @ObservationIgnored var userInitiatedConnectPending = false
    @ObservationIgnored private let networkAccessPrimer = NetworkAccessPrimer()
    @ObservationIgnored let watchdog = TunnelWatchdog()
    @ObservationIgnored var autoProtocolAttempted: Set<WARPProtocol> = []
    @ObservationIgnored var measurementTask: Task<Void, Never>?
    @ObservationIgnored var measurementOrigin: CachedNodeChoice?
    var displaySelected: WARPEndpoint { measurementOrigin?.endpoint ?? selected }
    var displayAutomatic: Bool { measurementOrigin?.automatic ?? automaticSelection }
    var selectionUnavailable: Bool { switching || scanning || measuring || disconnectingForOptimization || active && !connected }
    var nodeSwitchingUnavailable: Bool { switching || measuring || disconnectingForOptimization || (active && !connected && !restoredVerificationDegraded) }
    var canChangeProtocol: Bool { !switching && !measuring && !disconnectingForOptimization && (!active || connected) }
    var canOptimize: Bool {
        initialized && !switching && !measuring && !disconnectingForOptimization && !isConnectionTaskActive && (!active || connected)
    }
    var canTestCachedNodes: Bool {
        guard !selectionUnavailable, !isRunningGLaDOS, settings.protocolPreference != .glados,
              let cache, let account = try? accounts.load(selected.kind) else { return false }
        if connected {
            return cache.canExport(for: account, family: addressFamily) && cache.results.contains { $0.endpoint == selected }
        }
        return cache.isValid(for: account, now: Date(), family: addressFamily, settings: cacheValidationSettings)
    }
    var runningSettings: UserSettings?
    var runtimeState: ActiveTunnelState?
    @ObservationIgnored var switchingTask: Task<Void, Never>?
    @ObservationIgnored var inFlightPreferencesSaveTask: Task<Void, Never>?
    @ObservationIgnored var inFlightPreferencesSaveToken = UUID()
    @ObservationIgnored var verificationID = UUID()
    var effectiveSettings: UserSettings { (active ? runningSettings ?? settings : settings).connectionSettings }
    var cacheValidationSettings: UserSettings { effectiveSettings.withCachePolicy(from: settings) }
    var addressFamily: IPAddressFamily { effectiveSettings.addressFamily }
    var selectionKey: String { "\(effectiveSettings.protocolKey):\(addressFamily.rawValue)" }
    var choiceKey: String { "node-choice.\(selectionKey)" }
    var results: [String: ProbeResult] = [:]
    var endpoints: [WARPEndpoint] = []
    var scanning = false
    var resumablePreparation = false
    var verifying = false
    var message: LocalizedText = "正在检查注册与节点缓存"
    var trace = ""
    var errorMessage: String?
    var cache: NodeCache?
    @ObservationIgnored var manager: NETunnelProviderManager?
    var personalAccount: WARPAccount? = KeychainAccountStore(slot: .personal).loadSafe(.awg)
    var savedPersonalAccounts: [WARPAccount] = PersonalAccountLibraryStore().loadAllSafe()
    var accounts: KeychainAccountStore { KeychainAccountStore.forSettings(effectiveSettings) }
    @ObservationIgnored let personalAccounts = KeychainAccountStore(slot: .personal)
    @ObservationIgnored let personalAccountLibrary = PersonalAccountLibraryStore()
    @ObservationIgnored let caches = NodeCacheStore()
    @ObservationIgnored let checkpoints = OptimizationCheckpointStore()
    @ObservationIgnored var preparationTask: Task<Void, Never>?
    @ObservationIgnored var secondaryProtocolTask: Task<Void, Never>?
    @ObservationIgnored var secondaryProtocolTaskToken = UUID()
    @ObservationIgnored var restartOptimizationAfterDisconnect = false
    @ObservationIgnored var generation = UUID()
    @ObservationIgnored var pendingAutoConnect: UUID?
    @ObservationIgnored var taskKind: WARPProtocol?
    @ObservationIgnored var taskFamily: IPAddressFamily?
    @ObservationIgnored var taskPreference: UserSettings.ProtocolPreference?
    var syncingPersonalAccount = false
    @ObservationIgnored private var observer: NSObjectProtocol?
    @ObservationIgnored var diagnosticsReportTask: Task<String, Never>?
    @ObservationIgnored var diagnosticsReportToken = UUID()
    @ObservationIgnored var settingsDebounceTask: Task<Void, Never>?
    @ObservationIgnored var routingSyncDebounceTask: Task<Void, Never>?
    @ObservationIgnored var routingSyncTaskToken = UUID()
    @ObservationIgnored var policyReloadTask: Task<Void, Never>?
    @ObservationIgnored var policyReloadTaskToken = UUID()
    @ObservationIgnored var onDemandSaveTask: Task<Void, Never>?
    @ObservationIgnored var restoredVerifyRetryTask: Task<Void, Never>?
    @ObservationIgnored var restoredVerifyRetryToken = UUID()
    @ObservationIgnored var splitLogsIPCFailureCount = 0
    @ObservationIgnored var splitLogsIPCRetryAfterUptime: TimeInterval = 0
    var splitLogsIPCUnavailable: Bool {
        splitLogsIPCFailureCount >= 3 && ProcessInfo.processInfo.systemUptime < splitLogsIPCRetryAfterUptime
    }
    @ObservationIgnored var userInitiatedDisconnect = false
    @ObservationIgnored var hotSwitchInFlight = false
    @ObservationIgnored var hotSwitchWaiters: [(id: UUID, continuation: CheckedContinuation<Bool, Never>)] = []
    @ObservationIgnored var appFailedEndpoints: [String: TimeInterval] = [:]
    @ObservationIgnored var managersLoadTimedOut = false
    @ObservationIgnored var runningIncludeAllNetworks = false
    var isIncludeAllNetworksActive: Bool {
        if active { return runningIncludeAllNetworks }
        return effectiveSettings.privacyMode == .strict
            && (effectiveSettings.routing.mode == .global || splitRuleConfig.finalAction != .direct)
    }
    @ObservationIgnored let offlineSettingsRoot: URL? = {
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--test-offline-ui") {
            return FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("OfflineUITestSettings", isDirectory: true)
        }
        #endif
        return nil
    }()
    @ObservationIgnored private var backgroundTask = UIBackgroundTaskIdentifier.invalid
    #if DEBUG
    @ObservationIgnored private var testBackgroundDeadline: Task<Void, Never>?
    #endif
    var initialized = false

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        pathMonitor?.cancel()
        trafficPollTask?.cancel()
        preparationTask?.cancel()
        secondaryProtocolTask?.cancel()
        settingsDebounceTask?.cancel()
        measurementTask?.cancel()
        switchingTask?.cancel()
        gladosWorkTask?.cancel()
        routingSyncDebounceTask?.cancel()
        onDemandSaveTask?.cancel()
        restoredVerifyRetryTask?.cancel()
        connectionTask?.cancel()
        silentVerifyTask?.cancel()
        stopTask?.cancel()
        diagnosticsReportTask?.cancel()
        routingSyncTask?.cancel()
        policyReloadTask?.cancel()
        splitPublishTask?.cancel()
        splitRefreshTask?.cancel()
        personalAccountHomeSyncTask?.cancel()
        resetIdentityTask?.cancel()
        completionDismissTask?.cancel()
        registrationCooldownTask?.cancel()
        #if DEBUG
        testBackgroundDeadline?.cancel()
        #endif
    }
    @ObservationIgnored var foreground = true
    @ObservationIgnored var taskFingerprint: String?
    @ObservationIgnored var taskCacheLifetime: TimeInterval?

    /// Syncs observable 429 rate-limit countdown from `WARPRegistration.rateLimitLock` and ticks once per second only while active.
    func syncRegistrationCooldown() {
        let remaining = WARPRegistration.remainingRateLimitSeconds()
        registrationCooldownSeconds = remaining
        guard remaining > 0 else {
            registrationCooldownTask?.cancel()
            registrationCooldownTask = nil
            return
        }
        guard registrationCooldownTask == nil else { return }
        registrationCooldownTask = Task { @MainActor [weak self] in
            defer { self?.registrationCooldownTask = nil }
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self, !Task.isCancelled else { break }
                let left = WARPRegistration.remainingRateLimitSeconds()
                self.registrationCooldownSeconds = left
                if left <= 0 { break }
            }
        }
    }

    var active: Bool { [.connected, .connecting, .reasserting, .disconnecting].contains(status) }
    var busy: Bool { active || switching || measuring || authorizingVPN || stoppingConnection }
    var systemConnected: Bool { status == .connected }
    var connected: Bool { systemConnected && verifiedRuntime != nil && verifiedRuntime == runtimeState }
    var restoredVerificationDegraded: Bool {
        systemConnected && !connected && restoredVerifyFailCount > 0 && !isConnectionTaskActive && !switching && !authorizingVPN
    }
    var displayedVPNStatus: NEVPNStatus {
        if authorizingVPN && !active { return .connecting }
        if systemConnected && !connected {
            if isCheckingRestoredTunnelHealth && !restoredVerificationDegraded { return .connected }
            return restoredVerificationDegraded ? .reasserting : .connecting
        }
        return status
    }
    var homeProgressTitle: String? {
        if let connectionProgress { return connectionProgress.localized(in: settings.language) }
        if displayedVPNStatus == .connecting || displayedVPNStatus == .reasserting || switching {
            return LocalizedText(statusLabel).localized(in: settings.language)
        }
        guard !active, !hideOptimizationStatus else { return nil }
        if let completedOptimizationStage {
            return completedOptimizationStage.localizedDisplayTitle(in: settings.language)
        }
        if scanning || resumablePreparation || progress.stage == .failed {
            return progress.localizedDisplayTitle(in: settings.language)
        }
        return nil
    }
    var showsPreparationDetail: Bool {
        scanning || disconnectingForOptimization || (!active && !hideOptimizationStatus && (resumablePreparation || progress.stage == .failed || completedOptimizationStage != nil))
    }
    var cacheIsFresh: Bool {
        guard let cache, let account = try? accounts.load(selected.kind) else { return false }
        return cache.isValid(for: account, now: Date(), family: addressFamily, settings: cacheValidationSettings)
    }
    var shortVersionLabel: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? AppIdentity.fallbackVersion
    }
    var versionLabel: String {
        "\(shortVersionLabel) (\(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? ""))"
    }
    var statusLabel: String {
        if switching { return "正在切换" }
        if !isPhysicalNetworkSatisfied && systemConnected { return "等待网络" }
        if systemConnected && !connected && !authorizingVPN && !restoredVerificationDegraded && !isCheckingRestoredTunnelHealth { return "正在验证" }
        switch displayedVPNStatus {
        case .connected: return isPhysicalNetworkSatisfied ? "已连接" : "等待网络"
        case .connecting: return "正在连接"
        case .disconnecting: return "正在断开"
        case .reasserting: return "正在恢复"
        default: return "未连接"
        }
    }

    func prepare(allowOptimization: Bool = true) async {
        Task { @MainActor [weak self] in
            await self?.refreshTrafficStatsAsync()
            await self?.reloadSplitRulesAsync()
        }
        if initialized {
            await reloadGLaDOSStateAsync()
        }
        startNetworkPathMonitor()
        guard !initialized, !preparingApp else { return }
        // Unit-test hosts must not register real devices or start the process-global core.
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
            || NSClassFromString("XCTestCase") != nil { return }
        if !allowOptimization || UIApplication.shared.applicationState == .background { foreground = false }
        preparingApp = true
        defer {
            hasLoadedVPNStatus = true
            preparingApp = false
            lastPreparedUptime = ProcessInfo.processInfo.systemUptime
            if foreground {
                verifyRestoredTunnel()
            }
        }
        if let offlineSettingsRoot {
            try? FileManager.default.createDirectory(at: offlineSettingsRoot, withIntermediateDirectories: true)
        }
        if offlineSettingsRoot == nil {
            Task.detached(priority: .utility) {
                Diagnostics.rotatePreservingTail("app", maxLines: 200)
                Diagnostics.rotatePreservingTail("shared", maxLines: 200)
            }
            if foreground { networkAccessPrimer.start() }
        }
        do {
            settings = try UserSettings.load(root: offlineSettingsRoot)
        } catch {
            Diagnostics.record("settings load failed, resetting to defaults: \(error.localizedDescription)", process: "app")
            if let dir = try? offlineSettingsRoot ?? WARPConfiguration.container() {
                let broken = dir.appendingPathComponent("settings.json")
                let backup = dir.appendingPathComponent("settings.json.corrupt")
                try? FileManager.default.removeItem(at: backup)
                try? FileManager.default.moveItem(at: broken, to: backup)
            }
            settings = UserSettings()
            try? settings.save(root: offlineSettingsRoot)
        }
        #if DEBUG
        let arguments = ProcessInfo.processInfo.arguments
        if let argument = arguments.first(where: { $0.hasPrefix("--protocol=") }),
           let kind = WARPProtocol(rawValue: String(argument.dropFirst("--protocol=".count))) { settings.tunnelProtocol = kind }
        if let argument = arguments.first(where: { $0.hasPrefix("--family=") }),
           let family = IPAddressFamily(rawValue: String(argument.dropFirst("--family=".count))) { settings.addressFamily = family }
        if arguments.contains("--default-settings") {
            let kind = settings.tunnelProtocol; let family = settings.addressFamily
            settings = UserSettings(); settings.tunnelProtocol = kind; settings.addressFamily = family
        }
        if let argument = arguments.first(where: { $0.hasPrefix("--settings-json=") }),
           let data = Data(base64Encoded: String(argument.dropFirst("--settings-json=".count))),
           let value = try? JSONDecoder().decode(UserSettings.self, from: data).validated() { settings = value }
        try? settings.save(root: offlineSettingsRoot)
        #endif
        initialized = true
        await reloadGLaDOSStateAsync()
        selected = WARPEndpoint.placeholder(for: settings)
        if offlineSettingsRoot != nil { initialized = false; return }
        do {
            let managers = try await Self.loadManagersWithTimeout(seconds: 3.0)
            managersLoadTimedOut = false
            manager = managers.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }
            for stale in managers where stale !== manager {
                guard stale.localizedDescription == AppIdentity.vpnDisplayDescription else { continue }
                let staleProvider = (stale.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier ?? "unknown"
                if stale.isOnDemandEnabled {
                    stale.isOnDemandEnabled = false
                    stale.onDemandRules = nil
                    try? await stale.saveToPreferences()
                }
                try? await stale.removeFromPreferences()
                Diagnostics.record("cleaned stale duplicate profile provider=\(staleProvider)", process: "app")
            }
            hasLoadedVPNStatus = true
            refreshStatus()
        } catch {
            managersLoadTimedOut = true
            // Discovering a saved VPN is optional before the user's first connection. System
            // preference authorization or neagent stall errors must not block UI startup.
            Diagnostics.record("VPN preferences not yet available: \(error.localizedDescription)", process: "app")
        }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] notification in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let conn = notification.object as? NEVPNConnection,
                   let current = self.manager?.connection,
                   conn !== current {
                    return
                }
                self.refreshStatus()
            }
        }
        if foreground, active, settings.protocolPreference != .glados, !isRunningGLaDOS, selected.kind != settings.tunnelProtocol {
            beginProtocolSwitch(to: settings.tunnelProtocol, previousSettings: settings.forProtocol(selected.kind), userInitiated: false)
        } else { startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization) }
        if foreground && settings.accountMode == .personal {
            Task { [weak self] in await self?.syncPersonalAccountStatusIfNeeded(force: false) }
        }
    }

    static func loadManagersWithTimeout(seconds: Double) async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { continuation in
            let finishedLock = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (Result<[NETunnelProviderManager], Error>) -> Void = { result in
                let shouldResume = finishedLock.withLock { finished -> Bool in
                    guard !finished else { return false }
                    finished = true
                    return true
                }
                if shouldResume {
                    continuation.resume(with: result)
                }
            }
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + seconds) {
                finish(.failure(WARPError.message("读取系统 VPN 配置超时，已跳过等待。")))
            }
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    finish(.failure(error))
                } else {
                    finish(.success(managers ?? []))
                }
            }
        }
    }

    func selectProtocolPreference(_ preference: UserSettings.ProtocolPreference) {
        guard canChangeProtocol, preference != settings.protocolPreference else { return }
        var value = settings
        value.protocolPreference = preference
        if preference == .glados {
            if value.selectedGLaDOSNodeID == nil {
                value.selectedGLaDOSNodeID = activeGLaDOSNode?.id
            }
        } else if let concrete = preference.concreteProtocol {
            value.tunnelProtocol = concrete
        } else {
            autoProtocolAttempted.removeAll()
            value.tunnelProtocol = bestCachedProtocol(family: value.addressFamily)
            if !active {
                automaticSelection = true
                AppGroupPreferences.shared.set("auto", forKey: nodeChoiceKey(value.tunnelProtocol, family: value.addressFamily))
            }
        }
        do { try applySettings(value) } catch { fail(error) }
    }

    func selectRoutingMode(_ mode: RoutingMode) {
        guard mode != settings.routing.mode else { return }
        var value = settings
        value.routing.mode = mode
        do { try applySettings(value) } catch { fail(error) }
    }


    func applySettings(_ value: UserSettings) throws {
        let value = try value.validated()
        let old = settings
        let isDNSOnlyChange: Bool = {
            var normalizedOld = old
            normalizedOld.customDNS = value.customDNS
            normalizedOld.customDNSEntries = value.customDNSEntries
            normalizedOld.selectedDNSID = value.selectedDNSID
            normalizedOld.doNotSetDNS = value.doNotSetDNS
            normalizedOld.customDirectDNS = value.customDirectDNS
            normalizedOld.directDNSPort53Escape = value.directDNSPort53Escape
            return normalizedOld == value
        }()
        let isUIPreferenceOnlyChange: Bool = {
            var normalizedOld = old
            normalizedOld.theme = value.theme
            normalizedOld.language = value.language
            normalizedOld.trafficStatsEnabled = value.trafficStatsEnabled
            normalizedOld.trafficDisplayPeriod = value.trafficDisplayPeriod
            normalizedOld.trafficBillingDay = value.trafficBillingDay
            normalizedOld.trafficSplitNetworkType = value.trafficSplitNetworkType
            normalizedOld.notificationSettings = value.notificationSettings
            return normalizedOld == value
        }()
        if isUIPreferenceOnlyChange {
            // Pure UI / display preferences never touch tunnel, routing, or optimization state.
        } else if isDNSOnlyChange {
            guard !disconnectingForOptimization else { throw WARPError.message("正在准备重置连接，请稍候。") }
        } else {
            guard !switching, !measuring, !disconnectingForOptimization else { throw WARPError.message("正在切换或测试，请稍候。") }
        }
        let protocolChanged = old.protocolKey != value.protocolKey
        let preferenceChanged = old.protocolPreference != value.protocolPreference
        let accountModeChanged = old.accountMode != value.accountMode
        let switchingGLaDOS = preferenceChanged && (old.protocolPreference == .glados || value.protocolPreference == .glados)
        guard !active || !accountModeChanged else { throw WARPError.message("请先断开 VPN 连接后再切换节点账号。") }
        guard !active || connected || (!protocolChanged && !switchingGLaDOS) else { throw WARPError.message("连接状态正在变化，请稍后切换协议。") }
        try value.save(root: offlineSettingsRoot)
        settings = value
        if old.routing != value.routing {
            scheduleRoutingSync()
        }
        if !value.autoConnectAfterOptimization { pendingAutoConnect = nil }
        if old.autoFailover != value.autoFailover { updateWatchdog() }
        if old.onDemandEnabled != value.onDemandEnabled, active, let manager {
            let prevTask = onDemandSaveTask
            prevTask?.cancel()
            let saveToken = UUID()
            onDemandSaveToken = saveToken
            let targetEnabled = value.onDemandEnabled
            onDemandSaveTask = Task { @MainActor [weak self] in
                defer {
                    if self?.onDemandSaveToken == saveToken {
                        self?.onDemandSaveTask = nil
                        self?.endBackgroundExecution()
                    }
                }
                guard let self, !Task.isCancelled, self.onDemandSaveToken == saveToken else { return }
                manager.isOnDemandEnabled = targetEnabled
                manager.onDemandRules = targetEnabled ? [NEOnDemandRuleConnect()] : nil
                let saved = await self.savePreferencesBounded(manager, timeoutMs: 4_000, label: "applySettings.onDemand")
                guard !Task.isCancelled, self.onDemandSaveToken == saveToken else { return }
                if !saved {
                    manager.isOnDemandEnabled = old.onDemandEnabled
                    manager.onDemandRules = old.onDemandEnabled ? [NEOnDemandRuleConnect()] : nil
                    var reverted = self.settings
                    reverted.onDemandEnabled = old.onDemandEnabled
                    self.settings = reverted
                    try? reverted.save(root: self.offlineSettingsRoot)
                    let text: LocalizedText = "断网自动重连同步失败，请稍后重试。"
                    self.errorMessage = text.localized(in: self.settings.language)
                }
            }
        }
        if active {
            if preferenceChanged && value.protocolPreference == .glados {
                if activeGLaDOSNode == nil {
                    reloadGLaDOSState()
                }
                if let gladosNode = activeGLaDOSNode {
                    beginGLaDOSSwitch(to: gladosNode)
                } else {
                    try? old.save(root: offlineSettingsRoot)
                    settings = old
                    errorMessage = "请先在「设置 -> AnyTLS 节点」导入订阅或添加节点。"
                }
                return
            } else if (old.protocolPreference == .glados || isRunningGLaDOS) && value.protocolPreference != .glados {
                beginWARPSwitchFromGLaDOS()
                return
            } else if connected, protocolChanged {
                beginProtocolSwitch(to: value.tunnelProtocol, previousSettings: old, preferBestNode: value.protocolPreference == .auto)
                return
            } else if preferenceChanged && value.protocolPreference == .auto {
                let sibling: WARPProtocol = (value.tunnelProtocol == .awg) ? .wg : .awg
                if connected, let cache, let best = preferredNode(in: cache),
                   (best != selected || !automaticSelection) {
                    beginNodeSwitch(to: best, automatic: true)
                    return
                }
                if !hasValidCache(for: sibling, family: addressFamily, settings: effectiveSettings) {
                    message = "另一协议暂无缓存，断开后将自动补测并择优"
                }
            } else if old.privacyMode != value.privacyMode {
                if systemConnected, !stoppingConnection, !userInitiatedDisconnect {
                    let desiredLockdown = value.privacyMode == .strict
                        && (value.routing.mode == .global || splitRuleConfig.finalAction != .direct)
                    let lockdownChanged = desiredLockdown != runningIncludeAllNetworks
                    let doneMsg: LocalizedText
                    let pendingMsg: LocalizedText
                    if lockdownChanged && desiredLockdown {
                        doneMsg = "已开启强力隐私保护，断线锁网将在重新连接后完全生效"
                        pendingMsg = "已开启强力隐私保护，断线锁网将在重新连接后完全生效"
                    } else if lockdownChanged && !desiredLockdown {
                        doneMsg = "隐私保护已同步，关闭断线锁网需重新连接后完全生效"
                        pendingMsg = "隐私保护已保存，关闭断线锁网需重新连接后完全生效"
                    } else {
                        doneMsg = "隐私保护设置已同步到运行中的隧道"
                        pendingMsg = "隐私保护设置已保存并正在隧道内同步"
                    }
                    message = pendingMsg
                    syncLiveTunnelPolicy(.reloadRules, successMessage: doneMsg)
                } else {
                    message = "隐私保护设置已保存，将在当前隧道连接就绪后生效"
                }
            } else if isDNSOnlyChange || old.customDNS != value.customDNS || old.selectedDNSID != value.selectedDNSID || old.doNotSetDNS != value.doNotSetDNS || old.customDNSEntries != value.customDNSEntries || old.customDirectDNS != value.customDirectDNS || old.directDNSPort53Escape != value.directDNSPort53Escape {
                if systemConnected, !stoppingConnection, !userInitiatedDisconnect {
                    message = "解析服务器已保存并正在隧道内同步"
                    syncLiveTunnelPolicy(.reloadRules, successMessage: "解析服务器已在隧道内同步生效")
                } else {
                    message = "解析服务器已保存，将在当前隧道连接就绪后生效"
                }
            } else if old.anytlsQUICPolicy != value.anytlsQUICPolicy {
                if systemConnected, !stoppingConnection, !userInitiatedDisconnect {
                    message = "AnyTLS UDP/QUIC 策略已保存并正在隧道内同步"
                    syncLiveTunnelPolicy(.updateQUICPolicy(value.anytlsQUICPolicy), successMessage: "AnyTLS UDP/QUIC 策略已在隧道内热生效")
                } else {
                    message = "AnyTLS UDP/QUIC 策略已保存，将在当前隧道连接就绪后生效"
                }
            } else if old.measurementFingerprint != value.measurementFingerprint || old.cacheLifetime != value.cacheLifetime {
                message = "设置已保存，网络与优选设置将在断开后应用"
            }
            return
        }
        let changed = protocolChanged || accountModeChanged || old.measurementFingerprint != value.measurementFingerprint
        if changed {
            if scanning || preparationTask != nil {
                preparationTask?.cancel()
                secondaryProtocolTask?.cancel()
                generation = UUID()
                scanning = false
                resumablePreparation = false
            }
            clearOptimizationCompletionBanner()
            selected = WARPEndpoint.placeholder(for: value)
            cache = nil; endpoints = []; results = [:]; trace = ""; errorMessage = nil
        }
        if value.protocolPreference != .glados,
           (changed || old.cacheLifetime != value.cacheLifetime || (preferenceChanged && value.protocolPreference == .auto)) {
            settingsDebounceTask?.cancel()
            if value.accountMode == .personal && personalAccount?.isRegistered != true {
                message = "请先在「节点账号」绑定专属账号后再开始优选"
            } else {
                let cacheInvalidated = old.cacheLifetime != value.cacheLifetime && !hasValidCache(for: value.tunnelProtocol, family: addressFamily, settings: effectiveSettings)
                let allowOpt = foreground && (settings.autoConnectAfterOptimization || changed || cacheInvalidated)
                settingsDebounceTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(for: .milliseconds(350))
                    guard let self, !Task.isCancelled, !self.active else { return }
                    self.startPreparation(allowOptimization: allowOpt)
                }
            }
        }
    }

    private func syncLiveTunnelPolicy(_ command: TunnelControlCommand, successMessage: LocalizedText) {
        policyReloadTask?.cancel()
        let token = UUID()
        policyReloadTaskToken = token
        policyReloadTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.policyReloadTaskToken == token {
                    self.policyReloadTask = nil
                    self.endBackgroundExecution()
                }
            }
            do {
                let env = try TunnelControlChannel.shared.send(command)
                let ack = await TunnelControlChannel.shared.waitForAck(seq: env.seq, timeout: 10.5)
                guard !Task.isCancelled, self.policyReloadTaskToken == token, self.systemConnected, !self.stoppingConnection, !self.userInitiatedDisconnect else { return }
                guard let ack, ack.success else {
                    let detail = ack?.error ?? "隧道策略同步超时或被拒绝"
                    Diagnostics.record("live policy sync failed: \(detail)", process: "app")
                    self.fail(WARPError.message(LocalizedText(detail)))
                    return
                }
                if let live = try? ActiveTunnelStore().load() {
                    self.acceptRuntime(live, preservingVerification: true)
                }
                self.message = successMessage
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled, self.policyReloadTaskToken == token, self.systemConnected, !self.stoppingConnection, !self.userInitiatedDisconnect else { return }
                Diagnostics.record("live policy sync error: \(error.localizedDescription)", process: "app")
                self.fail(error)
            }
        }
    }

    func enteredForeground() {
        endBackgroundExecution(force: true)
        var shouldCheckConnectedDiskState = false
        if let manager {
            if manager.connection.status != status {
                refreshStatus()
            } else if manager.connection.status == .connected {
                shouldCheckConnectedDiskState = true
            }
        }
        foreground = true
        startNetworkPathMonitor()
        if !initialized {
            Task { await prepare() }
            return
        }
        let recentlyPrepared = (ProcessInfo.processInfo.systemUptime - lastPreparedUptime) < 2.0
        let checkDiskState = shouldCheckConnectedDiskState
        Task { @MainActor [weak self] in
            guard let self else { return }
            if checkDiskState {
                let diskState = await Task.detached(priority: .userInitiated) {
                    try? ActiveTunnelStore().load()
                }.value
                if self.manager?.connection.status == .connected,
                   let diskState,
                   self.runtimeState == nil || diskState.sessionID != self.runtimeState?.sessionID || diskState.revision > (self.runtimeState?.revision ?? 0) {
                    self.refreshStatus()
                }
            }
            await self.refreshTrafficStatsAsync()
            await self.reloadSplitRulesAsync()
            if !recentlyPrepared {
                await self.reloadGLaDOSStateAsync()
            }
        }
        if manager == nil && managersLoadTimedOut && offlineSettingsRoot == nil {
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let managers = try? await Self.loadManagersWithTimeout(seconds: 3.0) {
                    self.managersLoadTimedOut = false
                    self.manager = managers.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }
                    self.refreshStatus()
                }
            }
        }
        if offlineSettingsRoot == nil && isPhysicalNetworkSatisfied && hasReceivedInitialPathUpdate {
            networkAccessPrimer.start()
        }
        if pendingAutoConnect == generation { Task { await connectAfterOptimizationIfReady() } }
        else { startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization) }
        if hasReceivedInitialPathUpdate {
            verifyRestoredTunnel()
        }
        resumeRoutingSync()
        updateWatchdog()
        updateTrafficPolling()
    }
    func enteredBackground() {
        foreground = false
        watchdog.stop()
        stopTrafficPolling()
        stopNetworkPathMonitor()
        isCheckingRestoredTunnelHealth = false
        cancelSilentRestoredVerification()
        restoredVerifyRetryToken = UUID()
        restoredVerifyRetryTask?.cancel()
        restoredVerifyRetryTask = nil
        secondaryProtocolTaskToken = UUID()
        secondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
        guard scanning || measuring || connectionTask != nil || stopTask != nil || switching || isAnyTLSBusy
                || compilingSplitRules || splitPublishTask != nil || routingSyncDebounceTask != nil || routingSyncTask != nil
                || policyReloadTask != nil || onDemandSaveTask != nil,
              backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Continue node preparation") { [weak self] in
            MainActor.assumeIsolated { self?.backgroundTimeExpired() }
        }
        if backgroundTask == .invalid { backgroundTimeExpired() }
        else { Diagnostics.record("preparation continues in background; measurements checkpointed after each round", process: "app") }
        #if DEBUG
        // UI tests exercise the same expiry path without assuming an iOS-specific time budget.
        if let argument = ProcessInfo.processInfo.arguments.first(where: { $0.hasPrefix("--test-background-expiry=") }),
           let seconds = Int(argument.dropFirst("--test-background-expiry=".count)), (1...60).contains(seconds), backgroundTask != .invalid {
            testBackgroundDeadline = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(seconds)) } catch { return }
                self?.backgroundTimeExpired()
            }
        }
        #endif
    }
    func endBackgroundExecution(force: Bool = false) {
        guard force || (!scanning && !measuring && connectionTask == nil && stopTask == nil && !switching && !isAnyTLSBusy
                && !compilingSplitRules && splitPublishTask == nil && routingSyncDebounceTask == nil && routingSyncTask == nil
                && policyReloadTask == nil && onDemandSaveTask == nil) else { return }
        #if DEBUG
        testBackgroundDeadline?.cancel(); testBackgroundDeadline = nil
        #endif
        if backgroundTask != .invalid { UIApplication.shared.endBackgroundTask(backgroundTask); backgroundTask = .invalid }
    }
    func backgroundTimeExpired() {
        guard !foreground else { return }
        preparationTask?.cancel()
        measurementTask?.cancel()
        connectionTask?.cancel()
        isCheckingRestoredTunnelHealth = false
        cancelSilentRestoredVerification()
        switchingTaskToken = UUID()
        switchingTask?.cancel()
        switchingTask = nil
        switching = false
        switchingTargetID = nil
        secondaryProtocolTaskToken = UUID()
        secondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
        cancelAnyTLSWork()
        if routingSyncTask != nil || routingSyncDebounceTask != nil {
            routingSyncPending = true
        }
        routingSyncDebounceTask?.cancel()
        routingSyncDebounceTask = nil
        routingSyncTaskToken = UUID()
        routingSyncTask?.cancel()
        routingSyncTask = nil
        policyReloadTaskToken = UUID()
        policyReloadTask?.cancel()
        policyReloadTask = nil
        onDemandSaveToken = UUID()
        onDemandSaveTask?.cancel()
        onDemandSaveTask = nil
        stopTaskToken = UUID()
        stopTask?.cancel()
        stopTask = nil
        splitPublishTask?.cancel()
        splitPublishTask = nil
        endBackgroundExecution(force: true)
        if scanning {
            message = "系统后台执行时间已用完，进度已保存；回来后继续优选"
            progress = progress.stopped(failed: false, detail: message)
            Diagnostics.record("background time expired; preparation paused with durable checkpoint", process: "app")
        }
    }
    static func formatTraffic(_ bytes: UInt64) -> String {
        if bytes == 0 { return "0 MB" }
        let value = Double(bytes)
        let kb = 1_024.0
        let mb = 1_048_576.0
        let gb = 1_073_741_824.0
        let tb = 1_099_511_627_776.0
        if value >= tb { return String(format: "%.2f TB", value / tb) }
        if value >= gb { return String(format: "%.2f GB", value / gb) }
        if value >= mb { return String(format: "%.1f MB", value / mb) }
        return String(format: "%.0f KB", max(1, value / kb))
    }

    static func formatCompactTraffic(_ bytes: UInt64) -> String {
        if bytes == 0 { return "0M" }
        let value = Double(bytes)
        let kb = 1_024.0
        let mb = 1_048_576.0
        let gb = 1_073_741_824.0
        let tb = 1_099_511_627_776.0
        if value >= tb { return String(format: "%.1fT", value / tb) }
        if value >= gb { return String(format: "%.1fG", value / gb) }
        if value >= mb { return String(format: "%.1fM", value / mb) }
        return String(format: "%.0fK", max(1, value / kb))
    }

    private func applyTrafficStats(_ stats: TrafficStats) {
        guard trafficStats != stats
            || todayTrafficBytes != stats.todayBytes
            || todayRxBytes != stats.todayRxBytes
            || todayTxBytes != stats.todayTxBytes
            || totalTrafficBytes != stats.totalBytes else { return }
        trafficStats = stats
        todayTrafficBytes = stats.todayBytes
        todayRxBytes = stats.todayRxBytes
        todayTxBytes = stats.todayTxBytes
        totalTrafficBytes = stats.totalBytes
    }

    func refreshTrafficStatsAsync() async {
        let gen = trafficStatsGeneration
        let loaded = await Task.detached(priority: .utility) { TrafficStatsStore.shared.load() }.value
        guard trafficStatsGeneration == gen else { return }
        applyTrafficStats(loaded)
    }

    func clearTodayTraffic() {
        trafficStatsGeneration &+= 1
        applyTrafficStats(TrafficStatsStore.shared.clearToday())
    }

    func clearCurrentMonthTraffic() {
        trafficStatsGeneration &+= 1
        applyTrafficStats(TrafficStatsStore.shared.clearCurrentMonth(billingDay: settings.trafficBillingDay))
    }

    func clearAllTraffic() {
        trafficStatsGeneration &+= 1
        applyTrafficStats(TrafficStatsStore.shared.clearAll())
    }

    func reloadPersistedTraffic() {
        trafficStatsGeneration &+= 1
        applyTrafficStats(TrafficStatsStore.shared.load())
    }

    func startNetworkPathMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self, weak monitor] path in
            let label: String
            if path.status != .satisfied {
                label = "无网络"
            } else if path.usesInterfaceType(.wifi) {
                label = "Wi-Fi"
            } else if path.usesInterfaceType(.cellular) {
                label = "蜂窝"
            } else if path.usesInterfaceType(.wiredEthernet) {
                label = "有线"
            } else {
                label = "在线"
            }
            let activeType: NWInterface.InterfaceType?
            if path.usesInterfaceType(.wifi) {
                activeType = .wifi
            } else if path.usesInterfaceType(.cellular) {
                activeType = .cellular
            } else if path.usesInterfaceType(.wiredEthernet) {
                activeType = .wiredEthernet
            } else {
                activeType = nil
            }
            let physIface: String?
            if let activeType {
                physIface = path.availableInterfaces.first(where: { $0.type == activeType })?.name
            } else {
                physIface = path.availableInterfaces.first(where: { $0.type == .wifi })?.name
                    ?? path.availableInterfaces.first(where: { $0.type == .cellular })?.name
                    ?? path.availableInterfaces.first(where: { $0.type == .wiredEthernet })?.name
            }
            let interfaceKey: String
            if path.status == .satisfied {
                let typeTag: String
                switch activeType {
                case .wifi: typeTag = "wifi"
                case .cellular: typeTag = "cell"
                case .wiredEthernet: typeTag = "wired"
                default: typeTag = "other"
                }
                interfaceKey = physIface.map { "\(typeTag):\($0)" } ?? typeTag
            } else {
                interfaceKey = ""
            }
            let hasPhysicalInterface = path.availableInterfaces.contains {
                $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet
            }
            let satisfied = path.status == .satisfied && hasPhysicalInterface
            Task { @MainActor [weak self, weak monitor] in
                guard let self, let monitor, self.pathMonitor === monitor else { return }
                let isFirstUpdate = !self.hasReceivedInitialPathUpdate
                self.hasReceivedInitialPathUpdate = true
                let wasSatisfied = self.isPhysicalNetworkSatisfied
                self.isPhysicalNetworkSatisfied = satisfied
                self.networkTypeLabel = label
                if let physIface { self.currentPhysicalInterface = physIface }
                if !interfaceKey.isEmpty { self.watchdog.handlePathUpdate(interfaceKey: interfaceKey) }
                if satisfied && self.foreground && self.offlineSettingsRoot == nil {
                    self.networkAccessPrimer.start()
                }
                if !satisfied {
                    self.restoredVerifyRetryTask?.cancel()
                    self.restoredVerifyRetryTask = nil
                } else if self.systemConnected && !self.connected && !self.stoppingConnection && !self.userInitiatedDisconnect {
                    if isFirstUpdate && wasSatisfied {
                        // Normal foreground resume with live physical network already satisfied.
                        self.verifyRestoredTunnel()
                    } else if !wasSatisfied {
                        // Wait 2.0s after Airplane Mode OFF / offline recovery so PacketTunnel finishes
                        // its 1500ms debounce, network settings refresh, and UDP/AnyTLS rebind before probing.
                        self.restoredVerifyFailCount = 0
                        self.lastRestoredVerifyFailureUptime = 0
                        self.restoredVerifyRetryTask?.cancel()
                        let retryToken = UUID()
                        self.restoredVerifyRetryToken = retryToken
                        self.restoredVerifyRetryTask = Task { @MainActor [weak self] in
                            defer {
                                if let self, self.restoredVerifyRetryToken == retryToken {
                                    self.restoredVerifyRetryTask = nil
                                }
                            }
                            try? await Task.sleep(for: .seconds(2.0))
                            guard let self, !Task.isCancelled, self.foreground, self.isPhysicalNetworkSatisfied, self.restoredVerifyRetryToken == retryToken else { return }
                            self.verifyRestoredTunnel()
                        }
                    }
                }
            }
        }
        monitor.start(queue: DispatchQueue(label: AppIdentity.effectiveBundleID + ".ui.pathmonitor", qos: .utility))
        pathMonitor = monitor
    }

    func stopNetworkPathMonitor() {
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        hasReceivedInitialPathUpdate = false
    }

    func updateTrafficPolling() {
        reloadPersistedTraffic()
        guard foreground, connected, let session = manager?.connection as? NETunnelProviderSession else {
            stopTrafficPolling()
            return
        }
        guard trafficPollTask == nil else { return }
        let pollToken = UUID()
        trafficPollTaskToken = pollToken
        trafficPollTask = Task { [weak self] in
            defer {
                if self?.trafficPollTaskToken == pollToken {
                    self?.trafficPollTask = nil
                }
            }
            while !Task.isCancelled {
                guard let self, self.foreground, self.connected else { break }
                let pollGen = self.trafficStatsGeneration
                if let data = try? await ProviderMessageClient.send(
                    Data("traffic".utf8),
                    timeout: 1.2,
                    using: { payload, reply in try session.sendProviderMessage(payload, responseHandler: reply) }
                ),
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let todayNum = obj["today"] as? NSNumber,
                   let totalNum = obj["total"] as? NSNumber {
                    guard !Task.isCancelled, self.foreground, self.connected else { break }
                    if self.trafficStatsGeneration == pollGen {
                        self.todayTrafficBytes = todayNum.uint64Value
                        self.totalTrafficBytes = totalNum.uint64Value
                        if let todayRxNum = obj["todayRx"] as? NSNumber {
                            self.todayRxBytes = todayRxNum.uint64Value
                        }
                        if let todayTxNum = obj["todayTx"] as? NSNumber {
                            self.todayTxBytes = todayTxNum.uint64Value
                        }
                    }
                } else {
                    let (loaded, tel) = await Task.detached(priority: .utility) {
                        (TrafficStatsStore.shared.load(), TunnelTelemetryStore.shared.load())
                    }.value
                    guard !Task.isCancelled, self.foreground, self.connected else { break }
                    if self.trafficStatsGeneration == pollGen {
                        self.applyTrafficStats(loaded)
                        if let tel, tel.isFresh,
                           (tel.sessionID == nil || tel.sessionID == self.runtimeState?.sessionID) {
                            if Calendar.current.isDateInToday(tel.updatedAt),
                               let telToday = tel.todayTrafficBytes,
                               telToday >= self.todayTrafficBytes {
                                self.todayTrafficBytes = telToday
                                if let telRx = tel.todayRxBytes { self.todayRxBytes = telRx }
                                if let telTx = tel.todayTxBytes { self.todayTxBytes = telTx }
                            }
                            if let telTotal = tel.totalTrafficBytes, telTotal >= self.totalTrafficBytes {
                                self.totalTrafficBytes = telTotal
                            }
                        }
                    }
                }
                do { try await Task.sleep(for: .seconds(2)) } catch { break }
            }
        }
    }

    func stopTrafficPolling() {
        trafficPollTaskToken = UUID()
        trafficPollTask?.cancel()
        trafficPollTask = nil
        reloadPersistedTraffic()
    }

}
