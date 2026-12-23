import SwiftUI
import UIKit

struct ContentView: View {
    var model: VPNModel
    @Environment(\.colorScheme) var colorScheme
    @Namespace var routingSwitchNamespace
    @Namespace var protocolSwitchNamespace
    @State var path: [Destination] = []
    @State var showingNodePicker = false
    enum HomeAlert {
        case resetIdentity
        case reselectNodes
        case refreshPersonalAccount
        case refreshAnyTLSSubscription
        case privacyHelp
        case error(String)
    }

    @State var activeHomeAlert: HomeAlert?
    @State private var copiedIP = false
    @State private var copyResetTask: Task<Void, Never>?
    @State private var deferredAlertTask: Task<Void, Never>?
    enum Destination: Hashable { case settings, anytlsManage }
    private var showSettings: Bool { !path.isEmpty }

    private var homeAlertTitle: String {
        switch activeHomeAlert {
        case .resetIdentity: return t("重置设备身份？")
        case .reselectNodes: return t("重新优选节点？")
        case .refreshPersonalAccount: return t("同步并刷新个人账号？")
        case .refreshAnyTLSSubscription:
            return t(model.anytlsReadiness.canRefreshRemote ? "重新获取订阅节点？" : "重新测速优选节点？")
        case .privacyHelp: return t("隐私保护说明")
        case .error: return t("连接提示")
        case nil: return ""
        }
    }

    private var homeAlertMessage: String {
        switch activeHomeAlert {
        case .resetIdentity:
            return t("将清除当前 WARP 注册身份与节点缓存，重新注册后即可获取全新身份。")
        case .reselectNodes:
            if model.active {
                return t("将短暂断开当前连接，保留设备身份并重新测速优选可用线路，完成后自动重连。")
            }
            return t("将重新测速优选当前协议的可用线路（保留设备身份），完成后自动连接。")
        case .refreshPersonalAccount:
            if model.personalAccount?.origin == .imported {
                return t("当前为手动导入的个人凭证，将跳过远端同步并重新测速优选可用线路。")
            }
            return t("将向 Cloudflare 同步当前个人账号的最新配置与下发端点，并重新测速优选可用线路（不会注销账号）。")
        case .refreshAnyTLSSubscription:
            if !model.anytlsReadiness.canRefreshRemote {
                return t("当前为本地或手动添加的 AnyTLS 节点，将直接并发测速并优选最快线路。")
            }
            let subName = t(LocalizedText(model.activeGLaDOSSubscriptionTitle))
            if model.active {
                return t("将重新拉取「\(subName)」订阅的最新节点，并自动并发测速优选最快线路。更新期间将短暂断开当前连接，完成后自动重连。")
            }
            return t("将重新拉取「\(subName)」订阅的最新节点，并自动并发测速优选最快线路。")
        case .privacyHelp:
            return t("• 关闭：仅使用普通网址解析，适合公司或校园内网排查故障时临时使用。\n\n• 标准（推荐）：代理流量全程加密解析；分流直连允许走本地 DNS 与原生 IPv6 以兼顾国内网速与局域网设备。\n\n• 强力：禁用直连 DNS 与未匹配 IPv6 旁路，全程经隧道防泄漏；全局模式或非直连兜底时同步开启系统级断线锁网，可能影响隔空投送、投屏或局域网设备访问。")
        case .error(let msg):
            return t(LocalizedText(msg))
        case nil:
            return ""
        }
    }
    var isDark: Bool { colorScheme == .dark }

    func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack(path: $path) {
            home.navigationDestination(for: Destination.self) { dest in
                switch dest {
                case .settings:
                    SettingsView(model: model)
                case .anytlsManage:
                    AnyTLSSubscriptionsManageView(model: model)
                }
            }
        }
    }

    private var home: some View {
        ZStack {
            Color(.systemGroupedBackground)
                .ignoresSafeArea()

            // Subtle ambient top aura
            RadialGradient(
                colors: model.connected
                    ? [
                        DSTheme.emerald.opacity(isDark ? 0.20 : 0.10),
                        DSTheme.cyan.opacity(isDark ? 0.08 : 0.04),
                        .clear
                    ]
                    : [
                        DSTheme.sapphire.opacity(isDark ? 0.14 : 0.07),
                        .clear
                    ],
                center: UnitPoint(x: 0.35, y: 0.18),
                startRadius: 20,
                endRadius: 340
            )
            .ignoresSafeArea()
            .allowsHitTesting(false)

            ScrollView {
                VStack(spacing: 12) {
                    // Card 1: Unified Bento Hero Core Card (Power Ring + Exit Info + Progress + 3-Col Telemetry)
                    heroCoreCard

                    if model.needsInitialSplitRuleSync {
                        HStack(spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(t(model.updatingSplitRules ? "正在同步分流规则…" : "分流规则尚未下载，外网暂将直连"))
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.primary)
                            Spacer(minLength: 8)
                            if !model.updatingSplitRules {
                                Button(t("立即同步")) {
                                    Task { _ = await model.refreshAllSplitRules(onlyDue: false) }
                                }
                                .font(.caption.weight(.semibold))
                                .buttonStyle(.borderedProminent)
                                .controlSize(.mini)
                                .tint(DSTheme.sapphire)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .fill(Color.orange.opacity(colorScheme == .dark ? 0.18 : 0.12))
                        )
                    }

                    // Card 2: Full-Width Current Node Card
                    currentNodeCard

                    // Card 3: Full-Width Unified Protocol Segmented Track Card
                    protocolBentoCard

                    // Card 4: 2-Column Equal-Height Bento Cards (Routing Mode + Auto Failover)
                    HStack(spacing: 12) {
                        routingModeBentoCard
                        autoFailoverBentoCard
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    // Card 5: 2-Column Equal-Height Bento Cards (Network Status + Node Cache)
                    HStack(spacing: 12) {
                        trafficStatsBentoCard
                        nodeCacheBentoCard
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 24)
            }
            .scrollBounceBehavior(.basedOnSize)
            .scrollIndicators(.hidden)
        }
        .animation(.easeInOut(duration: 0.28), value: model.connected)
        .animation(.easeInOut(duration: 0.25), value: model.showsPreparationDetail)
        .animation(.easeInOut(duration: 0.25), value: model.gladosRefreshProgress.stage)
        .id(model.settings.language)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarLeading) {
                HStack(spacing: 8) {
                    HStack(spacing: 0) {
                        Text("DS")
                            .font(.system(size: 21, weight: .bold, design: .rounded))
                            .foregroundStyle(.primary)
                        Text("VPN")
                            .font(.system(size: 21, weight: .bold, design: .rounded))
                            .foregroundStyle(model.connected ? DSTheme.emerald : DSTheme.sapphire)
                    }
                    .fixedSize()

                    headerStatusPill
                }
                .fixedSize()
            }
            .sharedBackgroundVisibility(.hidden)

            ToolbarItemGroup(placement: .navigationBarTrailing) {
                if model.settings.protocolPreference == .glados {
                    let canRefreshAnyTLS = model.anytlsReadiness.canTriggerHomeRefresh
                    let isAnyTLSRefreshDisabled = !canRefreshAnyTLS || model.isAnyTLSWorking || model.switching || model.authorizingVPN
                    Button {
                        guard canRefreshAnyTLS else { return }
                        DSHaptics.tap()
                        activeHomeAlert = .refreshAnyTLSSubscription
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(
                                model.isAnyTLSWorking
                                    ? DSTheme.sapphire
                                    : (canRefreshAnyTLS ? Color.primary : Color(.tertiaryLabel))
                            )
                            .symbolEffect(.rotate, isActive: model.isAnyTLSWorking)
                    }
                    .tint(model.isAnyTLSWorking ? DSTheme.sapphire : (canRefreshAnyTLS ? Color.primary : Color(.tertiaryLabel)))
                    .disabled(isAnyTLSRefreshDisabled)
                    .accessibilityLabel(t(model.anytlsReadiness.canRefreshRemote ? "重新获取订阅节点" : "重新测速优选"))
                    .accessibilityIdentifier("refreshAnyTLSButton")
                } else if model.settings.accountMode == .personal {
                    let isSyncSpinning = model.syncingPersonalAccount || model.scanning
                    let isSyncDisabled = isSyncSpinning || model.preparingApp || model.authorizingVPN || model.switching || model.measuring || model.disconnectingForOptimization
                    Button {
                        DSHaptics.tap()
                        activeHomeAlert = .refreshPersonalAccount
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(isSyncSpinning ? DSTheme.sapphire : .primary)
                            .symbolEffect(.rotate, isActive: isSyncSpinning)
                    }
                    .tint(isSyncSpinning ? DSTheme.sapphire : .primary)
                    .disabled(isSyncDisabled)
                    .accessibilityLabel(t("同步并刷新个人账号"))
                    .accessibilityIdentifier("refreshPersonalAccountButton")
                } else {
                    let isResetSpinning = model.scanning || model.disconnectingForOptimization
                    let isRateLimited = model.registrationCooldownSeconds > 0
                    let isResetDisabled = isResetSpinning || isRateLimited || model.preparingApp || model.authorizingVPN || model.switching || model.measuring
                    Button {
                        DSHaptics.warning()
                        activeHomeAlert = .resetIdentity
                    } label: {
                        if isRateLimited {
                            Text("\(model.registrationCooldownSeconds)s")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(.secondary)
                        } else {
                            Image(systemName: "arrow.counterclockwise")
                                .font(.system(size: 15, weight: .medium))
                                .foregroundStyle(isResetSpinning ? DSTheme.sapphire : .primary)
                                .symbolEffect(.rotate.counterClockwise, isActive: isResetSpinning)
                        }
                    }
                    .tint(isResetSpinning ? DSTheme.sapphire : .primary)
                    .disabled(isResetDisabled)
                    .accessibilityLabel(isRateLimited ? "\(t("限流冷却中")) (\(model.registrationCooldownSeconds)s)" : t("重置设备身份"))
                    .accessibilityIdentifier("resetIdentityButton")
                }

                Button {
                    path.append(.settings)
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(.primary)
                }
                .tint(.primary)
                .accessibilityLabel(t("设置"))
                .accessibilityIdentifier("settingsButton")
            }
        }
        .fullScreenCover(isPresented: $showingNodePicker) {
            NodePickerSheet(model: model)
        }
        .onChange(of: model.errorMessage, initial: true) { _, newValue in
            if activeHomeAlert == nil, !showSettings, let err = newValue {
                activeHomeAlert = .error(err)
            }
        }
        .onChange(of: showSettings) { _, isShowingSettings in
            if !isShowingSettings, activeHomeAlert == nil, let err = model.errorMessage {
                activeHomeAlert = .error(err)
            }
        }
        .alert(
            homeAlertTitle,
            isPresented: Binding(
                get: { activeHomeAlert != nil },
                set: { presented in
                    if !presented {
                        let dismissed = activeHomeAlert
                        activeHomeAlert = nil
                        if case .error = dismissed {
                            model.errorMessage = nil
                        } else if !showSettings, model.errorMessage != nil {
                            deferredAlertTask?.cancel()
                            deferredAlertTask = Task { @MainActor in
                                try? await Task.sleep(for: .milliseconds(350))
                                guard !Task.isCancelled else { return }
                                if activeHomeAlert == nil, !showSettings, let err = model.errorMessage {
                                    activeHomeAlert = .error(err)
                                }
                            }
                        }
                    }
                }
            )
        ) {
            switch activeHomeAlert {
            case .resetIdentity:
                Button(t("取消"), role: .cancel) {}
                Button(t("重置设备身份"), role: .destructive) {
                    DSHaptics.warning()
                    model.resetIdentity()
                }
            case .reselectNodes:
                Button(t("取消"), role: .cancel) {}
                Button(t("确认重选")) {
                    DSHaptics.tap()
                    model.confirmReselectNodesFromHome()
                }
            case .refreshPersonalAccount:
                Button(t("取消"), role: .cancel) {}
                Button(t("同步并刷新")) {
                    model.syncAndRefreshPersonalAccountFromHome()
                }
            case .refreshAnyTLSSubscription:
                Button(t("取消"), role: .cancel) {}
                Button(t(model.anytlsReadiness.canRefreshRemote ? "重新获取" : "开始测速")) {
                    model.startAnyTLSSubscriptionRefreshFromHome()
                }
            case .privacyHelp:
                Button(t("知道了"), role: .cancel) {}
            case .error:
                Button(t("好")) {}
            case nil:
                EmptyView()
            }
        } message: {
            Text(homeAlertMessage)
        }
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
            deferredAlertTask?.cancel()
            deferredAlertTask = nil
        }
    }

    // MARK: - Header Status / Timer Pill

    @ViewBuilder
    private var headerStatusPill: some View {
        if model.connected && !model.isPhysicalNetworkSatisfied {
            HStack(spacing: 5) {
                Circle()
                    .fill(.white)
                    .frame(width: 6, height: 6)
                Text(t("等待网络"))
                    .font(.caption.weight(.semibold))
            }
            .foregroundStyle(.white)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Capsule().fill(Color.orange))
        } else if model.connected, let connectedAt = model.connectedAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                HStack(spacing: 5) {
                    Circle()
                        .fill(.white)
                        .frame(width: 6, height: 6)
                    Text(Self.formatDuration(max(0, context.date.timeIntervalSince(connectedAt))))
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.white)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Capsule().fill(DSTheme.emerald))
            }
        } else if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching || model.scanning || model.isAnyTLSWorking {
            Text(t(model.isAnyTLSWorking ? (model.gladosRefreshProgress.stage == .measuring ? "测速中" : "更新中") : (model.scanning ? "优选中" : LocalizedText(model.statusLabel))))
                .font(.caption2.weight(.semibold))
                .foregroundStyle(DSTheme.sapphire)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
        } else {
            Text(t("未连接"))
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(Capsule().fill(Color(.tertiarySystemFill)))
        }
    }

    // MARK: - Card 1: Unified Bento Hero Core Card

    private var heroCoreCard: some View {
        let displayLatency: Int? = {
            if model.connected, let ms = model.connectionLatency, ms > 0 { return ms }
            if model.settings.protocolPreference == .glados {
                if let best = model.gladosRefreshProgress.bestLatencyMs, best > 0 { return best }
                if case .groupAutoFastest(let gid) = model.gladosSelectionMode,
                   let groupBest = model.fastestNode(inGroupID: gid)?.latencyMs, groupBest > 0 {
                    return groupBest
                }
                if let active = model.activeGLaDOSNode, let ms = model.gladosLatenciesMs[active.id], ms > 0 { return ms }
                return model.allGLaDOSNodes.compactMap {
                    let ms = model.gladosLatenciesMs[$0.id] ?? -1
                    return ms > 0 ? ms : nil
                }.min()
            }
            return model.latency(for: model.displayAutomatic ? model.automaticEndpoint : model.displaySelected)
        }()

        return VStack(spacing: 14) {
            HStack(alignment: .center, spacing: 16) {
                // Left: Refined Porcelain / Emerald Glass Power Button + clear caption underneath
                let isPowerBlocked = model.isAnyTLSConnectBlocked
                Button {
                    guard !isPowerBlocked else { return }
                    DSHaptics.action()
                    if model.active || model.authorizingVPN || model.connectionTask != nil { model.disconnect() } else { Task { await model.connect() } }
                } label: {
                    VStack(spacing: 6) {
                        ConnectionPowerButton(
                            status: model.isAnyTLSWorking ? .connecting : model.displayedVPNStatus,
                            diameter: 86,
                            isDisabled: isPowerBlocked
                        )
                            .background(
                                Circle()
                                    .fill(
                                        RadialGradient(
                                            colors: [
                                                (isPowerBlocked
                                                    ? Color(.systemGray3).opacity(isDark ? 0.10 : 0.08)
                                                    : (model.connected ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.24 : 0.12)),
                                                .clear
                                            ],
                                            center: .center,
                                            startRadius: 16,
                                            endRadius: 56
                                        )
                                    )
                                    .frame(width: 112, height: 112)
                                    .allowsHitTesting(false)
                            )
                            .id(model.hasLoadedVPNStatus)
                            .opacity(model.hasLoadedVPNStatus ? 1 : 0)

                        Text(powerActionCaption)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(
                                isPowerBlocked
                                    ? Color(.tertiaryLabel)
                                    : (model.connected ? DSTheme.emerald : (model.active || model.scanning || model.isAnyTLSWorking ? DSTheme.sapphire : Color(.secondaryLabel)))
                            )
                    }
                }
                .buttonStyle(.plain)
                .accessibilityElement(children: .ignore)
                .accessibilityAddTraits(.isButton)
                .accessibilityLabel(t(model.active ? "断开连接" : (model.settings.protocolPreference == .glados ? "连接 AnyTLS" : "连接 WARP")))
                .accessibilityValue(t(LocalizedText(model.statusLabel)))
                .accessibilityIdentifier("connectButton")
                .disabled(isPowerBlocked || model.preparingApp || model.authorizingVPN || model.switching || model.disconnectingForOptimization || model.isAnyTLSWorking || model.status == .disconnecting || (!model.active && (model.measuring || (model.scanning && !model.cacheIsFresh))))

                // Right: Status & Exit Info Stack
                VStack(alignment: .leading, spacing: 8) {
                    if model.connected {
                        HStack(spacing: 6) {
                            Text(t(model.isPhysicalNetworkSatisfied ? "已安全连接" : "等待网络恢复"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(model.isPhysicalNetworkSatisfied ? DSTheme.emerald : Color.orange)
                                .accessibilityIdentifier("homeConnectionStatus")
                            Text(model.runningProtocolBadgeLabel)
                                .font(.system(size: 10, weight: .bold))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color(.tertiarySystemFill)))
                        }

                        if let location = model.connectionLocation {
                            HStack(spacing: 6) {
                                Image(systemName: "globe")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(DSTheme.sapphire)
                                Text(model.isRunningGLaDOS ? (model.runningGLaDOSDisplayName ?? location.regionTitle(in: model.settings.language)) : location.regionTitle(in: model.settings.language))
                                    .font(.headline.weight(.bold))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.8)
                            }
                            .accessibilityIdentifier("connectionLocation")

                            if let ip = location.ip {
                                Button {
                                    DSHaptics.success()
                                    UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: ip]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)])
                                    copiedIP = true
                                    copyResetTask?.cancel()
                                    copyResetTask = Task { @MainActor in
                                        try? await Task.sleep(for: .seconds(1.5))
                                        guard !Task.isCancelled else { return }
                                        copiedIP = false
                                    }
                                } label: {
                                    HStack(spacing: 5) {
                                        Text(verbatim: copiedIP ? t("已复制出口 IP") : ip)
                                            .font(.caption.weight(.medium).monospacedDigit())
                                            .foregroundStyle(copiedIP ? DSTheme.emerald : Color(.secondaryLabel))
                                            .lineLimit(1)
                                        Image(systemName: copiedIP ? "checkmark.circle.fill" : "doc.on.doc")
                                            .font(.caption2)
                                            .foregroundStyle(copiedIP ? DSTheme.emerald : Color(.secondaryLabel))
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(
                                        Capsule()
                                            .fill(copiedIP
                                                  ? DSTheme.emerald.opacity(isDark ? 0.22 : 0.12)
                                                  : Color(.tertiarySystemFill))
                                    )
                                }
                                .buttonStyle(.plain)
                                .accessibilityHint(t("轻点复制出口 IP"))
                            }
                        } else {
                            Text(model.isRunningGLaDOS ? (model.runningGLaDOSDisplayName ?? t("AnyTLS 专线")) : model.nodeName(model.selected))
                                .font(.headline.weight(.bold))
                                .foregroundStyle(.primary)
                                .accessibilityIdentifier("connectionLocation")
                        }
                    } else if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching {
                        Text(t(LocalizedText(model.statusLabel)))
                            .font(.headline.weight(.bold))
                            .foregroundStyle(DSTheme.sapphire)
                            .accessibilityIdentifier("homeConnectionStatus")
                        Text(model.homeProgressTitle ?? t("正在建立加密隧道…"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    } else if model.settings.protocolPreference == .glados && model.gladosRefreshProgress.isVisible {
                        let p = model.gladosRefreshProgress
                        let subTitle = t(LocalizedText(model.activeGLaDOSSubscriptionTitle))
                        let titleText: String = {
                            if p.stage == .failed { return t("更新已中断") }
                            if p.stage == .ready { return t("「\(subTitle)」已就绪") }
                            return p.isMeasureOnly
                                ? t("正在测速「\(subTitle)」")
                                : t("正在更新「\(subTitle)」")
                        }()
                        HStack(spacing: 6) {
                            Text(titleText)
                                .font(.subheadline.weight(.bold))
                                .foregroundStyle(p.stage == .failed ? .orange : DSTheme.sapphire)
                                .lineLimit(1)
                                .minimumScaleFactor(0.82)
                                .accessibilityIdentifier("homeConnectionStatus")
                            Spacer(minLength: 4)
                            if p.isActive {
                                Button {
                                    DSHaptics.tap()
                                    model.cancelAnyTLSWork()
                                } label: {
                                    Text(t("取消"))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(DSTheme.sapphire)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(
                                            Capsule()
                                                .fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12))
                                                .overlay(
                                                    Capsule().strokeBorder(DSTheme.sapphire.opacity(isDark ? 0.40 : 0.22), lineWidth: 0.75)
                                                )
                                        )
                                }
                                .buttonStyle(.plain)
                            } else if p.stage == .failed {
                                Button {
                                    DSHaptics.tap()
                                    model.startAnyTLSSubscriptionRefreshFromHome()
                                } label: {
                                    Text(t("重试"))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.white)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(Capsule().fill(DSTheme.sapphire))
                                }
                                .buttonStyle(.plain)
                            }
                        }

                        Text(t(p.detail))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)

                        AnyTLSRefreshStepTrack(
                            progress: p,
                            language: model.settings.language,
                            isDark: isDark
                        )
                    } else if model.scanning || model.showsPreparationDetail {
                        let isJustCompleted = !model.scanning && model.completedOptimizationStage != nil
                        Text(t(isJustCompleted ? "线路优选已完成" : (model.disconnectingForOptimization ? "正在重置连接" : (model.scanning ? "正在智能优选线路" : (model.progress.stage == .failed ? "优选已中断" : "优选已暂停")))))
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(isJustCompleted ? DSTheme.emerald : (model.progress.stage == .failed ? .orange : DSTheme.sapphire))
                            .lineLimit(1)
                            .accessibilityIdentifier("homeConnectionStatus")
                        Text(t(model.message))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)

                        HStack(spacing: 6) {
                            Text((model.completedOptimizationStage ?? model.progress).localizedDisplayTitle(in: model.settings.language))
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.8)
                            Spacer(minLength: 4)
                            if model.scanning {
                                Button {
                                    DSHaptics.tap()
                                    model.pausePreparation()
                                } label: {
                                    Text(t("暂停"))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(DSTheme.sapphire)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(
                                            Capsule()
                                                .fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12))
                                                .overlay(
                                                    Capsule().strokeBorder(DSTheme.sapphire.opacity(isDark ? 0.40 : 0.22), lineWidth: 0.75)
                                                )
                                        )
                                }
                                .buttonStyle(.plain)
                            } else if !isJustCompleted && !model.disconnectingForOptimization {
                                Button {
                                    DSHaptics.tap()
                                    model.resumePreparation()
                                } label: {
                                    Text(t(model.progress.stage == .failed ? "重试" : "继续"))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.white)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(Capsule().fill(DSTheme.sapphire))
                                }
                                .buttonStyle(.plain)
                            }
                        }

                        PreparationStepTrack(
                            fraction: isJustCompleted ? 1.0 : max(0.05, min(1.0, model.progress.fraction)),
                            stage: isJustCompleted ? .ready : model.progress.stage,
                            language: model.settings.language,
                            isDark: isDark
                        )
                    } else {
                        heroPrivacyControlBlock
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            // Lower 2-Card Bento Telemetry Row (Latency + Today Traffic Breakdown)
            HStack(alignment: .top, spacing: 10) {
                HeroLatencyTelemetryTile(
                    model: model,
                    displayLatency: displayLatency,
                    isDark: isDark,
                    t: t,
                    onOpenNodePicker: { showingNodePicker = true }
                )
                .frame(maxHeight: .infinity, alignment: .top)
                heroTrafficTelemetryTile
                    .frame(maxHeight: .infinity, alignment: .top)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(cardSurface(cornerRadius: 24))
    }

    private var powerActionCaption: String {
        if model.connected { return t("点击断开") }
        if model.status == .disconnecting { return t("断开中…") }
        if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching {
            return t("连接中…")
        }
        if model.isAnyTLSWorking {
            return model.gladosRefreshProgress.stage == .measuring ? t("测速中…") : t("更新中…")
        }
        if model.scanning { return t("优选中…") }
        if model.isAnyTLSConnectBlocked {
            return t(model.anytlsReadiness == .empty ? "需先导入节点" : "暂无可用节点")
        }
        return t("点击连接")
    }

    private var heroPrivacyControlBlock: some View {
        let mode = model.settings.privacyMode
        let shieldColor: Color = {
            switch mode {
            case .off: return Color(.secondaryLabel)
            case .standard: return DSTheme.sapphire
            case .strict: return .orange
            }
        }()

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: mode == .off ? "shield" : "shield.lefthalf.filled")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(shieldColor)
                Text(t("隐私保护"))
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .accessibilityIdentifier("homeConnectionStatus")
                Spacer(minLength: 4)
                Button {
                    DSHaptics.tap()
                    activeHomeAlert = .privacyHelp
                } label: {
                    Image(systemName: "info.circle")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(t("隐私保护说明"))
            }

            HStack(spacing: 2) {
                ForEach(UserSettings.PrivacyProtectionMode.allCases) { option in
                    privacyModeOptionButton(option: option, isSelected: mode == option)
                }
            }
            .padding(3)
            .background(
                Capsule()
                    .fill(isDark ? Color.white.opacity(0.06) : Color(.tertiarySystemFill))
                    .overlay(
                        Capsule()
                            .strokeBorder(isDark ? Color.white.opacity(0.09) : Color.black.opacity(0.04), lineWidth: 0.75)
                    )
            )
            .animation(.easeInOut(duration: 0.18), value: mode)
            .sensoryFeedback(.selection, trigger: model.settings.privacyMode)
            .accessibilityIdentifier("homePrivacyModePicker")

            Text(t(LocalizedText(mode.homeShortCaption)))
                .font(.caption2)
                .foregroundStyle(mode == .strict ? Color.orange : Color(.secondaryLabel))
                .lineLimit(1)
                .minimumScaleFactor(0.85)
        }
    }

    private func privacyModeOptionButton(option: UserSettings.PrivacyProtectionMode, isSelected: Bool) -> some View {
        let pillTint: Color = {
            switch option {
            case .off: return isDark ? Color.white.opacity(0.18) : Color(.systemBackground)
            case .standard: return DSTheme.sapphire
            case .strict: return Color.orange
            }
        }()
        let labelColor: Color = isSelected
            ? (option == .off && !isDark ? Color.primary : Color.white)
            : Color.secondary
        return Button {
            guard !isSelected else { return }
            var value = model.settings
            value.privacyMode = option
            do { try model.applySettings(value) } catch { model.fail(error) }
        } label: {
            Text(t(LocalizedText(option.label)))
                .font(.caption.weight(isSelected ? .semibold : .medium))
                .foregroundStyle(labelColor)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background {
                    if isSelected {
                        privacyModeActivePill(option: option, isDark: isDark, pillTint: pillTint)
                    }
                }
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func privacyModeActivePill(option: UserSettings.PrivacyProtectionMode, isDark: Bool, pillTint: Color) -> some View {
        let topColor: Color = (isDark && option != .off) ? pillTint.opacity(0.85) : pillTint
        let bottomColor: Color = (isDark && option != .off) ? pillTint.opacity(0.55) : pillTint
        let strokeColor: Color = isDark
            ? Color.white.opacity(option == .off ? 0.20 : 0.35)
            : Color.black.opacity(0.06)
        let shadowBase: Color = option == .off ? Color.black : pillTint
        let shadowOpacity: Double = isDark ? 0.22 : 0.12
        Capsule()
            .fill(LinearGradient(colors: [topColor, bottomColor], startPoint: .top, endPoint: .bottom))
            .overlay(Capsule().strokeBorder(strokeColor, lineWidth: 0.75))
            .shadow(color: shadowBase.opacity(shadowOpacity), radius: 3, y: 1)
    }

    func cardSurface(cornerRadius: CGFloat) -> some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .fill(SettingsBentoColors.cardFill(isDark: isDark))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: isDark
                                ? [Color.white.opacity(0.16), Color.white.opacity(0.04)]
                                : [Color.black.opacity(0.07), Color.black.opacity(0.03)],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 1
                    )
            )
            .shadow(color: Color.black.opacity(isDark ? 0.30 : 0.055), radius: 14, y: 5)
    }

    private static func formatDuration(_ seconds: TimeInterval) -> String {
        let total = Int(seconds)
        let h = total / 3600
        let m = (total % 3600) / 60
        let s = total % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }
}

// MARK: - Unified Milestone Step Progress Track

private struct MilestoneStepTrack: View {
    let fraction: Double
    let activeIndex: Int
    let isCompletedAll: Bool
    let isFailed: Bool
    let labels: [LocalizedText]
    let language: AppLanguage
    let isDark: Bool

    var body: some View {
        let clamped = max(0.06, min(1.0, fraction))
        VStack(spacing: 5) {
            GeometryReader { geo in
                let width = max(1, geo.size.width)
                let fillWidth = max(12, width * CGFloat(clamped))
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                        .frame(height: 5)

                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: isFailed
                                    ? [.orange, .orange.opacity(0.75)]
                                    : [DSTheme.sapphire, DSTheme.cyan],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: fillWidth, height: 5)
                        .animation(.easeInOut(duration: 0.26), value: clamped)

                    HStack {
                        ForEach(labels.indices, id: \.self) { idx in
                            let completed = idx < activeIndex || isCompletedAll
                            let current = idx == activeIndex && !isCompletedAll
                            ZStack {
                                Circle()
                                    .fill(
                                        completed
                                            ? DSTheme.emerald
                                            : (current ? (isFailed ? Color.orange : DSTheme.sapphire) : (isDark ? Color(white: 0.28) : Color(.systemGray4)))
                                    )
                                    .frame(width: 10, height: 10)
                                    .overlay(
                                        Circle()
                                            .stroke(isDark ? SettingsBentoColors.darkCardSolid : Color(.secondarySystemGroupedBackground), lineWidth: 1.5)
                                    )
                                if completed {
                                    Image(systemName: "checkmark")
                                        .font(.system(size: 5.5, weight: .bold))
                                        .foregroundStyle(.white)
                                }
                            }
                            if idx < labels.count - 1 { Spacer() }
                        }
                    }
                }
            }
            .frame(height: 11)

            HStack {
                ForEach(labels.indices, id: \.self) { idx in
                    let completed = idx < activeIndex || isCompletedAll
                    let current = idx == activeIndex && !isCompletedAll
                    Text(labels[idx].localized(in: language))
                        .font(.system(size: 10, weight: current ? .semibold : .regular))
                        .foregroundStyle(
                            current
                                ? (isFailed ? .orange : DSTheme.sapphire)
                                : (completed ? Color(.label) : .secondary)
                        )
                    if idx < labels.count - 1 { Spacer() }
                }
            }
        }
    }
}

// MARK: - Stepped Preparation Progress Track

private struct PreparationStepTrack: View {
    let fraction: Double
    let stage: PreparationProgress.Stage
    let language: AppLanguage
    let isDark: Bool

    private var activeMilestoneIndex: Int {
        switch stage {
        case .checking, .credentials, .registering, .enrolling, .validating:
            return 0
        case .registered, .candidates, .screening:
            return 1
        case .retesting, .ranking, .saving, .finalizing:
            return 2
        case .ready:
            return 3
        case .paused, .failed:
            if fraction >= 0.95 { return 3 }
            if fraction >= 0.65 { return 2 }
            if fraction >= 0.25 { return 1 }
            return 0
        }
    }

    private let labels: [LocalizedText] = ["注册", "筛选", "测速", "就绪"]

    var body: some View {
        MilestoneStepTrack(
            fraction: fraction,
            activeIndex: activeMilestoneIndex,
            isCompletedAll: stage == .ready,
            isFailed: stage == .failed,
            labels: labels,
            language: language,
            isDark: isDark
        )
    }
}

// MARK: - Stepped AnyTLS Subscription Refresh & Speed-Test Track

private struct AnyTLSRefreshStepTrack: View {
    let progress: VPNModel.AnyTLSRefreshProgress
    let language: AppLanguage
    let isDark: Bool

    private var activeIndex: Int {
        switch progress.stage {
        case .idle, .fetching:
            return 0
        case .parsing:
            return 1
        case .measuring:
            return 2
        case .ready:
            return 3
        case .failed:
            if progress.fraction >= 0.95 { return 3 }
            if progress.fraction >= 0.45 { return 2 }
            if progress.fraction >= 0.20 { return 1 }
            return 0
        }
    }

    private let labels: [LocalizedText] = ["拉取订阅", "解析分组", "并发测速", "自动择优"]

    var body: some View {
        MilestoneStepTrack(
            fraction: progress.fraction,
            activeIndex: activeIndex,
            isCompletedAll: progress.stage == .ready,
            isFailed: progress.stage == .failed,
            labels: labels,
            language: language,
            isDark: isDark
        )
    }
}
