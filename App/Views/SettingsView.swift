import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct SettingsView: View {
    var model: VPNModel

    enum CacheDurationOption: Hashable, CaseIterable {
        case days3, days7, days14, days30, never

        var label: String {
            switch self {
            case .days3: return "3 天"
            case .days7: return "7 天"
            case .days14: return "14 天"
            case .days30: return "30 天"
            case .never: return "永不过期"
            }
        }

        static func from(settings: UserSettings) -> Self {
            if settings.cacheNeverExpires { return .never }
            switch settings.cacheDays {
            case ...3: return .days3
            case 4...10: return .days7
            case 11...21: return .days14
            default: return .days30
            }
        }
    }

    private enum LineConfigTab: String, CaseIterable, Identifiable {
        case cloudflare = "Cloudflare"
        case anytls = "AnyTLS"
        var id: String { rawValue }
    }

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @State private var selectedLineTab: LineConfigTab = .cloudflare
    @State private var didInitLineTab = false
    @State private var validationError: String?
    @State private var presentedAlertMessage: String?
    @State private var presentedAlertIsModelError = false
    @State private var exportFormat: NodeExportFormat = .clash
    @State private var exportCount = 0
    @State private var exportCopied = false
    @State private var exportCopyResetTask: Task<Void, Never>?
    @State private var deferredAlertTask: Task<Void, Never>?
    @State private var notificationAuthTask: Task<Void, Never>?
    @State private var notificationAuthToken = UUID()

    private var localizedAnyTLSSubscriptionSummary: String {
        let total = model.allGLaDOSNodes.count
        guard total > 0 else { return t("未导入订阅") }
        return "\(t(LocalizedText(model.activeGLaDOSSubscriptionRemark))) · \(total) \(t("节点"))"
    }

    private var localizedAnyTLSGroupSummary: String {
        guard !model.allGLaDOSNodes.isEmpty else { return t("暂未导入节点") }
        if case .groupAutoFastest(let gid) = model.gladosSelectionMode,
           let group = model.gladosGroups.first(where: { $0.id == gid }) {
            return "\(t("当前自动择优："))\(t(LocalizedText(group.group.name)))"
        }
        return "\(model.gladosGroups.count) \(t("分组"))"
    }
    @State private var exportAvailabilityError: String?
    @State private var runtimeTelemetry: TunnelRuntimeTelemetry?

    private var isDark: Bool { colorScheme == .dark }
    private var exportFormats: [NodeExportFormat] { NodeExportFormat.available(for: model.settings.tunnelProtocol) }
    private var activeExportFormat: NodeExportFormat { exportFormats.contains(exportFormat) ? exportFormat : .clash }
    private var exportFamily: IPAddressFamily { model.settings.connectionSettings.addressFamily }
    private var exportKey: String {
        model.settings.protocolKey
            + ":" + exportFamily.rawValue
            + ":" + model.settings.accountMode.rawValue
            + ":" + (model.personalAccount?.identityFingerprint ?? "")
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var splitRulesSummary: String {
        if model.settings.routing.mode == .global {
            return t("全局 · 规则暂停")
        }
        let tail = model.splitRuleConfig.finalAction == .direct
            ? t("国内直连")
            : t(LocalizedText(model.splitRuleConfig.finalAction.label))
        return "\(model.splitRuleConfig.enabledGroupCount) \(t("组")) · \(tail)"
    }

    private var networkResolverSummary: String {
        let family = model.settings.addressFamily.label
        let reconnect = model.settings.onDemandEnabled ? t("自动重连") : t("手动重连")
        return "\(family) · \(reconnect)"
    }

    private var trafficSummaryText: String {
        model.settings.trafficStatsEnabled
            ? "\(t(LocalizedText(model.settings.trafficDisplayPeriod.label))) · \(VPNModel.formatTraffic(model.configuredTrafficSummary.totalBytes))"
            : t("已关闭")
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Section 1: 顶部双核心胶囊（分流规则 + 流量统计）
                    topSummaryGrid

                    // Section 2: 线路配置一体化卡片（内嵌 [ Cloudflare | AnyTLS ]）
                    lineConfigSection

                    // Section 3: 网络与诊断
                    sectionGroup("网络与诊断") {
                        NavigationLink {
                            NetworkAndResolverView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "server.rack", tint: .teal)
                                Text(t("网络与解析"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(networkResolverSummary)
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(DSTactileButtonStyle())
                        .accessibilityIdentifier("networkResolverBentoCard")

                        hairlineDivider

                        NavigationLink {
                            DiagnosticsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "waveform.path.ecg", tint: .indigo)
                                Text(t("连接诊断"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                if model.connected, let tel = runtimeTelemetry, tel.isFresh {
                                    let rssColor: Color = tel.memoryTier == .critical ? .red : (tel.memoryTier == .elevated ? .orange : DSTheme.emerald)
                                    Text(String(format: "%.1f MiB", tel.rssMiB.isFinite ? tel.rssMiB : 0))
                                        .font(.caption.weight(.semibold).monospacedDigit())
                                        .foregroundStyle(rssColor)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Capsule().fill(rssColor.opacity(0.14)))
                                }
                                Text(t("日志与排错"))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(DSTactileButtonStyle())
                        .accessibilityIdentifier("diagnosticsButton")
                    }

                    // Section 4: 偏好设置
                    sectionGroup("偏好设置") {
                        NavigationLink {
                            ThemeSelectionView(model: model, selection: setting(\.theme))
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "sun.max.fill", tint: DSTheme.sapphire)
                                Text(t("主题外观"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(t(LocalizedText(model.settings.theme.label)))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(DSTactileButtonStyle())
                        .accessibilityIdentifier("themePicker")

                        hairlineDivider

                        HStack(spacing: 12) {
                            glassBadge(systemName: "bell.badge.fill", tint: .orange)
                            Text(t("通知弹窗"))
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color(.label))
                            Spacer(minLength: 8)
                            Toggle(
                                t("通知弹窗"),
                                isOn: Binding(
                                    get: { model.settings.notificationSettings.isEnabled },
                                    set: { newValue in
                                        var updated = model.settings
                                        updated.notificationSettings.isEnabled = newValue
                                        updated.notificationSettings.importantAlertsEnabled = true
                                        do {
                                            try model.applySettings(updated)
                                        } catch {
                                            validationError = error.localizedDescription
                                            return
                                        }
                                        notificationAuthTask?.cancel()
                                        notificationAuthTask = nil
                                        let token = UUID()
                                        notificationAuthToken = token
                                        if newValue {
                                            notificationAuthTask = Task { @MainActor in
                                                defer {
                                                    if notificationAuthToken == token {
                                                        notificationAuthTask = nil
                                                    }
                                                }
                                                let granted = await model.enableNotificationsAndRequestPermission()
                                                guard !Task.isCancelled, notificationAuthToken == token, model.settings.notificationSettings.isEnabled else { return }
                                                if !granted {
                                                    var reverted = model.settings
                                                    reverted.notificationSettings.isEnabled = false
                                                    do {
                                                        try model.applySettings(reverted)
                                                    } catch {
                                                        validationError = error.localizedDescription
                                                        return
                                                    }
                                                    validationError = t("未获得系统通知权限，请前往系统「设置 → 通知」中开启。")
                                                }
                                            }
                                        }
                                    }
                                )
                            )
                            .labelsHidden()
                            .tint(DSTheme.sapphire)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 11)
                        .accessibilityIdentifier("importantNotificationToggle")
                    }

                    // Section 5: 品牌名片卡
                    brandSignatureCard
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 24)
            }
            .scrollIndicators(.hidden)
        }
        .id(model.settings.language)
        .navigationTitle(t("设置"))
        .navigationBarTitleDisplayMode(.inline)
        .task(id: "\(model.connected)-\(scenePhase == .active)") {
            guard model.connected else {
                runtimeTelemetry = nil
                return
            }
            while !Task.isCancelled && model.connected && scenePhase == .active {
                let latestTelemetry = await Task.detached(priority: .utility) { TunnelTelemetryStore.shared.load() }.value
                guard !Task.isCancelled, model.connected else { break }
                runtimeTelemetry = latestTelemetry
                do { try await Task.sleep(for: .seconds(5)) } catch { break }
            }
        }
        .onAppear {
            if !didInitLineTab {
                selectedLineTab = model.settings.protocolPreference == .glados ? .anytls : .cloudflare
                didInitLineTab = true
            }
            model.refreshPersonalAccount()
            model.reloadGLaDOSState()
            refreshExportCount()
            if presentedAlertMessage == nil {
                if let err = validationError {
                    presentedAlertIsModelError = false
                    presentedAlertMessage = err
                } else if let err = model.errorMessage {
                    presentedAlertIsModelError = true
                    presentedAlertMessage = err
                }
            }
        }
        .onDisappear {
            exportCopyResetTask?.cancel()
            exportCopyResetTask = nil
            deferredAlertTask?.cancel()
            deferredAlertTask = nil
            notificationAuthTask?.cancel()
            notificationAuthTask = nil
        }
        .onChange(of: validationError) { _, newValue in
            if presentedAlertMessage == nil, let err = newValue {
                presentedAlertIsModelError = false
                presentedAlertMessage = err
            }
        }
        .onChange(of: model.errorMessage) { _, newValue in
            if presentedAlertMessage == nil, let err = newValue {
                presentedAlertIsModelError = true
                presentedAlertMessage = err
            }
        }
        .task(id: exportKey) { exportCopied = false; refreshExportCount() }
        .onChange(of: model.cache) { _, _ in refreshExportCount() }
        .background {
            SettingsBackGesture(edgeOnly: !model.settings.language.isRightToLeft)
                .allowsHitTesting(false).accessibilityHidden(true)
        }
        .alert(
            t("设置提示"),
            isPresented: Binding(
                get: { presentedAlertMessage != nil },
                set: {
                    if !$0 {
                        let wasModelError = presentedAlertIsModelError
                        presentedAlertMessage = nil
                        presentedAlertIsModelError = false
                        if wasModelError {
                            model.errorMessage = nil
                        } else {
                            validationError = nil
                        }
                        if validationError != nil || model.errorMessage != nil {
                            deferredAlertTask?.cancel()
                            deferredAlertTask = Task { @MainActor in
                                try? await Task.sleep(for: .milliseconds(350))
                                guard !Task.isCancelled else { return }
                                guard presentedAlertMessage == nil else { return }
                                if let err = validationError {
                                    presentedAlertIsModelError = false
                                    presentedAlertMessage = err
                                } else if let err = model.errorMessage {
                                    presentedAlertIsModelError = true
                                    presentedAlertMessage = err
                                }
                            }
                        }
                    }
                }
            )
        ) {
            Button(t("好")) {}
        } message: {
            Text(t(LocalizedText(presentedAlertMessage ?? "")))
        }
    }

    // MARK: - Top Twin Summary Grid

    private var topSummaryGrid: some View {
        LazyVGrid(
            columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
            spacing: 10
        ) {
            NavigationLink {
                SplitRulesView(model: model)
            } label: {
                bentoGridCard(
                    title: t("分流规则"),
                    subtitle: splitRulesSummary,
                    icon: "map.fill",
                    tint: .red
                )
            }
            .buttonStyle(DSTactileButtonStyle())
            .accessibilityIdentifier("splitRulesBentoCard")

            NavigationLink {
                TrafficStatsSettingsView(model: model)
            } label: {
                bentoGridCard(
                    title: t("流量统计"),
                    subtitle: trafficSummaryText,
                    icon: "chart.bar.fill",
                    tint: DSTheme.sapphire
                )
            }
            .buttonStyle(DSTactileButtonStyle())
            .accessibilityIdentifier("trafficStatsSettingsButton")
        }
    }

    private func bentoGridCard(title: String, subtitle: String, icon: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                glassBadge(systemName: icon, tint: tint)
                Spacer(minLength: 4)
                Image(systemName: "chevron.right")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Color(.tertiaryLabel))
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color(.label))
                    .lineLimit(1)

                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(Color(.secondaryLabel))
                    .lineLimit(1)
                    .monospacedDigit()
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(cardSurface)
        .contentShape(Rectangle())
    }

    // MARK: - Line Config Section (Integrated Header Switcher)

    private var lineConfigSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    Text(t("线路配置"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.label))

                    Spacer(minLength: 8)

                    HStack(spacing: 2) {
                        ForEach(LineConfigTab.allCases) { tab in
                            let isSelected = selectedLineTab == tab
                            Button {
                                withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                                    DSHaptics.selection()
                                    selectedLineTab = tab
                                }
                            } label: {
                                Text(tab.rawValue)
                                    .font(.caption.weight(isSelected ? .semibold : .medium))
                                    .foregroundStyle(isSelected ? .white : Color(.secondaryLabel))
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 5)
                                    .background(
                                        Capsule(style: .continuous)
                                            .fill(isSelected ? DSTheme.sapphire : Color.clear)
                                    )
                                    .contentShape(Capsule())
                            }
                            .buttonStyle(DSTactileButtonStyle())
                            .accessibilityIdentifier("lineTab_\(tab.rawValue)")
                        }
                    }
                    .padding(3)
                    .background(
                        Capsule(style: .continuous)
                            .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
                    )
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 11)

                Divider()
                    .overlay(Color(.separator).opacity(isDark ? 0.35 : 0.25))

                if selectedLineTab == .cloudflare {
                    cloudfareConfigRows
                } else {
                    anytlsConfigRows
                }
            }
            .background(cardSurface)

            if selectedLineTab == .cloudflare, let footer = exportAvailabilityError, !footer.isEmpty {
                Text(t(LocalizedText(footer)))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .accessibilityIdentifier("exportStatus")
            }
        }
    }

    // MARK: - Brand Signature Card

    private var brandSignatureCard: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [DSTheme.sapphire, DSTheme.sapphire.opacity(0.82)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .frame(width: 34, height: 34)
                Image(systemName: "shield.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.white)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(AppIdentity.displayName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color(.label))
                Text("Designed by \(AppIdentity.author)")
                    .font(.caption)
                    .foregroundStyle(Color(.secondaryLabel))
            }

            Spacer(minLength: 8)

            Text("v\(model.shortVersionLabel)")
                .font(.caption.weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(Color(.secondaryLabel))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    Capsule(style: .continuous)
                        .fill(DSTheme.sapphire.opacity(isDark ? 0.16 : 0.10))
                )
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(cardSurface)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("brandSignatureCard")
    }

    @ViewBuilder
    private var cloudfareConfigRows: some View {
        NavigationLink {
            NodeAccountView(model: model)
        } label: {
            HStack(spacing: 12) {
                glassBadge(systemName: "person.crop.circle.fill", tint: DSTheme.sapphire)
                VStack(alignment: .leading, spacing: 2) {
                    Text(t("节点账号"))
                        .font(.body.weight(.medium))
                        .foregroundStyle(Color(.label))
                    Text(t(LocalizedText(model.activeAccountSummary)))
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)
                }
                Spacer(minLength: 10)
                Text(t(LocalizedText(model.settings.accountMode.label)))
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(model.settings.accountMode == .personal ? DSTheme.sapphire : (isDark ? Color(red: 0.35, green: 0.62, blue: 1.0) : DSTheme.sapphire))
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.14)))
                chevronIcon
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
        .accessibilityIdentifier("nodeAccountRow")

        hairlineDivider

        NavigationLink {
            StrengthSelectionView(model: model, selection: setting(\.strength))
        } label: {
            HStack(spacing: 12) {
                glassBadge(systemName: "gauge.with.dots.needle.67percent", tint: DSTheme.emerald)
                Text(t("优选强度"))
                    .font(.body.weight(.medium))
                    .foregroundStyle(Color(.label))
                Spacer(minLength: 10)
                Text(t(LocalizedText(model.settings.strength.label)))
                    .font(.subheadline)
                    .foregroundStyle(Color(.secondaryLabel))
                    .lineLimit(1)
                chevronIcon
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 13)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
        .accessibilityIdentifier("settingsStrengthPicker")

        hairlineDivider

        NavigationLink {
            CacheDurationSelectionView(model: model, selection: cacheDurationBinding)
        } label: {
            HStack(spacing: 12) {
                glassBadge(systemName: "clock.fill", tint: .orange)
                Text(t("缓存时长"))
                    .font(.body.weight(.medium))
                    .foregroundStyle(Color(.label))
                Spacer(minLength: 10)
                Text(t(LocalizedText(SettingsView.CacheDurationOption.from(settings: model.settings).label)))
                    .font(.subheadline)
                    .foregroundStyle(Color(.secondaryLabel))
                    .lineLimit(1)
                chevronIcon
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 13)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
        .accessibilityIdentifier("cacheDurationPicker")

        hairlineDivider

        HStack(spacing: 12) {
            glassBadge(systemName: "link", tint: DSTheme.emerald)
            Text(t("自动连接"))
                .font(.body.weight(.medium))
                .foregroundStyle(Color(.label))
            Spacer(minLength: 10)
            Toggle(t("自动连接"), isOn: setting(\.autoConnectAfterOptimization))
                .labelsHidden()
                .tint(DSTheme.sapphire)
                .accessibilityIdentifier("autoConnectAfterOptimizationSwitch")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)

        hairlineDivider

        HStack(spacing: 12) {
            glassBadge(systemName: "square.and.arrow.up", tint: .indigo)
            VStack(alignment: .leading, spacing: 2) {
                Text(t("导出节点"))
                    .font(.body.weight(.medium))
                    .foregroundStyle(Color(.label))
                if exportFormats.count > 1 {
                    Menu {
                        ForEach(exportFormats, id: \.self) { fmt in
                            Button {
                                exportFormat = fmt
                                exportCopied = false
                            } label: {
                                if fmt == activeExportFormat {
                                    Label(fmt.label, systemImage: "checkmark")
                                } else {
                                    Text(fmt.label)
                                }
                            }
                        }
                    } label: {
                        HStack(spacing: 3) {
                            Text(activeExportFormat.label)
                            Image(systemName: "chevron.down")
                                .font(.system(size: 9, weight: .semibold))
                        }
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                    }
                } else {
                    Text(activeExportFormat.label)
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                }
            }
            Spacer()
            Button {
                DSHaptics.success()
                copyNodes()
            } label: {
                Text(t(exportCopied ? "已复制" : "复制"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(exportCount == 0 ? Color(.secondaryLabel) : (exportCopied ? DSTheme.emerald : DSTheme.sapphire))
                    .padding(.horizontal, 13)
                    .padding(.vertical, 6)
                    .background(
                        Capsule()
                            .fill(
                                exportCount == 0
                                    ? (isDark ? Color.white.opacity(0.06) : Color(.systemGray5))
                                    : (exportCopied ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.20 : 0.12)
                            )
                            .overlay(
                                Capsule()
                                    .strokeBorder(
                                        exportCount == 0
                                            ? Color.clear
                                            : (exportCopied ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.40 : 0.22),
                                        lineWidth: 0.75
                                    )
                            )
                    )
            }
            .buttonStyle(DSTactileButtonStyle())
            .disabled(exportCount == 0)
            .accessibilityIdentifier("copyNodesButton")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    @ViewBuilder
    private var anytlsConfigRows: some View {
        NavigationLink {
            AnyTLSSubscriptionsManageView(model: model)
        } label: {
            HStack(spacing: 12) {
                glassBadge(systemName: "antenna.radiowaves.left.and.right", tint: DSTheme.emerald)
                VStack(alignment: .leading, spacing: 2) {
                    Text(t("订阅管理"))
                        .font(.body.weight(.medium))
                        .foregroundStyle(Color(.label))
                    Text(localizedAnyTLSSubscriptionSummary)
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)
                }
                Spacer(minLength: 10)
                chevronIcon
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
        .accessibilityIdentifier("anytlsSubscriptionsManageRow")

        hairlineDivider

        NavigationLink {
            GLaDOSSubscriptionsView(model: model)
        } label: {
            HStack(spacing: 12) {
                glassBadge(systemName: "rectangle.3.group.fill", tint: .purple)
                VStack(alignment: .leading, spacing: 2) {
                    Text(t("节点与分组"))
                        .font(.body.weight(.medium))
                        .foregroundStyle(Color(.label))
                    Text(localizedAnyTLSGroupSummary)
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)
                }
                Spacer(minLength: 10)
                chevronIcon
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
        .accessibilityIdentifier("gladosSubscriptionsRow")

        hairlineDivider

        HStack(spacing: 12) {
            glassBadge(systemName: "arrow.triangle.2.circlepath", tint: DSTheme.sapphire)
            VStack(alignment: .leading, spacing: 2) {
                Text(t("故障自动切换"))
                    .font(.body.weight(.medium))
                    .foregroundStyle(Color(.label))
                Text(t("断线时自动切至同组最快节点"))
                    .font(.caption)
                    .foregroundStyle(Color(.secondaryLabel))
                    .lineLimit(1)
            }
            Spacer(minLength: 10)
            Toggle(t("故障自动切换"), isOn: setting(\.autoFailover))
                .labelsHidden()
                .tint(DSTheme.sapphire)
                .accessibilityIdentifier("anytlsAutoFailoverToggle")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    // MARK: - Frosted Bento Surface Helpers

    private func sectionGroup<Content: View>(
        _ title: LocalizedText,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(t(title))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 6)

            VStack(spacing: 0) {
                content()
            }
            .background(cardSurface)
        }
    }

    private var cardSurface: some View {
        RoundedRectangle(cornerRadius: 20, style: .continuous)
            .fill(SettingsBentoColors.cardFill(isDark: isDark))
            .overlay(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: isDark
                                ? [Color.white.opacity(0.14), Color.white.opacity(0.05)]
                                : [Color.black.opacity(0.06), Color.black.opacity(0.04)],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 1
                    )
            )
            .shadow(color: Color.black.opacity(isDark ? 0.28 : 0.05), radius: 12, y: 4)
    }

    private func glassBadge(systemName: String, tint: Color) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(tint.opacity(isDark ? 0.22 : 0.14))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(tint.opacity(isDark ? 0.42 : 0.24), lineWidth: 0.75)
                )
                .frame(width: 28, height: 28)
            Image(systemName: systemName)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
        }
    }

    private var hairlineDivider: some View {
        Rectangle()
            .fill(isDark ? Color.white.opacity(0.07) : Color.black.opacity(0.06))
            .frame(height: 0.5)
            .padding(.leading, 56)
    }

    private var chevronIcon: some View {
        Image(systemName: "chevron.right")
            .font(.caption.weight(.semibold))
            .foregroundStyle(Color(.tertiaryLabel))
    }

    private var cacheDurationBinding: Binding<SettingsView.CacheDurationOption> {
        Binding(
            get: { SettingsView.CacheDurationOption.from(settings: model.settings) },
            set: { option in
                var value = model.settings
                switch option {
                case .days3: value.cacheNeverExpires = false; value.cacheDays = 3
                case .days7: value.cacheNeverExpires = false; value.cacheDays = 7
                case .days14: value.cacheNeverExpires = false; value.cacheDays = 14
                case .days30: value.cacheNeverExpires = false; value.cacheDays = 30
                case .never: value.cacheNeverExpires = true
                }
                guard value != model.settings else { return }
                do { try model.applySettings(value) } catch { validationError = error.localizedDescription }
            }
        )
    }

    private func refreshExportCount() {
        do {
            exportCount = try model.cachedExportCount(kind: model.settings.tunnelProtocol, family: exportFamily)
            exportAvailabilityError = nil
        } catch {
            exportCount = 0
            exportAvailabilityError = error.localizedDescription
        }
    }

    private func copyNodes() {
        do {
            let payload = try model.exportCachedNodes(kind: model.settings.tunnelProtocol, family: exportFamily, format: activeExportFormat)
            UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: payload.text]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
            exportCopied = true
            exportCopyResetTask?.cancel()
            exportCopyResetTask = Task {
                try? await Task.sleep(for: .seconds(1.5))
                guard !Task.isCancelled else { return }
                exportCopied = false
            }
        } catch {
            validationError = error.localizedDescription
            refreshExportCount()
        }
    }

    private func setting<Value>(_ keyPath: WritableKeyPath<UserSettings, Value>) -> Binding<Value> {
        Binding(
            get: { model.settings[keyPath: keyPath] },
            set: { newValue in
                var value = model.settings
                value[keyPath: keyPath] = newValue
                guard value != model.settings else { return }
                do { try model.applySettings(value) } catch { validationError = error.localizedDescription }
            }
        )
    }
}

/// Frosted Bento push-in selection list shared across Settings sub-pages.
struct SettingsSelectionList<Value: Hashable>: View {
    let title: String
    let choices: [Value]
    @Binding var selection: Value
    let label: (Value) -> String
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection {
                        ForEach(Array(choices.enumerated()), id: \.element) { index, choice in
                            let isSelected = choice == selection
                            Button {
                                if selection != choice {
                                    DSHaptics.selection()
                                    selection = choice
                                }
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    Text(label(choice))
                                        .font(.body.weight(isSelected ? .semibold : .medium))
                                        .foregroundStyle(Color(.label))
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle())

                            if index < choices.count - 1 {
                                SettingsHairlineDivider(leading: 16)
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct ThemeSelectionView: View {
    var model: VPNModel
    @Binding var selection: UserSettings.Theme
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func icon(for theme: UserSettings.Theme) -> String {
        switch theme {
        case .system: return "circle.lefthalf.filled"
        case .light: return "sun.max.fill"
        case .dark: return "moon.stars.fill"
        }
    }

    private func tint(for theme: UserSettings.Theme) -> Color {
        switch theme {
        case .system: return DSTheme.sapphire
        case .light: return .orange
        case .dark: return .indigo
        }
    }

    private func subtitle(for theme: UserSettings.Theme) -> LocalizedText {
        switch theme {
        case .system: return "随 iOS 系统设置自动切换"
        case .light: return "明亮通透，适合日间使用"
        case .dark: return "深邃磨砂，护眼省电"
        }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection(
                        title: t("外观模式"),
                        footer: t("深色模式与主界面磨砂风格完全一致")
                    ) {
                        let all = UserSettings.Theme.allCases
                        ForEach(Array(all.enumerated()), id: \.element.id) { index, theme in
                            let isSelected = selection == theme
                            Button {
                                if selection != theme {
                                    DSHaptics.selection()
                                    selection = theme
                                }
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: icon(for: theme), tint: tint(for: theme))
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(t(LocalizedText(theme.label)))
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(Color(.label))
                                        Text(t(subtitle(for: theme)))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle())

                            if index < all.count - 1 {
                                SettingsHairlineDivider()
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("主题外观"))
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct StrengthSelectionView: View {
    var model: VPNModel
    @Binding var selection: UserSettings.Strength
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func title(for strength: UserSettings.Strength) -> LocalizedText {
        switch strength {
        case .low: return "低 · 快速扫描"
        case .medium: return "中 · 均衡优选"
        case .high: return "高 · 深度全测"
        }
    }

    private func subtitle(for strength: UserSettings.Strength) -> String {
        "\(strength.candidates) \(t("候选节点")) · \(t("约")) \(strength.budgetSeconds) \(t("秒")) · \(t("保留")) \(strength.cacheSize) \(t("条"))"
    }

    private func tint(for strength: UserSettings.Strength) -> Color {
        switch strength {
        case .low: return .teal
        case .medium: return DSTheme.emerald
        case .high: return .purple
        }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection(footer: t("强度越高，测速越充分，耗时相应增加；更改强度后将按新标准重新优选节点。")) {
                        let all = UserSettings.Strength.allCases
                        ForEach(Array(all.enumerated()), id: \.element.id) { index, strength in
                            let isSelected = selection == strength
                            Button {
                                if selection != strength {
                                    DSHaptics.selection()
                                    selection = strength
                                }
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: "gauge.with.dots.needle.67percent", tint: tint(for: strength))
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(t(title(for: strength)))
                                                .font(.body.weight(.medium))
                                                .foregroundStyle(Color(.label))
                                            if strength == .medium {
                                                Text(t("推荐"))
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(DSTheme.emerald)
                                                    .padding(.horizontal, 7)
                                                    .padding(.vertical, 2)
                                                    .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14)))
                                            }
                                        }
                                        Text(subtitle(for: strength))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                            .monospacedDigit()
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle())

                            if index < all.count - 1 {
                                SettingsHairlineDivider()
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("优选强度"))
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct CacheDurationSelectionView: View {
    var model: VPNModel
    @Binding var selection: SettingsView.CacheDurationOption
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func subtitle(for option: SettingsView.CacheDurationOption) -> LocalizedText {
        switch option {
        case .days3: return "适合频繁切换网络"
        case .days7: return "兼顾稳定与线路新鲜度"
        case .days14: return "适合长期固定网络"
        case .days30: return "减少重选频率"
        case .never: return "仅在手动重选时更新"
        }
    }


    private func cacheStatusCard(at now: Date) -> some View {
        let ratio = max(0, min(1, model.cacheRemainingRatio(at: now)))
        let statusText = model.cacheExpiryShortText(at: now)
        let nodeCount = model.cache?.results.count ?? 0

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                SettingsGlassBadge(systemName: "clock.fill", tint: .orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(t("当前缓存状态"))
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                    Text(nodeCount > 0 ? "\(t(statusText)) · \(t("已缓存")) \(nodeCount) \(t("条线路"))" : t(statusText))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.label))
                        .monospacedDigit()
                }
                Spacer()
            }

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.08))
                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: [.orange, .purple],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: min(geo.size.width, max(ratio > 0 ? 8 : 0, geo.size.width * ratio)))
                }
            }
            .frame(height: 5)
        }
        .padding(16)
        .background(SettingsBentoCardSurface())
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    TimelineView(.everyMinute) { context in
                        cacheStatusCard(at: context.date)
                    }

                    SettingsBentoSection(title: t("有效期设置")) {
                        let all = SettingsView.CacheDurationOption.allCases
                        ForEach(Array(all.enumerated()), id: \.element) { index, option in
                            let isSelected = selection == option
                            Button {
                                if selection != option {
                                    DSHaptics.selection()
                                    selection = option
                                }
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(t(LocalizedText(option.label)))
                                                .font(.body.weight(.medium))
                                                .foregroundStyle(Color(.label))
                                            if option == .days7 {
                                                Text(t("推荐"))
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(DSTheme.emerald)
                                                    .padding(.horizontal, 7)
                                                    .padding(.vertical, 2)
                                                    .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14)))
                                            }
                                        }
                                        Text(t(subtitle(for: option)))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle())

                            if index < all.count - 1 {
                                SettingsHairlineDivider(leading: 16)
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("缓存时长"))
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct SettingsBackGesture: UIViewControllerRepresentable {
    let edgeOnly: Bool

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIViewController(context: Context) -> Controller {
        let controller = Controller()
        controller.coordinator = context.coordinator
        controller.edgeOnly = edgeOnly
        return controller
    }

    func updateUIViewController(_ controller: Controller, context: Context) {
        controller.edgeOnly = edgeOnly
        controller.install()
    }

    static func dismantleUIViewController(_ controller: Controller, coordinator: Coordinator) {
        coordinator.restore()
    }

    final class Controller: UIViewController {
        weak var coordinator: Coordinator?
        var edgeOnly = false
        override func viewDidAppear(_ animated: Bool) { super.viewDidAppear(animated); install() }
        func install() {
            guard let navigation = navigationController else { return }
            coordinator?.install(on: navigation, edgeOnly: edgeOnly)
        }
    }

    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        private weak var navigation: UINavigationController?
        private weak var previousDelegate: (any UIGestureRecognizerDelegate)?
        private var edgeOnly = false
        private var installed = false

        func install(on navigation: UINavigationController, edgeOnly: Bool) {
            self.edgeOnly = edgeOnly
            if !installed || self.navigation !== navigation {
                restore()
                self.navigation = navigation
                previousDelegate = navigation.interactivePopGestureRecognizer?.delegate
                installed = true
            }
            navigation.interactivePopGestureRecognizer?.isEnabled = true
            navigation.interactivePopGestureRecognizer?.delegate = self
        }

        func restore() {
            guard installed else { return }
            navigation?.interactivePopGestureRecognizer?.delegate = previousDelegate
            navigation = nil
            previousDelegate = nil
            installed = false
        }

        func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
            guard let navigation,
                  navigation.viewControllers.count > 1,
                  navigation.topViewController?.navigationItem.hidesBackButton != true else { return false }
            guard edgeOnly, let view = gestureRecognizer.view else { return true }
            let x = gestureRecognizer.location(in: view).x
            return x <= 32 || x >= view.bounds.width - 32
        }
    }
}
