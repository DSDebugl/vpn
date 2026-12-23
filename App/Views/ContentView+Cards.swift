import SwiftUI

extension ContentView {
    // MARK: - Helper: Frosted Icon Badge & Account Pill

    private func glassIconBadge(systemName: String, tint: Color) -> some View {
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

    private var accountBadgeMeta: (label: String, tint: Color) {
        if model.settings.accountMode == .personal {
            if let acct = model.personalAccount, acct.isRegistered {
                return ("个人账号", DSTheme.sapphire)
            }
            return ("未登录", .orange)
        }
        return ("免费账号", DSTheme.sapphire)
    }

    // MARK: - Card 2: Full-Width Current Node Card

    var currentNodeCard: some View {
        let isGLaDOS = model.settings.protocolPreference == .glados
        let gladosNode = model.activeGLaDOSNode
        let activeEndpoint = model.displayAutomatic ? model.automaticEndpoint : model.displaySelected
        let knownLoc = isGLaDOS ? nil : model.location(for: activeEndpoint)
        let badge: (label: String, tint: Color) = isGLaDOS ? (model.activeGLaDOSSubscriptionRemark, DSTheme.emerald) : accountBadgeMeta

        let anytlsReadiness = model.anytlsReadiness
        let anytlsNeedsImport = isGLaDOS && !anytlsReadiness.hasUsableNodes

        return Button {
            if anytlsNeedsImport {
                path.append(.anytlsManage)
            } else {
                showingNodePicker = true
            }
        } label: {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text(t("当前线路"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    HStack(spacing: 4) {
                        Image(systemName: "person.fill")
                            .font(.system(size: 9, weight: .semibold))
                        Text(t(LocalizedText(badge.label)))
                            .font(.system(size: 10, weight: .semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(isDark ? badge.tint.opacity(0.95) : badge.tint)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(
                        Capsule()
                            .fill(badge.tint.opacity(isDark ? 0.18 : 0.10))
                            .overlay(
                                Capsule()
                                    .strokeBorder(badge.tint.opacity(isDark ? 0.35 : 0.20), lineWidth: 0.75)
                            )
                    )

                    Spacer(minLength: 4)
                    if !isGLaDOS && model.displayAutomatic {
                        Text(t("自动优选"))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(DSTheme.sapphire)
                    } else if isGLaDOS {
                        if case .groupAutoFastest = model.gladosSelectionMode {
                            Text(t("分组自动最快"))
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(DSTheme.sapphire)
                        } else {
                            Text("AnyTLS")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(DSTheme.emerald)
                        }
                    }
                }

                HStack(spacing: 12) {
                    ZStack {
                        Circle()
                            .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.12))
                            .overlay(
                                Circle()
                                    .strokeBorder(DSTheme.sapphire.opacity(isDark ? 0.36 : 0.20), lineWidth: 0.75)
                            )
                            .frame(width: 38, height: 38)
                        Image(systemName: "globe")
                            .font(.body.weight(.medium))
                            .foregroundStyle(DSTheme.sapphire)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            if isGLaDOS {
                                let emptyTitle: LocalizedText = anytlsReadiness == .empty ? "未导入 AnyTLS 订阅" : "当前订阅暂无可用节点"
                                Text(gladosNode?.localizedDisplayName ?? t(emptyTitle))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                            } else {
                                Text(
                                    model.endpoints.isEmpty
                                        ? t("暂无可用线路")
                                        : model.nodeName(activeEndpoint)
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                            }

                            if let loc = knownLoc {
                                Text(loc.regionTitle(in: model.settings.language))
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(DSTheme.sapphire)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(
                                        Capsule()
                                            .fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12))
                                            .overlay(
                                                Capsule()
                                                    .strokeBorder(DSTheme.sapphire.opacity(isDark ? 0.34 : 0.18), lineWidth: 0.6)
                                            )
                                    )
                                    .lineLimit(1)
                            }
                        }

                        if isGLaDOS {
                            if let gladosNode {
                                Text(verbatim: "\(gladosNode.server):\(gladosNode.port)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            } else {
                                let emptySubtitle: LocalizedText = {
                                    switch anytlsReadiness {
                                    case .empty: return "点击导入订阅链接或单条节点"
                                    case .remoteEmpty: return "点击管理订阅或点右上角重新拉取"
                                    case .localEmpty: return "请检查订阅内容或取消隐藏节点"
                                    case .localOnlyReady, .remoteReady: return "点击导入 AnyTLS 订阅或选择节点"
                                    }
                                }()
                                Text(t(emptySubtitle))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        } else if model.endpoints.isEmpty {
                            Text(t(model.scanning ? "正在准备优选节点…" : "点击查看或刷新节点"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else if let ip = knownLoc?.ip, !ip.isEmpty {
                            Text(verbatim: ip)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else {
                            Text(t("连接后获取 IP"))
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 6)

                    HStack(spacing: 4) {
                        Text(t(anytlsNeedsImport ? (anytlsReadiness == .empty ? "导入订阅" : "管理订阅") : "切换线路"))
                            .font(.caption.weight(.medium))
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                    }
                    .foregroundStyle(isDark ? Color.white.opacity(0.86) : .primary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.07) : Color(.tertiarySystemFill))
                            .overlay(
                                Capsule()
                                    .strokeBorder(isDark ? Color.white.opacity(0.14) : Color.black.opacity(0.06), lineWidth: 0.75)
                            )
                    )
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .contentShape(Rectangle())
            .background(cardSurface(cornerRadius: 20))
        }
        .buttonStyle(DSTactileButtonStyle())
        .accessibilityIdentifier("nodePickerButton")
    }

    // MARK: - Card 3: Unified Protocol Segmented Track Card

    var protocolBentoCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(t("连接协议"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                Text(protocolTraitText(model.settings.protocolPreference))
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.06) : Color(.tertiarySystemFill))
                            .overlay(
                                Capsule()
                                    .strokeBorder(isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.04), lineWidth: 0.75)
                            )
                    )
            }

            HStack(spacing: 8) {
                // Left Track: CloudFare (自动 / AWG / WG)
                HStack(spacing: 2) {
                    ForEach([UserSettings.ProtocolPreference.auto, .awg, .wg]) { pref in
                        let isSelected = model.settings.protocolPreference == pref
                        Button {
                            guard !isSelected, model.canChangeProtocol else { return }
                            DSHaptics.selection()
                            withAnimation(.spring(response: 0.26, dampingFraction: 0.84)) {
                                model.selectProtocolPreference(pref)
                            }
                        } label: {
                            Text(protocolShortLabel(pref))
                                .font(.caption.weight(isSelected ? .semibold : .medium))
                                .foregroundStyle(isSelected ? .white : .secondary)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 7)
                                .background {
                                    if isSelected {
                                        protocolActiveCapsule
                                            .matchedGeometryEffect(id: "protocolActivePill", in: protocolSwitchNamespace)
                                    }
                                }
                        }
                        .buttonStyle(DSTactileButtonStyle())
                        .disabled(!model.canChangeProtocol)
                    }
                }
                .padding(3)
                .frame(maxWidth: .infinity)
                .background(protocolTrackCapsule)

                // Right Track: Active AnyTLS Subscription
                let isAnyTLSSelected = model.settings.protocolPreference == .glados
                Button {
                    guard !isAnyTLSSelected, model.canChangeProtocol else { return }
                    DSHaptics.selection()
                    withAnimation(.spring(response: 0.26, dampingFraction: 0.84)) {
                        model.selectProtocolPreference(.glados)
                    }
                } label: {
                    Text(t(LocalizedText(model.activeGLaDOSSubscriptionRemark)))
                        .font(.caption.weight(isAnyTLSSelected ? .semibold : .medium))
                        .foregroundStyle(isAnyTLSSelected ? .white : .secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                        .padding(.horizontal, 10)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 7)
                        .background {
                            if isAnyTLSSelected {
                                protocolActiveCapsule
                                    .transition(.opacity.combined(with: .scale(scale: 0.96)))
                            }
                        }
                }
                .buttonStyle(DSTactileButtonStyle())
                .disabled(!model.canChangeProtocol)
                .padding(3)
                .frame(minWidth: 100, idealWidth: 124, maxWidth: 132)
                .background(protocolTrackCapsule)
            }
            .opacity(model.canChangeProtocol ? 1.0 : 0.65)
            .accessibilityIdentifier("protocolPreferencePicker")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(cardSurface(cornerRadius: 20))
    }

    private var protocolActiveCapsule: some View {
        Capsule()
            .fill(
                isDark
                    ? LinearGradient(
                        colors: [DSTheme.sapphire.opacity(0.85), DSTheme.sapphire.opacity(0.55)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                    : LinearGradient(
                        colors: [DSTheme.sapphire, DSTheme.sapphire],
                        startPoint: .top,
                        endPoint: .bottom
                    )
            )
            .overlay(
                Capsule()
                    .strokeBorder(
                        isDark ? Color.white.opacity(0.32) : Color.clear,
                        lineWidth: 0.75
                    )
            )
            .shadow(color: DSTheme.sapphire.opacity(0.24), radius: 4, y: 1)
    }

    private var protocolTrackCapsule: some View {
        Capsule()
            .fill(isDark ? Color.white.opacity(0.06) : Color(.tertiarySystemFill))
            .overlay(
                Capsule()
                    .strokeBorder(isDark ? Color.white.opacity(0.09) : Color.black.opacity(0.04), lineWidth: 0.75)
            )
    }

    // MARK: - Card 4A: Routing Mode Bento Card

    var routingModeBentoCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                glassIconBadge(systemName: "line.3.horizontal.decrease.circle.fill", tint: DSTheme.sapphire)
                Text(t("路由模式"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
            }

            HStack(spacing: 2) {
                routingSegment(mode: .split, title: t("分流"))
                routingSegment(mode: .global, title: t("全局"))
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
            .sensoryFeedback(.selection, trigger: model.settings.routing.mode)
            .accessibilityIdentifier("routingModeButton")

            Text(t(model.settings.routing.mode == .split ? "国内直连 · 海外加速" : "全流量加密转发"))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(cardSurface(cornerRadius: 20))
    }

    func routingSegment(mode: RoutingMode, title: String) -> some View {
        let isSelected = model.settings.routing.mode == mode
        return Button {
            guard !isSelected else { return }
            withAnimation(.spring(response: 0.26, dampingFraction: 0.84)) {
                model.selectRoutingMode(mode)
            }
        } label: {
            Text(title)
                .font(.caption2.weight(isSelected ? .semibold : .medium))
                .foregroundStyle(isSelected ? (isDark ? .white : .primary) : .secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background {
                    if isSelected {
                        Capsule()
                            .fill(
                                isDark
                                    ? LinearGradient(
                                        colors: [DSTheme.sapphire.opacity(0.85), DSTheme.sapphire.opacity(0.55)],
                                        startPoint: .top,
                                        endPoint: .bottom
                                    )
                                    : LinearGradient(
                                        colors: [Color(.systemBackground), Color(.systemBackground)],
                                        startPoint: .top,
                                        endPoint: .bottom
                                    )
                            )
                            .overlay(
                                Capsule()
                                    .strokeBorder(
                                        isDark ? Color.white.opacity(0.32) : Color.black.opacity(0.05),
                                        lineWidth: 0.75
                                    )
                            )
                            .shadow(color: Color.black.opacity(isDark ? 0.20 : 0.10), radius: 3, y: 1)
                            .matchedGeometryEffect(id: "routingActivePill", in: routingSwitchNamespace)
                    }
                }
                .contentShape(Capsule())
        }
        .buttonStyle(DSTactileButtonStyle())
    }

    // MARK: - Card 4B: Auto Failover Bento Card (Strictly Aligned with Routing Card)

    var autoFailoverBentoCard: some View {
        let binding = Binding<Bool>(
            get: { model.settings.autoFailover },
            set: { enabled in
                var value = model.settings
                value.autoFailover = enabled
                do { try model.applySettings(value) } catch { model.fail(error) }
            }
        )
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                glassIconBadge(
                    systemName: "checkmark.shield.fill",
                    tint: model.settings.autoFailover ? DSTheme.emerald : Color(.systemGray3)
                )
                Text(t("断流自切"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }

            HStack(spacing: 6) {
                Text(t(model.settings.autoFailover ? "自动护航" : "已关闭"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(model.settings.autoFailover ? .primary : .secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                Spacer(minLength: 4)
                Toggle(t("断流自切"), isOn: binding)
                    .labelsHidden()
                    .tint(DSTheme.emerald)
                    .accessibilityIdentifier("autoFailoverSwitch")
            }

            let anytlsInsufficientForFailover = model.settings.protocolPreference == .glados
                && model.settings.autoFailover
                && model.allGLaDOSNodes.count < 2
            Text(t(anytlsInsufficientForFailover ? "导入 ≥2 个节点后生效" : (model.settings.autoFailover ? "断线自动切换节点" : "固定当前所选线路")))
                .font(.caption2)
                .foregroundStyle(anytlsInsufficientForFailover ? Color(.tertiaryLabel) : .secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(cardSurface(cornerRadius: 20))
    }

    // MARK: - Telemetry Cell & Bottom 2-Column Cards

    var heroTrafficTelemetryTile: some View {
        let enabled = model.settings.trafficStatsEnabled
        let total = model.todayTrafficBytes
        let downloadRatio: Double = total > 0 ? Double(model.todayRxBytes) / Double(total) : 0.5
        let tileFill = isDark ? Color.white.opacity(0.06) : Color(red: 0.961, green: 0.969, blue: 0.984)
        let tileStroke = isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.04)
        let dotColor: Color = !enabled ? Color(.tertiaryLabel) : (model.connected ? DSTheme.emerald : DSTheme.sapphire)

        return NavigationLink {
            TrafficStatsView(model: model)
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .center, spacing: 5) {
                    HeroTrafficLiveDot(color: dotColor, pulsing: model.connected && enabled)
                    Text(t("今日流量"))
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    HStack(spacing: 3) {
                        Text(enabled ? VPNModel.formatTraffic(total) : "--")
                            .font(.subheadline.weight(.bold).monospacedDigit())
                            .foregroundStyle(enabled ? .primary : Color(.secondaryLabel))
                            .contentTransition(.numericText())
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(Color(.tertiaryLabel))
                    }
                }

                TrafficRatioBar(
                    downloadRatio: downloadRatio,
                    hasData: enabled && total > 0,
                    height: 5,
                    isDark: isDark,
                    uploadFirst: true
                )

                if enabled {
                    HStack(spacing: 6) {
                        HStack(spacing: 2) {
                            Text("↑")
                                .foregroundStyle(DSTheme.emerald)
                            Text(VPNModel.formatCompactTraffic(model.todayTxBytes))
                                .foregroundStyle(DSTheme.emerald)
                                .contentTransition(.numericText())
                        }
                        Spacer(minLength: 6)
                        HStack(spacing: 2) {
                            Text("↓")
                                .foregroundStyle(DSTheme.sapphire)
                            Text(VPNModel.formatCompactTraffic(model.todayRxBytes))
                                .foregroundStyle(DSTheme.sapphire)
                                .contentTransition(.numericText())
                        }
                    }
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                } else {
                    Text(t("已暂停统计 · 点击前往开启"))
                        .font(.caption2)
                        .foregroundStyle(Color(.tertiaryLabel))
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(tileFill)
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .strokeBorder(tileStroke, lineWidth: 0.6)
                    )
            )
        }
        .buttonStyle(HeroTelemetryPressStyle())
        .simultaneousGesture(TapGesture().onEnded {
            DSHaptics.tap()
        })
    }

    var trafficStatsBentoCard: some View {
        let summary = model.configuredTrafficSummary
        let periodLabel = t(LocalizedText(model.settings.trafficDisplayPeriod.label))
        let enabled = model.settings.trafficStatsEnabled

        return NavigationLink {
            TrafficStatsView(model: model)
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    glassIconBadge(systemName: "chart.bar.fill", tint: DSTheme.sapphire)
                    Text(t("流量统计"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Color(.tertiaryLabel))
                }

                Spacer(minLength: 0)

                if enabled {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(VPNModel.formatTraffic(summary.totalBytes))
                            .font(.subheadline.weight(.bold).monospacedDigit())
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        Text(periodLabel)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                Capsule()
                                    .fill(isDark ? Color.white.opacity(0.07) : Color(.systemGray5))
                                    .overlay(
                                        Capsule()
                                            .strokeBorder(isDark ? Color.white.opacity(0.10) : Color.clear, lineWidth: 0.6)
                                    )
                            )
                            .lineLimit(1)
                    }

                    TrafficRatioBar(
                        downloadRatio: summary.downloadRatio,
                        hasData: summary.totalBytes > 0,
                        height: 4,
                        isDark: isDark
                    )

                    Text("↓ \(VPNModel.formatTraffic(summary.rxBytes)) · ↑ \(VPNModel.formatTraffic(summary.txBytes))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                } else {
                    Text(t("已暂停统计"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Text(t("点击查看或开启"))
                        .font(.caption2)
                        .foregroundStyle(Color(.tertiaryLabel))
                        .lineLimit(1)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 124, alignment: .leading)
            .padding(14)
            .background(cardSurface(cornerRadius: 20))
        }
        .buttonStyle(DSTactileButtonStyle(scale: 0.975))
        .accessibilityIdentifier("trafficStatsCard")
    }

    @ViewBuilder
    var nodeCacheBentoCard: some View {
        if model.settings.protocolPreference == .glados {
            anytlsNodeBentoCard
        } else {
            warpNodeCacheBentoCard
        }
    }

    private func anytlsMeasureButton(totalCount: Int) -> some View {
        let working = model.isAnyTLSWorking
        let stage = model.gladosRefreshProgress.stage
        let buttonTitle: LocalizedText = {
            if stage == .fetching || stage == .parsing || model.gladosImporting { return "更新中" }
            if stage == .measuring || model.gladosMeasuring { return "测速中" }
            return "测速"
        }()
        let isDisabledEmpty = totalCount == 0 && !working
        let textColor: Color = isDisabledEmpty
            ? Color(.tertiaryLabel)
            : (working ? DSTheme.sapphire : (isDark ? Color.white.opacity(0.82) : DSTheme.sapphire))
        let fillColor: Color = isDisabledEmpty
            ? (isDark ? Color.white.opacity(0.04) : Color(.tertiarySystemFill))
            : (working
                ? DSTheme.sapphire.opacity(isDark ? 0.22 : 0.14)
                : (isDark ? Color.white.opacity(0.07) : DSTheme.sapphire.opacity(0.10)))
        let strokeColor: Color = isDisabledEmpty
            ? (isDark ? Color.white.opacity(0.06) : Color.black.opacity(0.05))
            : (working
                ? DSTheme.sapphire.opacity(0.45)
                : (isDark ? Color.white.opacity(0.12) : DSTheme.sapphire.opacity(0.20)))

        return Button {
            model.startAnyTLSMeasureFromHome()
        } label: {
            HStack(spacing: 3) {
                if working {
                    ProgressView()
                        .controlSize(.mini)
                        .tint(DSTheme.sapphire)
                }
                Text(t(buttonTitle))
                    .font(.caption2.weight(.semibold))
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .foregroundStyle(textColor)
            .padding(.horizontal, 7)
            .padding(.vertical, 3.5)
            .background(
                Capsule()
                    .fill(fillColor)
                    .overlay(Capsule().strokeBorder(strokeColor, lineWidth: 0.75))
            )
            .animation(.easeInOut(duration: 0.2), value: working)
        }
        .buttonStyle(DSTactileButtonStyle(scale: 0.95))
        .disabled(totalCount == 0 || working)
    }

    private var anytlsNodeBentoCard: some View {
        let totalCount = model.allGLaDOSNodes.count
        let measuredCount = model.allGLaDOSNodes.filter { (model.gladosLatenciesMs[$0.id] ?? -1) > 0 }.count
        let progress = model.gladosRefreshProgress
        let ratio: Double = {
            if progress.isActive {
                if progress.stage == .measuring, progress.totalCount > 0 {
                    return max(0.12, Double(progress.measuredCount) / Double(progress.totalCount))
                }
                return max(0.15, progress.fraction)
            }
            return totalCount > 0 ? Double(measuredCount) / Double(totalCount) : 0
        }()
        let fastestFooter: LocalizedText = {
            if progress.stage == .fetching { return "正在拉取订阅…" }
            if progress.stage == .parsing { return "已解析 \(totalCount) 条节点…" }
            if progress.stage == .measuring {
                let denom = max(totalCount, progress.totalCount)
                if let bestMs = progress.bestLatencyMs {
                    return "已测 \(progress.measuredCount)/\(denom) · 最快 \(bestMs) ms"
                }
                return "已测 \(progress.measuredCount)/\(denom)"
            }
            if model.gladosMeasuring { return "正在并发测速…" }
            if case .groupAutoFastest(let gid) = model.gladosSelectionMode,
               let best = model.fastestNode(inGroupID: gid),
               let ms = best.latencyMs {
                return "当前分组最快 \(ms) ms"
            }
            if let active = model.activeGLaDOSNode,
               let ms = model.gladosLatenciesMs[active.id], ms > 0 {
                return "当前节点延迟 \(ms) ms"
            }
            return totalCount > 0 ? "点击右上角测速评估延迟" : "点击导入订阅或节点"
        }()

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                glassIconBadge(systemName: "server.rack", tint: .purple)
                Text(t(LocalizedText(model.activeGLaDOSSubscriptionTitle)))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                Spacer(minLength: 4)
                anytlsMeasureButton(totalCount: totalCount)
            }

            Spacer(minLength: 0)

            Text(totalCount > 0 ? "\(totalCount) \(t("条可用节点"))" : t("暂未导入节点"))
                .font(.subheadline.weight(.bold).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)

            GeometryReader { geo in
                let width = max(0, geo.size.width)
                let fillWidth = ratio > 0 ? max(6, width * CGFloat(min(1.0, ratio))) : 0
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                    if fillWidth > 0 {
                        Capsule()
                            .fill(
                                LinearGradient(
                                    colors: [Color.purple.opacity(0.95), DSTheme.emerald.opacity(0.85)],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                            )
                            .frame(width: fillWidth)
                            .animation(.easeInOut(duration: 0.24), value: ratio)
                    }
                }
            }
            .frame(height: 4)

            Text(t(fastestFooter))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: 124, alignment: .leading)
        .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .background(cardSurface(cornerRadius: 20))
        .accessibilityAddTraits(totalCount == 0 ? .isButton : [])
        .onTapGesture {
            if totalCount == 0 {
                DSHaptics.tap()
                path.append(.anytlsManage)
            }
        }
    }

    private var warpNodeCacheBentoCard: some View {
        TimelineView(.everyMinute) { context in
            let ratio = model.cacheRemainingRatio(at: context.date)
            let expiringSoon = model.isCacheExpiringSoon(at: context.date)
            let barTint: Color = expiringSoon ? .orange : Color.purple

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 5) {
                    glassIconBadge(systemName: "clock.arrow.trianglehead.counterclockwise.rotate.90", tint: .purple)
                    Text(t("节点缓存"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                    Spacer(minLength: 2)
                    Button {
                        DSHaptics.tap()
                        if model.connected && model.isIncludeAllNetworksActive {
                            model.refreshFromHomeCard()
                        } else {
                            activeHomeAlert = .reselectNodes
                        }
                    } label: {
                        HStack(spacing: 3) {
                            if model.scanning {
                                ProgressView()
                                    .controlSize(.mini)
                                    .tint(DSTheme.sapphire)
                            }
                            Text(t(model.scanning ? "优选中" : "重选"))
                                .font(.caption2.weight(.semibold))
                                .lineLimit(1)
                        }
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(model.scanning ? DSTheme.sapphire : (isDark ? Color.white.opacity(0.82) : DSTheme.sapphire))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3.5)
                        .background(
                            Capsule()
                                .fill(model.scanning
                                      ? DSTheme.sapphire.opacity(isDark ? 0.22 : 0.14)
                                      : (isDark ? Color.white.opacity(0.07) : DSTheme.sapphire.opacity(0.10)))
                                .overlay(
                                    Capsule()
                                        .strokeBorder(
                                            model.scanning
                                                ? DSTheme.sapphire.opacity(0.45)
                                                : (isDark ? Color.white.opacity(0.12) : DSTheme.sapphire.opacity(0.20)),
                                            lineWidth: 0.75
                                        )
                                )
                        )
                        .animation(.easeInOut(duration: 0.2), value: model.scanning)
                    }
                    .buttonStyle(DSTactileButtonStyle(scale: 0.95))
                    .disabled(!model.canOptimize || model.scanning)
                }

                Spacer(minLength: 0)

                Text("\(model.endpoints.count) \(t("条可用节点"))")
                    .font(.subheadline.weight(.bold).monospacedDigit())
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                GeometryReader { geo in
                    let width = max(0, geo.size.width)
                    let fillWidth = ratio > 0 ? max(6, width * CGFloat(ratio)) : 0
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                        if fillWidth > 0 {
                            Capsule()
                                .fill(
                                    LinearGradient(
                                        colors: expiringSoon
                                            ? [Color.orange.opacity(0.90), Color.yellow.opacity(0.80)]
                                            : [Color.purple.opacity(0.95), Color(red: 0.74, green: 0.44, blue: 1.0)],
                                        startPoint: .leading,
                                        endPoint: .trailing
                                    )
                                )
                                .frame(width: fillWidth)
                        }
                    }
                }
                .frame(height: 4)

                Text(t(model.cacheExpiryShortText(at: context.date)))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(expiringSoon ? barTint : .secondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, minHeight: 124, alignment: .leading)
            .padding(14)
            .background(cardSurface(cornerRadius: 20))
        }
    }

    func protocolShortLabel(_ pref: UserSettings.ProtocolPreference) -> String {
        switch pref {
        case .auto: return t("自动")
        case .awg: return "AWG"
        case .wg: return "WG"
        case .glados: return "AnyTLS"
        }
    }

    func protocolTraitText(_ pref: UserSettings.ProtocolPreference) -> String {
        switch pref {
        case .auto: return t("双协议择优")
        case .awg: return t("抗干扰混淆")
        case .wg: return t("标准轻量")
        case .glados: return t("AnyTLS 专线")
        }
    }
}


private struct HeroTelemetryPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .animation(.easeOut(duration: 0.16), value: configuration.isPressed)
    }
}

private struct HeroTrafficLiveDot: View {
    let color: Color
    let pulsing: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var pulse = false

    private var shouldAnimate: Bool {
        pulsing && !reduceMotion && scenePhase == .active
    }

    var body: some View {
        ZStack {
            if shouldAnimate {
                Circle()
                    .fill(color.opacity(0.35))
                    .frame(width: 10, height: 10)
                    .scaleEffect(pulse ? 1.35 : 0.75)
                    .opacity(pulse ? 0.0 : 0.75)
            }
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
        }
        .frame(width: 10, height: 10)
        .onAppear {
            syncPulseAnimation()
        }
        .onChange(of: pulsing) { _, _ in
            syncPulseAnimation()
        }
        .onChange(of: scenePhase) { _, _ in
            syncPulseAnimation()
        }
        .onChange(of: reduceMotion) { _, _ in
            syncPulseAnimation()
        }
    }

    private func syncPulseAnimation() {
        pulse = false
        guard shouldAnimate else { return }
        withAnimation(.easeInOut(duration: 1.4).repeatForever(autoreverses: false)) {
            pulse = true
        }
    }
}

struct HeroLatencyTelemetryTile: View {
    @Bindable var model: VPNModel
    let displayLatency: Int?
    let isDark: Bool
    let t: (LocalizedText) -> String
    var onOpenNodePicker: (() -> Void)? = nil

    @State private var isProbing = false
    @State private var probeTask: Task<Void, Never>?
    @State private var probeToken = UUID()

    var body: some View {
        let validLatency = displayLatency.flatMap { $0 > 0 ? $0 : nil }
        let activeProbing = isProbing || model.scanning || model.isAnyTLSWorking
        let anytlsEmptyDisabled = !model.connected && model.settings.protocolPreference == .glados && !model.anytlsReadiness.canMeasure
        let tint = anytlsEmptyDisabled ? Color(.tertiaryLabel) : (validLatency.map { DSTheme.latencyColor($0) } ?? Color(.secondaryLabel))
        let qualityText: String = {
            if activeProbing { return t("测速中") }
            if anytlsEmptyDisabled {
                return t(model.anytlsReadiness == .empty ? "待导入" : "未就绪")
            }
            return t(DSTheme.latencyQualityLabel(validLatency))
        }()
        let pillTint = activeProbing ? DSTheme.sapphire : tint
        let tileFill = isDark ? Color.white.opacity(0.06) : Color(red: 0.961, green: 0.969, blue: 0.984)
        let tileStroke = activeProbing
            ? DSTheme.sapphire.opacity(isDark ? 0.65 : 0.48)
            : (isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.04))
        let tileStrokeWidth: CGFloat = activeProbing ? 1.2 : 0.6

        Button {
            if model.connected {
                guard !isProbing, !model.switching else { return }
                DSHaptics.tap()
                isProbing = true
                let token = UUID()
                probeToken = token
                let startedConnectedAt = model.connectedAt
                let startedNodeID = model.runtimeState?.gladosNodeID ?? model.activeGLaDOSNode?.id
                let startedEndpoint = model.runtimeState?.endpoint ?? model.selected
                let startedIsGLaDOS = model.isRunningGLaDOS
                probeTask?.cancel()
                probeTask = Task { @MainActor in
                    defer {
                        if probeToken == token {
                            isProbing = false
                            probeTask = nil
                        }
                    }
                    if let trace = try? await model.verifyCurrentTunnel(minimumTimeout: 5, allowFallback: true) {
                        guard !Task.isCancelled,
                              probeToken == token,
                              model.connected,
                              !model.switching,
                              model.connectedAt == startedConnectedAt,
                              model.isRunningGLaDOS == startedIsGLaDOS else { return }
                        if startedIsGLaDOS {
                            let currentNodeID = model.runtimeState?.gladosNodeID ?? model.activeGLaDOSNode?.id
                            guard currentNodeID == startedNodeID else { return }
                        } else {
                            let currentEndpoint = model.runtimeState?.endpoint ?? model.selected
                            guard currentEndpoint == startedEndpoint else { return }
                        }
                        withAnimation(.spring(response: 0.42, dampingFraction: 0.8)) {
                            model.connectionLatency = trace.milliseconds
                            if let loc = trace.location {
                                model.connectionLocation = loc
                            }
                            if startedIsGLaDOS, let nodeID = startedNodeID {
                                model.gladosLatenciesMs[nodeID] = trace.milliseconds
                            }
                        }
                    }
                }
            } else if model.settings.protocolPreference == .glados {
                guard model.anytlsReadiness.canMeasure else { return }
                if !model.isAnyTLSWorking {
                    model.startAnyTLSMeasureFromHome()
                }
            } else if model.canOptimize && !model.scanning {
                model.refreshFromHomeCard()
            } else if !model.scanning {
                onOpenNodePicker?()
            }
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 4) {
                    Image(systemName: "bolt.fill")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(pillTint)
                    Text(t(model.connected ? "延迟" : "最优延迟"))
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    Text(qualityText)
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(pillTint)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(
                            Capsule()
                                .fill(pillTint.opacity(isDark ? 0.20 : 0.12))
                        )
                        .lineLimit(1)
                }

                HStack(alignment: .center, spacing: 6) {
                    Text(validLatency.map { "\($0) ms" } ?? "--")
                        .font(.headline.weight(.bold).monospacedDigit())
                        .foregroundStyle(validLatency != nil ? tint : Color(.secondaryLabel))
                        .contentTransition(.numericText())
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)

                    Spacer(minLength: 2)

                    MiniLatencyGaugeView(
                        latencyMS: validLatency,
                        isProbing: activeProbing,
                        tint: tint,
                        isDark: isDark
                    )
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 10)
            .frame(minWidth: 118, maxWidth: 136, maxHeight: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(tileFill)
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .strokeBorder(tileStroke, lineWidth: tileStrokeWidth)
                            .animation(.easeInOut(duration: 0.24), value: activeProbing)
                    )
            )
        }
        .buttonStyle(HeroTelemetryPressStyle())
        .disabled(anytlsEmptyDisabled)
        .accessibilityIdentifier("connectionLatency")
        .onDisappear {
            probeToken = UUID()
            probeTask?.cancel()
            probeTask = nil
            isProbing = false
        }
        .onChange(of: model.connected) { _, isConn in
            if !isConn {
                probeToken = UUID()
                probeTask?.cancel()
                probeTask = nil
                isProbing = false
            }
        }
        .onChange(of: model.switching) { _, isSwitching in
            if isSwitching {
                probeToken = UUID()
                probeTask?.cancel()
                probeTask = nil
                isProbing = false
            }
        }
        .onChange(of: model.activeGLaDOSNode?.id) { _, _ in
            probeToken = UUID()
            probeTask?.cancel()
            probeTask = nil
            isProbing = false
        }
        .onChange(of: model.selected.id) { _, _ in
            probeToken = UUID()
            probeTask?.cancel()
            probeTask = nil
            isProbing = false
        }
    }
}

private struct MiniLatencyGaugeView: View {
    let latencyMS: Int?
    let isProbing: Bool
    let tint: Color
    let isDark: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var sweepAngle: Double = 0

    private var shouldAnimateSweep: Bool {
        isProbing && !reduceMotion && scenePhase == .active
    }

    private var fillFraction: CGFloat {
        guard let ms = latencyMS, ms > 0 else { return 0 }
        if ms < 120 {
            let norm = max(0, min(1, Double(120 - ms) / 100.0))
            return CGFloat(0.78 + norm * 0.17)
        } else if ms < 250 {
            let norm = max(0, min(1, Double(250 - ms) / 130.0))
            return CGFloat(0.50 + norm * 0.25)
        } else {
            let norm = max(0, min(1, Double(600 - min(ms, 600)) / 350.0))
            return CGFloat(0.18 + norm * 0.26)
        }
    }

    var body: some View {
        ZStack {
            // 270-degree open-bottom track
            Circle()
                .trim(from: 0, to: 0.75)
                .stroke(
                    isDark ? Color.white.opacity(0.12) : Color(.systemGray4).opacity(0.55),
                    style: StrokeStyle(lineWidth: 4.0, lineCap: .round)
                )
                .rotationEffect(.degrees(135))

            // Subtle tick dots along the 270-degree arc
            ForEach(0..<5, id: \.self) { idx in
                Circle()
                    .fill(isDark ? Color.white.opacity(0.22) : Color(.systemGray3).opacity(0.7))
                    .frame(width: 2, height: 2)
                    .offset(x: 12.5)
                    .rotationEffect(.degrees(135.0 + Double(idx) * 67.5))
            }

            if isProbing {
                Circle()
                    .trim(from: 0, to: 0.28)
                    .stroke(
                        AngularGradient(
                            colors: [DSTheme.sapphire.opacity(0.1), DSTheme.cyan, DSTheme.sapphire],
                            center: .center
                        ),
                        style: StrokeStyle(lineWidth: 4.0, lineCap: .round)
                    )
                    .rotationEffect(.degrees(sweepAngle))
            } else if fillFraction > 0 {
                Circle()
                    .trim(from: 0, to: 0.75 * fillFraction)
                    .stroke(tint, style: StrokeStyle(lineWidth: 4.0, lineCap: .round))
                    .rotationEffect(.degrees(135))
                    .shadow(color: tint.opacity(0.32), radius: 2.5, x: 0, y: 0)
                    .animation(.spring(response: 0.45, dampingFraction: 0.78), value: fillFraction)
            }

            Image(systemName: "bolt.fill")
                .font(.system(size: 10.5, weight: .bold))
                .foregroundStyle(isProbing ? DSTheme.sapphire : (latencyMS != nil ? tint : Color(.tertiaryLabel)))
                .scaleEffect(shouldAnimateSweep ? 1.1 : 1.0)
                .animation(shouldAnimateSweep ? .easeInOut(duration: 0.6).repeatForever(autoreverses: true) : .default, value: shouldAnimateSweep)
        }
        .frame(width: 34, height: 34)
        .onAppear {
            syncSweepAnimation()
        }
        .onChange(of: isProbing) { _, _ in
            syncSweepAnimation()
        }
        .onChange(of: scenePhase) { _, _ in
            syncSweepAnimation()
        }
        .onChange(of: reduceMotion) { _, _ in
            syncSweepAnimation()
        }
    }

    private func syncSweepAnimation() {
        if shouldAnimateSweep {
            sweepAngle = 0
            withAnimation(.linear(duration: 0.95).repeatForever(autoreverses: false)) {
                sweepAngle = 360
            }
        } else {
            sweepAngle = 0
        }
    }
}