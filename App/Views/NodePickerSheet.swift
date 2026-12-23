import SwiftUI
import UIKit

struct NodePickerSheet: View {
    var model: VPNModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var copiedIP = false
    @State private var copyResetTask: Task<Void, Never>?
    @State private var expandedGLaDOSGroups: Set<String> = []
    @State private var gladosSearchQuery = ""
    @State private var gladosViewMode: GLaDOSPickerViewMode = .grouped

    private enum GLaDOSPickerViewMode: String, CaseIterable, Identifiable {
        case grouped = "分组"
        case fastest = "最快"
        var id: String { rawValue }
    }

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    // 1. Live Exit & Speed Summary Card (when connected)
                    if model.connected {
                        liveExitSummaryCard
                    }

                    // 1.5 Shared Inline Progress / Notice / Switch Error Banners
                    if model.scanning || model.measuring || (model.settings.protocolPreference == .glados && model.switching) {
                        HStack(spacing: 10) {
                            ProgressView().controlSize(.small)
                            Text(model.switching ? t("正在切换线路…") : t(model.message))
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .lineLimit(2)
                            Spacer()
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.10))
                        )
                    } else if let notice = model.nodeRefreshNotice, !notice.key.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(DSTheme.emerald)
                            Text(t(notice))
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.leading)
                            Spacer()
                            Button {
                                model.nodeRefreshNotice = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.secondary)
                            }
                            .accessibilityLabel(t("关闭"))
                            .buttonStyle(DSTactileButtonStyle())
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(DSTheme.emerald.opacity(isDark ? 0.18 : 0.10))
                        )
                    }

                    if let switchError = model.nodeSwitchError ?? (model.settings.protocolPreference == .glados ? model.gladosError : nil), !switchError.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(t(LocalizedText(switchError)))
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.leading)
                            Spacer()
                            Button {
                                model.nodeSwitchError = nil
                                model.gladosError = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.secondary)
                            }
                            .accessibilityLabel(t("关闭"))
                            .buttonStyle(DSTactileButtonStyle())
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(Color.orange.opacity(isDark ? 0.18 : 0.10))
                        )
                    }

                    if model.settings.protocolPreference == .glados {
                        gladosNodeSection
                    } else {
                    // 2. Automatic Selection Toggle Card
                    automaticToggleCard

                    // 4. Available Nodes Section
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 8) {
                            Text(t("可用线路"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Text(model.selected.kind.label)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(DSTheme.sapphire)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12)))
                            Spacer()
                            if !model.endpoints.isEmpty {
                                Text("\(model.endpoints.count) \(t("条"))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.horizontal, 4)

                        if model.endpoints.isEmpty {
                            emptyNodesCard
                        } else {
                            LazyVStack(spacing: 10) {
                                ForEach(Array(model.endpoints.enumerated()), id: \.element.id) { index, endpoint in
                                    nodeCard(for: endpoint, index: index)
                                }
                            }
                        }
                    }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 24)
            }
            .scrollIndicators(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(SettingsBentoBackground())
            .navigationTitle(t("选择线路"))
            .navigationBarTitleDisplayMode(.inline)
            .onDisappear {
                copyResetTask?.cancel()
                copyResetTask = nil
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(t("完成")) { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    if model.settings.protocolPreference == .glados {
                        HStack(spacing: 14) {
                            Button {
                                DSHaptics.tap()
                                Task { await model.measureGLaDOSNodes() }
                            } label: {
                                HStack(spacing: 4) {
                                    if model.gladosMeasuring {
                                        ProgressView()
                                            .controlSize(.mini)
                                            .tint(DSTheme.sapphire)
                                    } else {
                                        Image(systemName: "speedometer")
                                            .font(.caption.weight(.semibold))
                                    }
                                    Text(t(model.gladosMeasuring ? "测速中" : "测速"))
                                        .font(.subheadline.weight(.semibold))
                                }
                                .foregroundStyle(
                                    model.gladosMeasuring
                                        ? DSTheme.sapphire
                                        : (model.allGLaDOSNodes.isEmpty ? Color(.tertiaryLabel) : .primary)
                                )
                            }
                            .disabled(model.allGLaDOSNodes.isEmpty || model.isAnyTLSBusy)

                            NavigationLink {
                                GLaDOSSubscriptionsView(model: model)
                            } label: {
                                Image(systemName: "slider.horizontal.3")
                                    .font(.body)
                            }
                            .accessibilityLabel(t("节点与分组"))
                        }
                    } else {
                    Button {
                        DSHaptics.tap()
                        model.refreshFromNodePicker()
                    } label: {
                        let working = model.measuring || model.scanning
                        HStack(spacing: 4) {
                            if working {
                                ProgressView()
                                    .controlSize(.mini)
                                    .tint(DSTheme.sapphire)
                            } else {
                                Image(systemName: "speedometer")
                                    .font(.caption.weight(.semibold))
                            }
                            Text(t(working ? "测速中" : "测速"))
                                .font(.subheadline.weight(.semibold))
                        }
                        .foregroundStyle(working ? DSTheme.sapphire : .primary)
                    }
                    .disabled(!model.canRefreshFromNodePicker)
                    .accessibilityIdentifier("latencyTestButton")
                    }
                }
            }
        }
    }

    // MARK: - Live Exit Summary Card

    private var liveExitSummaryCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Text(t("当前出口"))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                if model.isRunningGLaDOS {
                    Image(systemName: "globe")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(DSTheme.sapphire)
                    Text(model.runningGLaDOSDisplayName ?? model.connectionLocation?.regionTitle(in: model.settings.language) ?? t("AnyTLS 专线"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                } else if let loc = model.connectionLocation {
                    Image(systemName: "globe")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(DSTheme.sapphire)
                    Text(loc.regionTitle(in: model.settings.language))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                } else {
                    Text(model.nodeName(model.displaySelected))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }
                Spacer()
                HStack(spacing: 5) {
                    Text(model.runningProtocolBadgeLabel)
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(DSTheme.emerald)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.18 : 0.12)))
                    Circle()
                        .fill(DSTheme.emerald)
                        .frame(width: 8, height: 8)
                }
            }

            if let ip = model.connectionLocation?.ip {
                HStack(spacing: 8) {
                    Text(verbatim: ip)
                        .font(.subheadline.weight(.medium).monospacedDigit())
                        .foregroundStyle(.primary)
                    Spacer()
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
                        HStack(spacing: 4) {
                            Image(systemName: copiedIP ? "checkmark.circle.fill" : "doc.on.doc")
                                .font(.caption)
                            Text(t(copiedIP ? "已复制" : "复制"))
                                .font(.caption2.weight(.medium))
                        }
                        .foregroundStyle(copiedIP ? DSTheme.emerald : DSTheme.sapphire)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            Capsule().fill((copiedIP ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.20 : 0.10))
                        )
                    }
                    .buttonStyle(DSTactileButtonStyle())
                }
            }

            Divider()

            HStack(spacing: 0) {
                summaryMetric(
                    title: t("延迟"),
                    value: model.connectionLatency.flatMap { $0 > 0 ? "\($0) ms" : nil } ?? "--",
                    color: model.connectionLatency.flatMap { $0 > 0 ? DSTheme.latencyColor($0) : nil } ?? .secondary
                )
                Divider().frame(height: 26)
                summaryMetric(
                    title: t("今日流量"),
                    value: model.settings.trafficStatsEnabled ? VPNModel.formatTraffic(model.todayTrafficBytes) : "--",
                    color: model.settings.trafficStatsEnabled ? .primary : .secondary
                )
                Divider().frame(height: 26)
                summaryMetric(
                    title: t("总流量"),
                    value: model.settings.trafficStatsEnabled ? VPNModel.formatTraffic(model.totalTrafficBytes) : "--",
                    color: model.settings.trafficStatsEnabled ? .primary : .secondary
                )
            }
        }
        .padding(16)
        .background(cardSurface(highlighted: false))
    }

    private func summaryMetric(title: String, value: String, color: Color) -> some View {
        VStack(spacing: 3) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(color)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity)
    }

    // MARK: - Automatic Toggle Card

    private var automaticToggleCard: some View {
        Toggle(isOn: Binding(
            get: { model.displayAutomatic },
            set: { enabled in
                if enabled {
                    DSHaptics.selection()
                    model.chooseAutomatic()
                } else if model.endpoints.contains(model.automaticEndpoint) {
                    model.chooseNode(model.automaticEndpoint)
                } else if let first = model.endpoints.first {
                    model.chooseNode(first)
                }
            }
        )) {
            VStack(alignment: .leading, spacing: 3) {
                Text(t("自动优选线路"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                if model.displayAutomatic, model.endpoints.contains(model.automaticEndpoint) {
                    Text("\(t("当前分配")): \(model.nodeName(model.automaticEndpoint))")
                        .font(.caption)
                        .foregroundStyle(DSTheme.sapphire)
                } else {
                    Text(t("点击下方任意线路可手动锁定并切换"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .tint(DSTheme.emerald)
        .disabled(model.nodeSwitchingUnavailable)
        .accessibilityIdentifier("automaticNode")
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
        .background(cardSurface(highlighted: false))
    }

    // MARK: - Node Card

    private func nodeCard(for endpoint: WARPEndpoint, index: Int) -> some View {
        let isSelected = !model.displayAutomatic && model.displaySelected == endpoint
        let isActiveAuto = model.displayAutomatic && model.automaticEndpoint == endpoint
        let isActive = isSelected || isActiveAuto
        let isSwitchingThis = model.switching && model.switchingTargetID == endpoint.id
        let knownLocation = model.location(for: endpoint)
        let probe = model.probeResult(for: endpoint)
        let probeSpeed = probe?.speedMbps

        return Button {
            DSHaptics.selection()
            model.chooseNode(endpoint)
            if !model.switching && model.nodeSwitchError == nil {
                dismiss()
            }
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        if isActive && !isSwitchingThis {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.footnote)
                                .foregroundStyle(DSTheme.sapphire)
                        }

                        Text(model.nodeName(endpoint))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)

                        if let loc = knownLocation {
                            Text(loc.regionTitle(in: model.settings.language))
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(isActive ? DSTheme.sapphire : .secondary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule().fill(
                                        isActive
                                            ? DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12)
                                            : Color(.tertiarySystemFill)
                                    )
                                )
                                .lineLimit(1)
                        }

                        if let probe, probe.isNearbyPoP {
                            Text(t("亚洲优选"))
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(DSTheme.emerald)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.20 : 0.12)))
                        } else if let probe, probe.isDetourPoP {
                            Text(t("跨洲绕路"))
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.orange)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.orange.opacity(isDark ? 0.20 : 0.12)))
                        }

                        if isSwitchingThis {
                            Text(t("切换中…"))
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(DSTheme.sapphire)
                        }
                    }

                    HStack(spacing: 6) {
                        if let ip = knownLocation?.ip, !ip.isEmpty {
                            Text(verbatim: ip)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        } else {
                            Text(t("待检测"))
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }

                        if let mbps = probeSpeed, mbps.isFinite {
                            Text("·")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                            Text(String(format: "%.1f Mbps", mbps))
                                .font(.caption2.weight(.medium).monospacedDigit())
                                .foregroundStyle(DSTheme.emerald)
                        }
                    }
                    .lineLimit(1)
                }

                Spacer(minLength: 8)

                if isSwitchingThis {
                    ProgressView()
                        .controlSize(.small)
                        .tint(DSTheme.sapphire)
                } else {
                    latencyPill(for: endpoint, index: index)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .contentShape(Rectangle())
            .background(cardSurface(highlighted: isActive || isSwitchingThis))
        }
        .buttonStyle(DSTactileButtonStyle())
        .disabled(model.nodeSwitchingUnavailable)
        .opacity(model.nodeSwitchingUnavailable && !isSwitchingThis ? 0.65 : 1.0)
        .accessibilityIdentifier("endpoint\(index)")
    }

    @ViewBuilder
    private func latencyPill(for endpoint: WARPEndpoint, index: Int) -> some View {
        let busy = model.testingNodeIDs.contains(endpoint.id)
        let latency = model.latency(for: endpoint)
        if busy {
            ProgressView().controlSize(.small).tint(DSTheme.sapphire)
        } else {
            let color = DSTheme.latencyColor(latency)
            let label = latency.map { $0 < 0 ? t("超时") : ($0 > 0 ? "\($0) ms" : "—") } ?? "—"
            Text(label)
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(color)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    Capsule()
                        .fill(color.opacity(isDark ? 0.20 : 0.12))
                )
                .accessibilityIdentifier("endpointLatency\(index)")
        }
    }

    private var emptyNodesCard: some View {
        HStack(spacing: 10) {
            if model.scanning {
                ProgressView().controlSize(.small)
                Text(t("正在智能优选最快线路…"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                Text(t("暂无可用线路，请点击右上角刷新"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(16)
        .background(cardSurface(highlighted: false))
    }

    private func cardSurface(highlighted: Bool) -> some View {
        RoundedRectangle(cornerRadius: 18, style: .continuous)
            .fill(isDark ? Color(white: 0.12) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(
                        highlighted
                            ? DSTheme.sapphire.opacity(isDark ? 0.85 : 0.75)
                            : (isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.05)),
                        lineWidth: highlighted ? 1.5 : 1
                    )
            )
    }

    private var gladosFilteredNodesByLatency: [AnyTLSNode] {
        let query = gladosSearchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base = model.allGLaDOSNodes.filter { node in
            guard !query.isEmpty else { return true }
            let grp = model.groupName(for: node).lowercased()
            return node.localizedDisplayName.lowercased().contains(query)
                || node.tag.lowercased().contains(query)
                || node.regionBadgeCode.lowercased().contains(query)
                || grp.contains(query)
        }
        return base.sorted { lhs, rhs in
            let lms = model.gladosLatenciesMs[lhs.id]
            let rms = model.gladosLatenciesMs[rhs.id]
            let lKey = lms.flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            let rKey = rms.flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            if lKey != rKey { return lKey < rKey }
            return lhs.localizedDisplayName < rhs.localizedDisplayName
        }
    }

    private func gladosRegionTint(_ code: String) -> Color {
        switch code {
        case "JP": return DSTheme.sapphire
        case "SG": return .teal
        case "HK": return .cyan
        case "US": return .indigo
        case "TW": return DSTheme.emerald
        case "KR": return .blue
        default: return .purple
        }
    }

    private func gladosGroupBadge(for group: AnyTLSNodeGroup) -> some View {
        let (label, tint): (String?, Color) = {
            if !group.isSystem { return (nil, .purple) }
            if let code = group.regionCode?.uppercased(), !code.isEmpty {
                let normalized = code == "UK" ? "GB" : code
                return (normalized, gladosRegionTint(normalized))
            }
            return (nil, Color(.systemGray))
        }()

        return ZStack {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(tint.opacity(isDark ? 0.22 : 0.13))
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(tint.opacity(isDark ? 0.40 : 0.22), lineWidth: 0.75)
                )
                .frame(width: 30, height: 30)

            if let label {
                Text(label)
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            } else {
                Image(systemName: group.isPendingGroup ? "tray.fill" : "folder.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            }
        }
    }

    private var gladosNodeSection: some View {
        let query = gladosSearchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        return VStack(alignment: .leading, spacing: 12) {
            if !model.allGLaDOSNodes.isEmpty {
                // Sleek Search + Grouped/Fastest Segmented Bar
                HStack(spacing: 8) {
                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        TextField(t("搜索节点、地区或分组…"), text: $gladosSearchQuery)
                            .font(.subheadline)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if !gladosSearchQuery.isEmpty {
                            Button {
                                gladosSearchQuery = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .accessibilityLabel(t("清除"))
                            .buttonStyle(DSTactileButtonStyle())
                        }
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 8)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(SettingsBentoColors.cardFill(isDark: isDark))
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(isDark ? Color.white.opacity(0.12) : Color.black.opacity(0.06), lineWidth: 0.75)
                            )
                    )

                    HStack(spacing: 2) {
                        ForEach(GLaDOSPickerViewMode.allCases) { mode in
                            let selected = gladosViewMode == mode
                            Button {
                                withAnimation(.spring(response: 0.22, dampingFraction: 0.86)) {
                                    gladosViewMode = mode
                                }
                            } label: {
                                Text(t(LocalizedText(mode.rawValue)))
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(selected ? Color(.label) : .secondary)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .background(
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .fill(selected ? (isDark ? Color.white.opacity(0.16) : Color(.systemBackground)) : Color.clear)
                                    )
                            }
                            .buttonStyle(DSTactileButtonStyle())
                        }
                    }
                    .padding(3)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
                    )
                }
            }

            HStack(spacing: 8) {
                Text(t(gladosViewMode == .fastest || !query.isEmpty ? "按延迟最快排列" : "AnyTLS 节点分组"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                if !model.allGLaDOSNodes.isEmpty {
                    Text(t(LocalizedText(model.activeGLaDOSSubscriptionRemark)))
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.purple)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.purple.opacity(isDark ? 0.20 : 0.12)))
                        .lineLimit(1)
                }
                Spacer()
                Text("\(model.gladosGroups.count) " + t("组") + " · \(model.allGLaDOSNodes.count) " + t("条"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 4)

            if model.allGLaDOSNodes.isEmpty {
                VStack(spacing: 12) {
                    Image(systemName: "antenna.radiowaves.left.and.right.slash")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text(t("暂无 GLaDOS AnyTLS 节点"))
                        .font(.subheadline.weight(.semibold))
                    Text(t("导入订阅链接或手动添加 AnyTLS 节点后即可作为主线路连接。"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    NavigationLink {
                        AnyTLSSubscriptionsManageView(model: model)
                    } label: {
                        Text(t("前往导入订阅"))
                            .font(.subheadline.weight(.semibold))
                            .padding(.horizontal, 18)
                            .padding(.vertical, 9)
                            .background(Capsule().fill(DSTheme.sapphire))
                            .foregroundStyle(.white)
                    }
                    .buttonStyle(DSTactileButtonStyle())
                }
                .frame(maxWidth: .infinity)
                .padding(24)
                .background(
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .fill(Color(.secondarySystemGroupedBackground))
                )
            } else if gladosViewMode == .fastest || !query.isEmpty {
                let nodes = gladosFilteredNodesByLatency
                if nodes.isEmpty {
                    Text(t("未找到匹配的节点"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(24)
                        .background(cardSurface(highlighted: false))
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(nodes.enumerated()), id: \.element.id) { idx, node in
                            if idx > 0 { Divider().padding(.leading, 48) }
                            gladosFlatNodeRow(node, showGroupSubtitle: true)
                        }
                    }
                    .background(cardSurface(highlighted: false))
                }
            } else {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(model.gladosSubscriptionSections) { subSec in
                        VStack(alignment: .leading, spacing: 10) {
                            if model.gladosSubscriptionSections.count > 1 {
                                Text(t(LocalizedText(subSec.title)))
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 4)
                            }
                            ForEach(subSec.groups) { section in
                                gladosGroupPickerCard(section)
                            }
                        }
                    }
                }
            }
        }
        .task {
            model.gladosError = nil
            model.nodeSwitchError = nil
            model.reloadGLaDOSState()
            if model.gladosLatenciesMs.isEmpty && !model.isAnyTLSBusy && model.isPhysicalNetworkSatisfied {
                await model.measureGLaDOSNodes()
            }
        }
    }

    private func gladosGroupPickerCard(_ section: VPNModel.GLaDOSGroupSection) -> some View {
        let group = section.group
        let isExpanded = expandedGLaDOSGroups.contains(group.id)
        let isGroupAutoSelected: Bool = {
            if case .groupAutoFastest(let gid) = model.gladosSelectionMode {
                return gid == group.id
            }
            return false
        }()
        let pinnedNode: AnyTLSNode? = {
            if case .pinnedNode(let nid) = model.gladosSelectionMode {
                return section.nodes.first(where: { $0.id == nid })
            }
            return nil
        }()
        let fastest = model.fastestNode(inGroupID: group.id)
        let boundRules = model.boundRuleNames(for: .group(id: group.id))
        let sortedNodes = section.nodes.sorted { lhs, rhs in
            let lms = model.gladosLatenciesMs[lhs.id]
            let rms = model.gladosLatenciesMs[rhs.id]
            let lKey = lms.flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            let rKey = rms.flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            if lKey != rKey { return lKey < rKey }
            return lhs.localizedDisplayName < rhs.localizedDisplayName
        }

        return VStack(spacing: 0) {
            // Decoupled tap zones: tapping the group header ONLY expands/collapses;
            // tapping the dedicated "自动最快 / 选最快" capsule selects group auto-fastest and dismisses.
            HStack(spacing: 10) {
                Button {
                    withAnimation(.spring(response: 0.24, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGLaDOSGroups.remove(group.id)
                        } else {
                            expandedGLaDOSGroups.insert(group.id)
                        }
                    }
                } label: {
                    HStack(spacing: 10) {
                        gladosGroupBadge(for: group)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text("\(t(LocalizedText(group.name))) · \(section.nodes.count) " + t("条"))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)

                                if let firstRule = boundRules.first {
                                    Text(firstRule)
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.purple)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1.5)
                                        .background(Capsule().fill(Color.purple.opacity(isDark ? 0.22 : 0.12)))
                                        .lineLimit(1)
                                }
                            }

                            if let pinned = pinnedNode {
                                Text(t("已指定：") + pinned.localizedDisplayName)
                                    .font(.caption2)
                                    .foregroundStyle(DSTheme.emerald)
                                    .lineLimit(1)
                            } else if let best = fastest {
                                let msSuffix = best.latencyMs.flatMap { $0 > 0 ? " · \($0) ms" : nil } ?? ""
                                Text(t(isGroupAutoSelected ? "自动最快：" : "最快：") + best.node.localizedDisplayName + msSuffix)
                                    .font(.caption2)
                                    .foregroundStyle(isGroupAutoSelected ? DSTheme.sapphire : .secondary)
                                    .lineLimit(1)
                            } else if model.gladosMeasuring {
                                Text(t("正在测速…"))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Spacer(minLength: 4)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(DSTactileButtonStyle())

                // Dedicated Auto-Fastest Capsule Button (prevents accidental expand mis-taps)
                Button {
                    DSHaptics.selection()
                    model.selectGLaDOSGroupAutoFastest(group.id)
                    if !model.switching && model.nodeSwitchError == nil && model.gladosError == nil {
                        dismiss()
                    }
                } label: {
                    Text(t(isGroupAutoSelected ? "自动最快" : "选最快"))
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(isGroupAutoSelected ? DSTheme.sapphire : Color(.secondaryLabel))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            Capsule()
                                .fill(isGroupAutoSelected
                                      ? DSTheme.sapphire.opacity(isDark ? 0.24 : 0.14)
                                      : (isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill)))
                        )
                }
                .buttonStyle(DSTactileButtonStyle())
                .disabled(model.nodeSwitchingUnavailable || section.nodes.isEmpty)

                Button {
                    withAnimation(.spring(response: 0.24, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGLaDOSGroups.remove(group.id)
                        } else {
                            expandedGLaDOSGroups.insert(group.id)
                        }
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(6)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel(t(isExpanded ? "收起分组" : "展开分组"))
                .buttonStyle(DSTactileButtonStyle())
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            if isExpanded {
                LazyVStack(spacing: 0) {
                    ForEach(sortedNodes) { node in
                        Divider().padding(.leading, 44)
                        gladosFlatNodeRow(node, showGroupSubtitle: false)
                    }
                }
            }
        }
        .background(cardSurface(highlighted: isGroupAutoSelected || pinnedNode != nil))
    }

    private func gladosFlatNodeRow(_ node: AnyTLSNode, showGroupSubtitle: Bool) -> some View {
        let isSelected: Bool = {
            if case .pinnedNode(let nid) = model.gladosSelectionMode {
                return nid == node.id
            }
            return false
        }()
        let isSwitchingThis = model.switching && model.switchingTargetID == node.id
        let ms = model.gladosLatenciesMs[node.id]

        return Button {
            DSHaptics.selection()
            model.selectGLaDOSNode(node)
            if !model.switching && model.nodeSwitchError == nil && model.gladosError == nil {
                dismiss()
            }
        } label: {
            HStack(spacing: 10) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.body)
                    .foregroundStyle(isSelected ? DSTheme.emerald : Color(.tertiaryLabel))

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(node.localizedDisplayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if node.isFixedIP {
                            Text(t("固定IP"))
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(DSTheme.emerald)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14)))
                        }
                        if node.trafficMultiplier.isFinite && node.trafficMultiplier > 1.0 {
                            Text("\(Int(min(node.trafficMultiplier, 999)))×")
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.orange)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(Color.orange.opacity(isDark ? 0.22 : 0.14)))
                        }
                    }
                    if showGroupSubtitle {
                        Text(t(LocalizedText(model.groupName(for: node))))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                if isSwitchingThis {
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.mini).tint(DSTheme.sapphire)
                        Text(t("切换中"))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(DSTheme.sapphire)
                    }
                } else if let ms {
                    let label = ms < 0 ? t("超时") : "\(ms) ms"
                    Text(label)
                        .font(.caption2.weight(.semibold).monospacedDigit())
                        .foregroundStyle(ms < 0 ? .secondary : DSTheme.latencyColor(ms))
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
        .disabled(model.nodeSwitchingUnavailable)
        .opacity(model.nodeSwitchingUnavailable && !isSwitchingThis ? 0.65 : 1.0)
    }
}
