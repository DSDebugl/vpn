import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct NetworkAndResolverView: View {
    var model: VPNModel

    @State private var validationError: String?
    @State private var showExcludedPoPSheet = false
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var resolverSubtitle: String {
        if model.settings.doNotSetDNS { return t("保留系统 DNS") }
        let selectedID = model.settings.selectedDNSID
        if selectedID == "adguard" { return t("AdGuard 去广告加密") }
        if selectedID == "google" { return t("Google 加密解析") }
        if let entry = model.settings.customDNSEntries.first(where: { $0.id.uuidString == selectedID }) {
            return entry.name
        }
        let trimmed = model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return t("自动无日志加密 (Quad9)") }
        if trimmed.contains("adguard") { return t("AdGuard 去广告加密") }
        if trimmed.contains("dns.google") { return t("Google 加密解析") }
        if let first = trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "," }).first {
            let text = String(first)
            if let host = URLComponents(string: text)?.host, !host.isEmpty { return host }
            return text
        }
        return trimmed
    }

    private var isDefaultResolver: Bool {
        !model.settings.doNotSetDNS && model.settings.selectedDNSID == "quad9" && model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection(title: t("DNS 与网络")) {
                        NavigationLink {
                            ResolverSettingsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "server.rack", tint: .teal)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(t("解析服务器"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(resolverSubtitle)
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 8)
                                Text(t(model.settings.doNotSetDNS ? "系统" : (isDefaultResolver ? "默认" : "自定义")))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                Image(systemName: "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(Color(.tertiaryLabel))
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(DSTactileButtonStyle())
                        .accessibilityIdentifier("resolverRow")

                        SettingsHairlineDivider()

                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "globe", tint: .pink)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(t("网络类型"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                if model.active && model.settings.addressFamily != model.effectiveSettings.addressFamily {
                                    Text(t("将于断开重连后生效"))
                                        .font(.caption)
                                        .foregroundStyle(.orange)
                                }
                            }
                            Spacer(minLength: 8)
                            HStack(spacing: 2) {
                                ForEach(IPAddressFamily.allCases) { family in
                                    let selected = model.settings.addressFamily == family
                                    Button {
                                        guard model.canChangeProtocol, model.settings.addressFamily != family else { return }
                                        DSHaptics.selection()
                                        var value = model.settings
                                        value.addressFamily = family
                                        apply(value)
                                    } label: {
                                        Text(family.label)
                                            .font(.caption.weight(selected ? .semibold : .regular))
                                            .foregroundStyle(selected ? .white : Color(.secondaryLabel))
                                            .padding(.horizontal, 12)
                                            .padding(.vertical, 6)
                                            .background(
                                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                    .fill(selected ? DSTheme.sapphire : Color.clear)
                                            )
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(DSTactileButtonStyle())
                                    .disabled(!model.canChangeProtocol)
                                }
                            }
                            .padding(3)
                            .background(
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
                            )
                            .opacity(model.canChangeProtocol ? 1 : 0.45)
                            .accessibilityIdentifier("addressFamilyPicker")
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                        SettingsHairlineDivider()

                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "bolt.shield.fill", tint: DSTheme.emerald)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(t("断网自动重连"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Text(t("切网或系统回收后自动重连，无需打开应用"))
                                    .font(.caption)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(2)
                            }
                            Spacer(minLength: 8)
                            Toggle(t("断网自动重连"), isOn: Binding(
                                get: { model.settings.onDemandEnabled },
                                set: { enabled in
                                    var value = model.settings
                                    value.onDemandEnabled = enabled
                                    apply(value)
                                }
                            ))
                            .labelsHidden()
                            .tint(DSTheme.sapphire)
                            .accessibilityIdentifier("onDemandToggle")
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                    }

                    SettingsBentoSection(title: t("AnyTLS 转发策略")) {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "waveform.path.ecg", tint: .indigo)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(t("视频与 UDP 转发方式"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(t("切换后立即生效，无需重新连接"))
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                }
                                Spacer(minLength: 4)
                            }

                            HStack(spacing: 2) {
                                ForEach(UserSettings.AnyTLSQUICPolicy.allCases) { policy in
                                    let isSelected = model.settings.anytlsQUICPolicy == policy
                                    Button {
                                        guard model.settings.anytlsQUICPolicy != policy else { return }
                                        DSHaptics.selection()
                                        var value = model.settings
                                        value.anytlsQUICPolicy = policy
                                        apply(value)
                                    } label: {
                                        Text(t(LocalizedText(policy.shortLabel)))
                                            .font(.caption.weight(isSelected ? .semibold : .regular))
                                            .foregroundStyle(isSelected ? .white : Color(.secondaryLabel))
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 7)
                                            .background(
                                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                    .fill(isSelected ? DSTheme.sapphire : Color.clear)
                                            )
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(DSTactileButtonStyle())
                                }
                            }
                            .padding(3)
                            .background(
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
                            )
                            .accessibilityIdentifier("anytlsQUICPolicyPicker")

                            Text(t(LocalizedText(model.settings.anytlsQUICPolicy.detailDescription)))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                    }

                    SettingsBentoSection(title: t("WARP / AWG 优选")) {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "shield.lefthalf.filled", tint: .teal)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(t("AWG 伪装首包"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(t(model.active ? "已连接，切换后将在重新连接时生效" : "默认 DNS 即可；运营商限速时可切换其它伪装首包"))
                                        .font(.caption)
                                        .foregroundStyle(model.active ? Color.orange : Color(.secondaryLabel))
                                }
                                Spacer(minLength: 4)
                            }
                            HStack(spacing: 2) {
                                ForEach(UserSettings.AWGI1Preset.allCases) { preset in
                                    let isSelected = model.settings.awgI1Preset == preset
                                    Button {
                                        guard model.settings.awgI1Preset != preset else { return }
                                        DSHaptics.selection()
                                        var value = model.settings
                                        value.awgI1Preset = preset
                                        apply(value)
                                    } label: {
                                        Text(t(LocalizedText(preset.shortLabel)))
                                            .font(.caption.weight(isSelected ? .semibold : .medium))
                                            .lineLimit(1)
                                            .minimumScaleFactor(0.8)
                                            .foregroundStyle(isSelected ? Color(.label) : Color(.secondaryLabel))
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 7)
                                            .background(
                                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                                    .fill(isSelected ? (isDark ? Color.white.opacity(0.16) : Color.white) : Color.clear)
                                            )
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(3)
                            .background(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.05))
                            )
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                        SettingsBentoDivider()

                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "globe.asia.australia.fill", tint: .blue)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(t("出口地区偏好"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Text(t("优先匹配目标地区低延迟节点"))
                                    .font(.caption)
                                    .foregroundStyle(Color(.secondaryLabel))
                            }
                            Spacer(minLength: 8)
                            Menu {
                                ForEach(UserSettings.PoPPreference.allCases) { pref in
                                    Button {
                                        guard model.settings.popPreference != pref else { return }
                                        DSHaptics.selection()
                                        var value = model.settings
                                        value.popPreference = pref
                                        apply(value)
                                    } label: {
                                        if model.settings.popPreference == pref {
                                            Label(t(LocalizedText(pref.shortLabel)), systemImage: "checkmark")
                                        } else {
                                            Text(t(LocalizedText(pref.shortLabel)))
                                        }
                                    }
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Text(t(LocalizedText(model.settings.popPreference.shortLabel)))
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(DSTheme.sapphire)
                                    Image(systemName: "chevron.up.chevron.down")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(DSTheme.sapphire.opacity(0.8))
                                }
                            }
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                        SettingsBentoDivider()

                        Button {
                            DSHaptics.selection()
                            showExcludedPoPSheet = true
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "mappin.slash", tint: .orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(t("排除出口节点"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(excludedPoPSummaryText)
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 8)
                                Image(systemName: "chevron.right")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(Color(.tertiaryLabel))
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                        .accessibilityIdentifier("excludedPoPButton")
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("网络与解析"))
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showExcludedPoPSheet) {
            ExcludedPoPPickerSheet(
                language: model.settings.language,
                selectedCodes: model.settings.excludedPoPCodes,
                discoveredCodes: discoveredPoPCodes
            ) { updated in
                var value = model.settings
                value.excludedPoPCodes = UserSettings.PoPCatalog.sanitizeExcludedPoPs(updated)
                apply(value)
            }
        }
        .alert(
            t("设置提示"),
            isPresented: Binding(
                get: { validationError != nil },
                set: { if !$0 { validationError = nil } }
            )
        ) {
            Button(t("好")) { validationError = nil }
        } message: {
            Text(validationError.map { t(LocalizedText($0)) } ?? "")
        }
    }

    private var excludedPoPSummaryText: String {
        let codes = model.settings.excludedPoPCodes
        guard !codes.isEmpty else { return t("未设置") }
        let preview = codes.prefix(3).joined(separator: ", ")
        let suffix = codes.count > 3 ? "…" : ""
        return "\(t("已排除")) \(codes.count) · \(preview)\(suffix)"
    }

    private var discoveredPoPCodes: [String] {
        var extra = Set<String>()
        if let cache = model.cache {
            for r in cache.results {
                if let c = r.normalizedColo, !UserSettings.PoPCatalog.knownCodes.contains(c) {
                    extra.insert(c)
                }
            }
        }
        for m in model.measurements.values {
            if let raw = m.exitColo?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
               raw.count == 3, !UserSettings.PoPCatalog.knownCodes.contains(raw) {
                extra.insert(raw)
            }
        }
        if let loc = model.connectionLocation?.colo.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
           loc.count == 3, !UserSettings.PoPCatalog.knownCodes.contains(loc) {
            extra.insert(loc)
        }
        return extra.sorted()
    }

    private func apply(_ value: UserSettings) {
        guard value != model.settings else { return }
        do { try model.applySettings(value) } catch { validationError = error.localizedDescription }
    }
}

private struct ExcludedPoPPickerSheet: View {
    let language: UserSettings.AppLanguage
    let discoveredCodes: [String]
    let onCommit: ([String]) -> Void

    @State private var selected: Set<String>
    @Environment(\.dismiss) private var dismiss

    init(
        language: UserSettings.AppLanguage,
        selectedCodes: [String],
        discoveredCodes: [String],
        onCommit: @escaping ([String]) -> Void
    ) {
        self.language = language
        self.discoveredCodes = discoveredCodes
        self.onCommit = onCommit
        _selected = State(initialValue: Set(UserSettings.PoPCatalog.sanitizeExcludedPoPs(selectedCodes)))
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: language) }

    private var allEuropeSelected: Bool {
        UserSettings.PoPCatalog.europeCodes.allSatisfy { selected.contains($0) }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 10) {
                        Button {
                            DSHaptics.selection()
                            if allEuropeSelected {
                                for c in UserSettings.PoPCatalog.europeCodes { selected.remove(c) }
                            } else {
                                for c in UserSettings.PoPCatalog.europeCodes where selected.count < 24 {
                                    selected.insert(c)
                                }
                            }
                        } label: {
                            Label(
                                t(allEuropeSelected ? "取消排除欧洲" : "一键排除欧洲"),
                                systemImage: allEuropeSelected ? "checkmark.circle.fill" : "globe.europe.africa"
                            )
                            .font(.subheadline.weight(.medium))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(DSTheme.sapphire.opacity(0.14)))
                            .foregroundStyle(DSTheme.sapphire)
                        }
                        .buttonStyle(.plain)

                        Button {
                            DSHaptics.selection()
                            selected.removeAll()
                        } label: {
                            Text(t("清空"))
                                .font(.subheadline.weight(.medium))
                                .padding(.horizontal, 16)
                                .padding(.vertical, 8)
                                .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color(.secondarySystemFill)))
                                .foregroundStyle(selected.isEmpty ? Color(.tertiaryLabel) : Color(.label))
                        }
                        .buttonStyle(.plain)
                        .disabled(selected.isEmpty)
                    }
                    .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 8, trailing: 16))
                } footer: {
                    Text(t("选中的地区节点在优选与自动切换时会被尽量避开；若所有可用节点均在排除列表中，仍会兜底连接以防断网。"))
                }

                if !discoveredCodes.isEmpty {
                    Section(t("近期检测到")) {
                        ForEach(discoveredCodes, id: \.self) { code in
                            popRow(code: code, city: code)
                        }
                    }
                }

                ForEach(UserSettings.PoPCatalog.groups) { group in
                    Section(t(LocalizedText(group.title))) {
                        ForEach(group.items) { item in
                            popRow(code: item.code, city: t(LocalizedText(item.cityName)))
                        }
                    }
                }
            }
            .navigationTitle(t("排除出口节点"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("完成")) {
                        onCommit(selected.sorted())
                        dismiss()
                    }
                    .fontWeight(.semibold)
                }
            }
        }
    }

    @ViewBuilder
    private func popRow(code: String, city: String) -> some View {
        let isExcluded = selected.contains(code)
        Button {
            DSHaptics.selection()
            if isExcluded {
                selected.remove(code)
            } else if selected.count < 24 {
                selected.insert(code)
            }
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(city == code ? code : "\(city) · \(code)")
                        .font(.body)
                        .foregroundStyle(Color(.label))
                }
                Spacer()
                Image(systemName: isExcluded ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isExcluded ? Color.orange : Color(.tertiaryLabel))
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

struct DiagnosticsView: View {
    var model: VPNModel
    @State private var report: String?
    @State private var attributedReport: NSAttributedString?
    @State private var document: DiagnosticsDocument?
    @State private var exporting = false
    @State private var exportError: String?
    @State private var copied = false
    @State private var copyResetTask: Task<Void, Never>?
    @State private var hasLogs = false
    @State private var clearing = false
    @State private var cleared = false
    @State private var confirmClearLogs = false
    @State private var clearTask: Task<Void, Never>?
    @State private var clearResetTask: Task<Void, Never>?
    @State private var clearEpoch = 0
    @State private var clearCompletedNonce = 0
    @State private var scrollToBottomNonce = 0
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    private var isDark: Bool { colorScheme == .dark }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var connectionStatusLabel: String {
        if model.connected { return t("已连接") }
        if model.active { return t("连接中") }
        return t("未连接")
    }

    private var connectionStatusTint: Color {
        if model.connected { return DSTheme.emerald }
        if model.active { return .orange }
        return Color(.secondaryLabel)
    }

    private var scrollButtonBackground: Color {
        DSTheme.sapphire.opacity(isDark ? 0.14 : 0.10)
    }

    private var clearButtonForeground: Color {
        if cleared { return DSTheme.emerald }
        return hasLogs ? .red : Color(.tertiaryLabel)
    }

    private var clearButtonBackground: Color {
        let base: Color = cleared ? DSTheme.emerald : (hasLogs ? .red : Color(.secondaryLabel))
        let alpha: Double
        if isDark {
            alpha = (hasLogs || cleared) ? 0.14 : 0.08
        } else {
            alpha = (hasLogs || cleared) ? 0.10 : 0.06
        }
        return base.opacity(alpha)
    }

    private var copyButtonForeground: Color {
        copied ? DSTheme.emerald : DSTheme.sapphire
    }

    private var copyButtonBackground: Color {
        copyButtonForeground.opacity(isDark ? 0.14 : 0.10)
    }

    private var logHeaderBackground: Color {
        isDark ? Color.white.opacity(0.035) : Color.black.opacity(0.025)
    }

    private var logDividerColor: Color {
        isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.07)
    }

    private var overviewSection: some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            Text(t("运行概览"))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 6)

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                overviewTile(
                    title: t("内核引擎"),
                    value: "Rust V4",
                    icon: "cpu",
                    tint: DSTheme.sapphire
                )
                overviewTile(
                    title: t("当前状态"),
                    value: connectionStatusLabel,
                    icon: "antenna.radiowaves.left.and.right",
                    tint: connectionStatusTint
                )
                overviewTile(
                    title: t("协议与网络"),
                    value: "\(model.runningProtocolBadgeLabel) · \(t(LocalizedText(model.effectiveSettings.addressFamily.label)))",
                    icon: "network",
                    tint: .teal
                )
                overviewTile(
                    title: model.settings.protocolPreference == .glados ? t("AnyTLS 节点") : t("缓存状态"),
                    value: model.settings.protocolPreference == .glados
                        ? "\(model.allGLaDOSNodes.count) \(t("条线路"))"
                        : "\(model.cache?.results.count ?? 0) \(t("条线路"))",
                    icon: model.settings.protocolPreference == .glados ? "server.rack" : "clock.fill",
                    tint: .orange
                )
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var scrollLogButton: some View {
        Button {
            DSHaptics.tap()
            scrollToBottomNonce += 1
        } label: {
            Image(systemName: "arrow.down.to.line")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(DSTheme.sapphire)
                .frame(width: 30, height: 30)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(scrollButtonBackground)
                )
        }
        .buttonStyle(DSTactileButtonStyle(scale: 0.92))
        .accessibilityLabel(t("滚动到底部"))
        .accessibilityIdentifier("diagnosticScrollToBottomButton")
    }

    private var copyLogButton: some View {
        Button {
            DSHaptics.success()
            let text = report ?? model.diagnosticsOverview
            UIPasteboard.general.setItems(
                [[UTType.utf8PlainText.identifier: text]],
                options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)]
            )
            copied = true
            copyResetTask?.cancel()
            copyResetTask = Task {
                try? await Task.sleep(for: .seconds(1.5))
                guard !Task.isCancelled else { return }
                copied = false
            }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(copyButtonForeground)
                .frame(width: 30, height: 30)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(copyButtonBackground)
                )
        }
        .buttonStyle(DSTactileButtonStyle(scale: 0.92))
        .accessibilityLabel(t(copied ? "已复制" : "复制全部"))
        .accessibilityIdentifier("diagnosticCopyButton")
    }

    private var exportLogButton: some View {
        Button {
            DSHaptics.tap()
            document = DiagnosticsDocument(text: report ?? model.diagnosticsOverview)
            exporting = true
        } label: {
            Image(systemName: "square.and.arrow.up")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(DSTheme.sapphire)
                .frame(width: 30, height: 30)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(scrollButtonBackground)
                )
        }
        .buttonStyle(DSTactileButtonStyle(scale: 0.92))
        .accessibilityLabel(t("导出为文件"))
        .accessibilityIdentifier("diagnosticExportButton")
    }

    private var clearLogButton: some View {
        Button {
            guard !cleared, hasLogs else { return }
            confirmClearLogs = true
        } label: {
            Image(systemName: cleared ? "checkmark" : "trash")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(clearButtonForeground)
                .frame(width: 30, height: 30)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(clearButtonBackground)
                )
        }
        .buttonStyle(DSTactileButtonStyle(scale: 0.92))
        .disabled(clearing || !hasLogs || cleared)
        .accessibilityLabel(t(cleared ? "已清除" : "清除"))
        .accessibilityIdentifier("diagnosticClearButton")
    }

    private var logToolbarHeader: some View {
        HStack(spacing: 7) {
            HStack(spacing: 7) {
                Circle()
                    .fill(connectionStatusTint)
                    .frame(width: 7, height: 7)
                Text(t("实时日志"))
                    .font(.footnote.weight(.semibold))
                    .tracking(0.2)
                    .foregroundStyle(Color(.label))
            }
            Spacer()
            scrollLogButton
            copyLogButton
            exportLogButton
            clearLogButton
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(logHeaderBackground)
    }

    private var liveLogCard: some View {
        VStack(spacing: 0) {
            logToolbarHeader

            Rectangle()
                .fill(logDividerColor)
                .frame(height: 0.5)

            DiagnosticsTextView(
                rawText: report ?? model.diagnosticsOverview,
                attributedText: attributedReport,
                scrollToBottomNonce: scrollToBottomNonce,
                clearCompletedNonce: clearCompletedNonce
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .clipShape(RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous))
        .background(SettingsBentoCardSurface())
        .frame(maxWidth: .infinity, minHeight: 160, maxHeight: .infinity)
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                overviewSection
                liveLogCard
            }
            .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
            .padding(.top, SettingsBentoMetrics.topPadding)
            .padding(.bottom, SettingsBentoMetrics.bottomPadding)
        }
        .navigationTitle(t("连接诊断"))
        .navigationBarTitleDisplayMode(.inline)
        .fileExporter(
            isPresented: $exporting,
            document: document,
            contentType: .plainText,
            defaultFilename: "DSVPN-Diagnostics"
        ) { result in
            if case .failure(let error) = result { exportError = error.localizedDescription }
        }
        .alert(
            t("导出诊断失败"),
            isPresented: Binding(get: { exportError != nil }, set: { if !$0 { exportError = nil } })
        ) {
            Button(t("好")) { exportError = nil }
        } message: {
            Text(exportError ?? "")
        }
        .alert(
            t("清除全部诊断日志？"),
            isPresented: $confirmClearLogs
        ) {
            Button(t("取消"), role: .cancel) {}
            Button(t("清除日志"), role: .destructive) {
                clearTask?.cancel()
                clearTask = Task { await performClearLogs() }
            }
        } message: {
            Text(t("将清空主程序、优选与隧道的历史日志，不影响当前连接与节点缓存。"))
        }
        .task(id: scenePhase == .active) {
            guard scenePhase == .active else { return }
            while !Task.isCancelled {
                let epoch = clearEpoch
                let snapshot = await model.diagnosticsReport()
                let logsPresent = await model.hasDiagnosticsLogs()
                guard !Task.isCancelled else { return }
                if epoch == clearEpoch {
                    if snapshot != report || attributedReport == nil {
                        let palette = DiagnosticsLogPalette.current()
                        let styled = await DiagnosticsLogFormatter.formatAsync(snapshot, palette: palette)
                        guard !Task.isCancelled else { return }
                        if epoch == clearEpoch {
                            report = snapshot
                            attributedReport = styled
                        }
                    }
                    hasLogs = logsPresent
                }
                do { try await Task.sleep(for: .seconds(3)) }
                catch { return }
            }
        }
        .task(id: dynamicTypeSize) {
            let currentText = report ?? model.diagnosticsOverview
            let epoch = clearEpoch
            let palette = DiagnosticsLogPalette.current()
            let styled = await DiagnosticsLogFormatter.formatAsync(currentText, palette: palette)
            guard !Task.isCancelled else { return }
            if epoch == clearEpoch, currentText == (report ?? model.diagnosticsOverview) {
                attributedReport = styled
            }
        }
        .onDisappear {
            copyResetTask?.cancel()
            clearTask?.cancel()
            clearResetTask?.cancel()
        }
    }

    private func performClearLogs() async {
        guard !clearing else { return }
        clearing = true
        clearEpoch += 1
        defer { clearing = false }
        let snapshot = await model.clearDiagnosticsLogs()
        let remaining = await model.hasDiagnosticsLogs()
        guard !Task.isCancelled else { return }
        let palette = DiagnosticsLogPalette.current()
        let styled = await DiagnosticsLogFormatter.formatAsync(snapshot, palette: palette)
        guard !Task.isCancelled else { return }
        report = snapshot
        attributedReport = styled
        clearCompletedNonce += 1
        hasLogs = remaining
        cleared = true
        DSHaptics.success()
        clearResetTask?.cancel()
        clearResetTask = Task {
            try? await Task.sleep(for: .seconds(1.6))
            guard !Task.isCancelled else { return }
            cleared = false
        }
    }

    private func overviewTile(title: String, value: String, icon: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                SettingsGlassBadge(systemName: icon, tint: tint, size: 24, cornerRadius: 7, iconSize: 11)
                Text(title)
                    .font(.caption)
                    .foregroundStyle(Color(.secondaryLabel))
                Spacer()
            }
            Text(value)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Color(.label))
                .lineLimit(1)
                .monospacedDigit()
        }
        .padding(14)
        .background(SettingsBentoCardSurface())
    }
}

private struct DiagnosticsLogPalette: @unchecked Sendable {
    let regularFont: UIFont
    let semiboldFont: UIFont
    let baseColor: UIColor
    let keyColor: UIColor
    let timestampColor: UIColor
    let dividerColor: UIColor
    let successColor: UIColor
    let warningColor: UIColor
    let errorColor: UIColor

    @MainActor
    static func current() -> DiagnosticsLogPalette {
        let metrics = UIFontMetrics(forTextStyle: .caption2)
        return DiagnosticsLogPalette(
            regularFont: metrics.scaledFont(for: .monospacedSystemFont(ofSize: 11.5, weight: .regular)),
            semiboldFont: metrics.scaledFont(for: .monospacedSystemFont(ofSize: 11.5, weight: .semibold)),
            baseColor: .secondaryLabel,
            keyColor: .label,
            timestampColor: .tertiaryLabel,
            dividerColor: UIColor(DSTheme.sapphire),
            successColor: UIColor(DSTheme.emerald),
            warningColor: .systemOrange,
            errorColor: .systemRed
        )
    }
}

private struct SendableAttributedText: @unchecked Sendable {
    let value: NSAttributedString
}

private enum DiagnosticsLogFormatter {
    static func formatAsync(_ text: String, palette: DiagnosticsLogPalette) async -> NSAttributedString {
        let box = await Task.detached(priority: .userInitiated) {
            SendableAttributedText(value: format(text, palette: palette))
        }.value
        return box.value
    }

    static func format(_ text: String, palette: DiagnosticsLogPalette) -> NSAttributedString {
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 3.5
        paragraph.paragraphSpacing = 2.0
        paragraph.lineBreakMode = .byCharWrapping
        paragraph.alignment = .left
        paragraph.baseWritingDirection = .leftToRight

        let baseAttributes: [NSAttributedString.Key: Any] = [
            .font: palette.regularFont,
            .foregroundColor: palette.baseColor,
            .paragraphStyle: paragraph
        ]
        let result = NSMutableAttributedString(string: text, attributes: baseAttributes)
        let nsText = text as NSString
        guard nsText.length > 0 else { return NSAttributedString(attributedString: result) }

        nsText.enumerateSubstrings(in: NSRange(location: 0, length: nsText.length), options: .byLines) { line, lineRange, _, _ in
            guard let line, !line.isEmpty else { return }

            // 1. Session divider lines: "--- ... ---"
            if line.hasPrefix("--- ") && line.hasSuffix(" ---") {
                result.addAttributes([
                    .foregroundColor: palette.dividerColor,
                    .font: palette.semiboldFont
                ], range: lineRange)
                return
            }

            var bodyStart = lineRange.location

            // 2. Leading timestamp: "YYYY-MM-DD HH:MM:SS"
            if lineRange.length >= 19 && isTimestampPrefix(nsText, at: lineRange.location) {
                result.addAttribute(.foregroundColor, value: palette.timestampColor, range: NSRange(location: lineRange.location, length: 19))
                bodyStart = lineRange.location + 19
            } else {
                let colonRange = nsText.range(of: ": ", options: [], range: NSRange(location: lineRange.location, length: min(lineRange.length, 30)))
                if colonRange.location != NSNotFound && colonRange.location > lineRange.location {
                    // 3. Top overview key-value header ("App:", "Core:", "Protocol:", etc.)
                    let keyLen = colonRange.location - lineRange.location + 1
                    result.addAttributes([
                        .foregroundColor: palette.keyColor,
                        .font: palette.semiboldFont
                    ], range: NSRange(location: lineRange.location, length: keyLen))
                    bodyStart = colonRange.location + 2
                }
            }

            let lineEnd = NSMaxRange(lineRange)
            guard bodyStart < lineEnd else { return }

            // 4. Single-pass semantic token scan (no regex backtracking)
            highlightTokens(in: nsText, from: bodyStart, to: lineEnd, target: result, palette: palette)
        }

        return NSAttributedString(attributedString: result)
    }

    private static func isTimestampPrefix(_ nsText: NSString, at start: Int) -> Bool {
        nsText.character(at: start + 4) == 0x2D &&   // '-'
        nsText.character(at: start + 7) == 0x2D &&   // '-'
        nsText.character(at: start + 10) == 0x20 &&  // ' '
        nsText.character(at: start + 13) == 0x3A &&  // ':'
        nsText.character(at: start + 16) == 0x3A     // ':'
    }

    private static func isTokenDelimiter(_ codeUnit: unichar) -> Bool {
        switch codeUnit {
        case 0x20, 0x09, 0x2C, 0x3B, 0x28, 0x29, 0x5B, 0x5D, 0x7B, 0x7D: // space tab , ; ( ) [ ] { }
            return true
        default:
            return false
        }
    }

    private static func highlightTokens(
        in nsText: NSString,
        from start: Int,
        to end: Int,
        target: NSMutableAttributedString,
        palette: DiagnosticsLogPalette
    ) {
        var idx = start
        while idx < end {
            while idx < end && isTokenDelimiter(nsText.character(at: idx)) { idx += 1 }
            let tokenStart = idx
            while idx < end && !isTokenDelimiter(nsText.character(at: idx)) { idx += 1 }
            let tokenLen = idx - tokenStart
            guard tokenLen > 0 else { continue }

            let tokenRange = NSRange(location: tokenStart, length: tokenLen)
            let token = nsText.substring(with: tokenRange)
            if let color = semanticColor(for: token, palette: palette) {
                target.addAttribute(.foregroundColor, value: color, range: tokenRange)
            }
        }
    }

    private static func semanticColor(for token: String, palette: DiagnosticsLogPalette) -> UIColor? {
        // Success tokens (check before error/warning so "errors=none" stays green)
        if token == "已连接" || token == "errors=none" || token == "status=200" || token == "status=204"
            || token == "response=204" || token == "verified=2/2" || token == "ready"
            || token.hasPrefix("winner=") || token.hasPrefix("passed=")
        {
            return palette.successColor
        }

        let lower = token.lowercased()

        // Error tokens (non-zero drops/errors, failures, disconnects)
        if lower.hasPrefix("udp_drop=") || lower.hasPrefix("drop=") {
            return lower.hasSuffix("=0") ? nil : palette.errorColor
        }
        if lower.contains("_err=") || lower.hasPrefix("err=") || lower.hasPrefix("error=")
            || (lower.contains("failed") && lower != "failed=") || lower == "error" || lower == "error:"
            || lower.hasPrefix("reason=") && !lower.hasSuffix("=0")
            || token.contains("失败") || token.contains("异常") || token.contains("断开与互联网")
        {
            return palette.errorColor
        }

        // Warning / transitional tokens (non-zero timeouts/fallbacks, rebind/failover/connecting)
        if lower.hasPrefix("to=") || lower.hasPrefix("fb=") {
            return lower.hasSuffix("=0") ? nil : palette.warningColor
        }
        if token == "正在连接" || token == "正在断开" || token == "未连接"
            || lower.contains("rebind") || (lower.contains("failover") && !lower.hasPrefix("autofailover="))
            || lower.contains("timeout") || lower.contains("retry")
            || lower.hasPrefix("status=正在")
        {
            return palette.warningColor
        }

        return nil
    }
}

private struct DiagnosticsTextView: UIViewRepresentable {
    let rawText: String
    let attributedText: NSAttributedString?
    let scrollToBottomNonce: Int
    let clearCompletedNonce: Int

    final class Coordinator {
        var lastText = ""
        weak var lastAttributedRef: NSAttributedString?
        var lastScrollNonce = 0
        var lastClearNonce = 0
    }

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView(frame: .zero, textContainer: nil)
        view.isEditable = false
        view.isSelectable = true
        view.isScrollEnabled = true
        view.alwaysBounceVertical = true
        view.showsVerticalScrollIndicator = true
        view.showsHorizontalScrollIndicator = false
        view.backgroundColor = .clear
        view.semanticContentAttribute = .forceLeftToRight
        view.textAlignment = .left
        view.adjustsFontForContentSizeCategory = true
        view.textContainerInset = UIEdgeInsets(top: 10, left: 12, bottom: 12, right: 12)
        view.textContainer.lineFragmentPadding = 0
        view.textContainer.lineBreakMode = .byCharWrapping
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        view.setContentCompressionResistancePriority(.defaultLow, for: .vertical)
        view.setContentHuggingPriority(.defaultLow, for: .horizontal)
        view.setContentHuggingPriority(.defaultLow, for: .vertical)
        view.accessibilityIdentifier = "diagnosticText"
        context.coordinator.lastScrollNonce = scrollToBottomNonce
        context.coordinator.lastClearNonce = clearCompletedNonce
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        let didClear = context.coordinator.lastClearNonce != clearCompletedNonce
        if didClear {
            context.coordinator.lastClearNonce = clearCompletedNonce
            view.selectedRange = NSRange(location: 0, length: 0)
            if let styled = attributedText {
                view.attributedText = styled
                context.coordinator.lastAttributedRef = styled
            } else {
                view.attributedText = DiagnosticsLogFormatter.format(rawText, palette: DiagnosticsLogPalette.current())
                context.coordinator.lastAttributedRef = nil
            }
            context.coordinator.lastText = rawText
            view.setContentOffset(CGPoint(x: 0, y: -view.adjustedContentInset.top), animated: false)
        } else {
            let isInteracting = view.isDragging || view.isDecelerating || view.selectedRange.length > 0
            let hasNewStyled = attributedText != nil && context.coordinator.lastAttributedRef !== attributedText
            let needsUpdate = context.coordinator.lastText != rawText || hasNewStyled
            if !isInteracting, needsUpdate {
                let previousOffset = view.contentOffset
                let visibleBottom = previousOffset.y + view.bounds.height - view.adjustedContentInset.bottom
                let contentHeight = view.contentSize.height
                let wasNearBottom = contentHeight > view.bounds.height && (contentHeight - visibleBottom) <= 48

                if let styled = attributedText {
                    view.attributedText = styled
                    context.coordinator.lastAttributedRef = styled
                } else {
                    view.attributedText = DiagnosticsLogFormatter.format(rawText, palette: DiagnosticsLogPalette.current())
                    context.coordinator.lastAttributedRef = nil
                }
                context.coordinator.lastText = rawText

                if wasNearBottom {
                    scrollToBottom(view, animated: false)
                } else if previousOffset.y > -view.adjustedContentInset.top {
                    view.layoutIfNeeded()
                    let minY = -view.adjustedContentInset.top
                    let maxY = max(minY, view.contentSize.height - view.bounds.height + view.adjustedContentInset.bottom)
                    view.setContentOffset(CGPoint(x: previousOffset.x, y: min(max(previousOffset.y, minY), maxY)), animated: false)
                }
            }
        }

        if context.coordinator.lastScrollNonce != scrollToBottomNonce {
            context.coordinator.lastScrollNonce = scrollToBottomNonce
            scrollToBottom(view, animated: true)
        }
    }

    private func scrollToBottom(_ view: UITextView, animated: Bool) {
        if let layoutManager = view.textLayoutManager {
            layoutManager.ensureLayout(for: layoutManager.documentRange)
        }
        view.layoutIfNeeded()
        let minY = -view.adjustedContentInset.top
        let maxY = max(minY, view.contentSize.height - view.bounds.height + view.adjustedContentInset.bottom)
        view.setContentOffset(CGPoint(x: 0, y: maxY), animated: animated)
    }
}

private struct DiagnosticsDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    let text: String

    init(text: String) { self.text = text }

    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw CocoaError(.fileReadCorruptFile) }
        text = String(decoding: data, as: UTF8.self)
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}
