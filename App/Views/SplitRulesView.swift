import SwiftUI

struct SplitRulesView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    private enum ActiveSheet: Identifiable {
        case addSubscription
        case addCustom
        case editSubscription(RuleSubscription)
        case editCustom(RuleSubscription)

        var id: String {
            switch self {
            case .addSubscription: return "add-sub"
            case .addCustom: return "add-custom"
            case .editSubscription(let sub): return "edit-sub-\(sub.id.uuidString)"
            case .editCustom(let sub): return "edit-custom-\(sub.id.uuidString)"
            }
        }
    }

    @State private var activeSheet: ActiveSheet?
    @State private var statusBanner: SplitRuleRefreshResult?
    @State private var pendingDeleteRule: RuleSubscription?

    private var isDark: Bool { colorScheme == .dark }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func localizedRuleSubtitle(_ sub: RuleSubscription) -> String {
        if sub.isCustom {
            let total = sub.customEntries.count
            if sub.hasMixedActions {
                let proxyCount = sub.customEntries.filter { $0.action == .proxy }.count
                let directCount = sub.customEntries.filter { $0.action == .direct }.count
                let rejectCount = sub.customEntries.filter { $0.action == .reject }.count
                var parts: [String] = []
                if proxyCount > 0 { parts.append("\(t("代理")) \(proxyCount)") }
                if directCount > 0 { parts.append("\(t("直连")) \(directCount)") }
                if rejectCount > 0 { parts.append("\(t("拒绝")) \(rejectCount)") }
                return "\(total) \(t("条规则")) · \(parts.joined(separator: " / "))"
            }
            return "\(total) \(t("条规则")) · \(t("本地生效"))"
        }
        let countText: String
        if sub.ipCount > 0 && sub.domainCount > 0 {
            countText = "\(sub.ipCount + sub.domainCount) \(t("条规则"))"
        } else if sub.ipCount > 0 {
            countText = "\(sub.ipCount) \(t("条 IP"))"
        } else if sub.domainCount > 0 {
            countText = "\(sub.domainCount) \(t("条域名"))"
        } else if sub.isBuiltIn {
            countText = t("内置 \(CNExcludedRoutes.cnCIDRs.count) 条兜底 IP")
        } else {
            countText = t("待同步")
        }
        let intervalText = t(sub.updateInterval.shortDescription(customHours: sub.customIntervalHours))
        return "\(countText) · \(intervalText)"
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(spacing: SettingsBentoMetrics.sectionSpacing) {
                    heroSummaryCard
                    rulesListSection
                    importBottomButton
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
            .scrollDismissesKeyboard(.interactively)
        }
        .navigationTitle(t("分流规则"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                NavigationLink {
                    SplitRuleLogView(model: model)
                } label: {
                    Image(systemName: "doc.text.magnifyingglass")
                        .font(.subheadline.weight(.semibold))
                }
                .accessibilityLabel(t("分流日志"))

                Menu {
                    Button {
                        activeSheet = .addCustom
                    } label: {
                        Label(t("添加自定义规则"), systemImage: "slider.horizontal.3")
                    }
                    Button {
                        activeSheet = .addSubscription
                    } label: {
                        Label(t("导入 URL 规则订阅"), systemImage: "link.badge.plus")
                    }
                } label: {
                    Image(systemName: "plus")
                        .font(.body.weight(.semibold))
                }
                .accessibilityLabel(t("添加规则"))
            }
        }
        .sheet(item: $activeSheet) { sheet in
            Group {
                switch sheet {
                case .addSubscription:
                    RuleSubscriptionEditorSheet(model: model, existing: nil, canMoveUp: false, canMoveDown: false)
                case .addCustom:
                    CustomSplitRuleEditorSheet(model: model, existing: nil, canMoveUp: false, canMoveDown: false)
                case .editSubscription(let sub):
                    let idx = model.splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id })
                    RuleSubscriptionEditorSheet(
                        model: model,
                        existing: sub,
                        canMoveUp: (idx ?? 0) > 0,
                        canMoveDown: idx.map { $0 + 1 < model.splitRuleConfig.subscriptions.count } ?? false
                    )
                case .editCustom(let sub):
                    let idx = model.splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id })
                    CustomSplitRuleEditorSheet(
                        model: model,
                        existing: sub,
                        canMoveUp: (idx ?? 0) > 0,
                        canMoveDown: idx.map { $0 + 1 < model.splitRuleConfig.subscriptions.count } ?? false
                    )
                }
            }
        }
        .alert(
            t("删除分流规则？"),
            isPresented: Binding(
                get: { pendingDeleteRule != nil },
                set: { if !$0 { pendingDeleteRule = nil } }
            )
        ) {
            Button(t("取消"), role: .cancel) { pendingDeleteRule = nil }
            Button(t("删除"), role: .destructive) {
                if let target = pendingDeleteRule {
                    DSHaptics.warning()
                    model.deleteSplitRule(id: target.id)
                    statusBanner = SplitRuleRefreshResult(message: "已删除规则组", isIssue: false)
                }
                pendingDeleteRule = nil
            }
        } message: {
            Text(pendingDeleteRule.map { "「\($0.name)」\(t("将被永久删除，无法恢复。"))" } ?? "")
        }
    }

    // MARK: - Top Hero Summary & FINAL Policy Card

    private var heroSummaryCard: some View {
        VStack(spacing: 14) {
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12))
                        .frame(width: 44, height: 44)
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(DSTheme.sapphire)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(t(LocalizedText(model.splitStatusText)))
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text("\(t("已启用")) \(model.splitRuleConfig.enabledGroupCount) \(t("组")) · \(formatRuleCount(model.splitRuleConfig.enabledRuleCount)) \(t("条规则"))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }

                Spacer(minLength: 8)

                Button {
                    Task {
                        DSHaptics.tap()
                        let summary = await model.refreshAllSplitRules(onlyDue: false)
                        statusBanner = summary
                    }
                } label: {
                    HStack(spacing: 5) {
                        if model.updatingSplitRules {
                            ProgressView().controlSize(.mini)
                        }
                        Text(t(model.updatingSplitRules ? "更新中" : "全部更新"))
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundStyle(DSTheme.sapphire)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
                    .animation(.easeInOut(duration: 0.2), value: model.updatingSplitRules)
                }
                .buttonStyle(DSTactileButtonStyle(scale: 0.95))
                .disabled(model.updatingSplitRules)
            }

            if model.settings.routing.mode == .global {
                Label(t("当前为全局模式，以下分流规则暂不生效"), systemImage: "info.circle.fill")
                    .font(.caption)
                    .foregroundStyle(DSTheme.sapphire)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            if model.needsInitialSplitRuleSync && !model.updatingSplitRules {
                Label(t("分流规则尚未下载，外网暂将直连"), systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            if let issue = model.splitRuleIssue {
                Label(t(LocalizedText(issue)), systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            if let banner = statusBanner, !banner.message.key.isEmpty {
                let isIssueBanner = banner.isIssue
                let bannerTint: Color = isIssueBanner ? .orange : DSTheme.emerald
                HStack(spacing: 6) {
                    Image(systemName: isIssueBanner ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(bannerTint)
                    Text(t(banner.message))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                    Spacer()
                    Button {
                        statusBanner = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.secondary)
                            .padding(6)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(DSTactileButtonStyle())
                    .accessibilityLabel(t("关闭"))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(bannerTint.opacity(isDark ? 0.16 : 0.08))
                )
            }

            Divider()

            VStack(spacing: 10) {
                HStack {
                    Text(t("未命中兜底"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                    Text("FINAL")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color(.systemGray5)))
                }

                HStack(spacing: 4) {
                    ForEach(RuleAction.allCases) { action in
                        let selected = model.splitRuleConfig.finalAction == action
                        Button {
                            withAnimation(.snappy(duration: 0.2)) {
                                DSHaptics.selection()
                                model.setFinalSplitAction(action)
                            }
                        } label: {
                            Text(t(LocalizedText(action.label)))
                                .font(.subheadline.weight(selected ? .semibold : .medium))
                                .foregroundStyle(selected ? .white : .primary)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 8)
                                .background(
                                    Capsule()
                                        .fill(selected ? actionColor(action) : Color.clear)
                                )
                        }
                        .buttonStyle(DSTactileButtonStyle())
                    }
                }
                .padding(3)
                .background(
                    Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.systemGray6))
                )
            }
        }
        .padding(16)
        .background(cardSurface)
    }

    // MARK: - Rule List Section

    private var rulesListSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(t("规则列表"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(t("按顺序匹配"))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 4)

            VStack(spacing: 10) {
                ForEach(model.splitRuleConfig.subscriptions) { sub in
                    ruleRowCard(sub)
                }
            }
        }
    }

    private func ruleRowCard(_ sub: RuleSubscription) -> some View {
        let badgeColor: Color = sub.hasMixedActions ? .indigo : actionColor(sub.effectivePrimaryAction)
        let badgeLabel: String = sub.hasMixedActions ? t("混合") : t(LocalizedText(sub.effectivePrimaryAction.label))
        let idx = model.splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id })
        let canMoveUp = (idx ?? 0) > 0
        let canMoveDown = idx.map { $0 + 1 < model.splitRuleConfig.subscriptions.count } ?? false

        return HStack(spacing: 12) {
            Button {
                if sub.isCustom {
                    activeSheet = .editCustom(sub)
                } else {
                    activeSheet = .editSubscription(sub)
                }
            } label: {
                HStack(spacing: 12) {
                    ZStack {
                        Circle()
                            .fill(badgeColor.opacity(isDark ? 0.22 : 0.12))
                            .frame(width: 40, height: 40)
                        Image(systemName: iconForSubscription(sub))
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(badgeColor)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(sub.name)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(badgeLabel)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(badgeColor)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule().fill(badgeColor.opacity(isDark ? 0.22 : 0.12))
                                )
                            if sub.isCustom {
                                Text(t("自定义"))
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(
                                        Capsule().fill(isDark ? Color.white.opacity(0.10) : Color(.systemGray5))
                                    )
                            }
                            let hasProxyAction = sub.isCustom ? sub.customEntries.contains(where: { $0.action == .proxy }) : (sub.action == .proxy)
                            if hasProxyAction {
                                if let boundLabel = model.ruleBindingDisplayLabel(forRuleID: sub.id.uuidString) {
                                    Text("\(t("唯一走："))\(t(LocalizedText(boundLabel)))")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.purple)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Capsule().fill(Color.purple.opacity(isDark ? 0.22 : 0.12)))
                                        .lineLimit(1)
                                }
                            }
                        }

                        if let err = sub.lastError, !err.isEmpty {
                            Text(t(LocalizedText(err)))
                                .font(.caption)
                                .foregroundStyle(.orange)
                                .lineLimit(1)
                        } else {
                            Text(localizedRuleSubtitle(sub))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(DSTactileButtonStyle())

            Toggle(sub.name, isOn: Binding(
                get: { sub.enabled },
                set: { enabled in
                    DSHaptics.selection()
                    model.toggleSplitRule(id: sub.id, enabled: enabled)
                }
            ))
            .labelsHidden()
            .tint(DSTheme.emerald)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(cardSurface)
        .contextMenu {
            Button {
                if sub.isCustom {
                    activeSheet = .editCustom(sub)
                } else {
                    activeSheet = .editSubscription(sub)
                }
            } label: {
                Label(t("编辑"), systemImage: "square.and.pencil")
            }
            if canMoveUp {
                Button {
                    DSHaptics.selection()
                    model.moveSplitRule(id: sub.id, offset: -1)
                } label: {
                    Label(t("上移优先级"), systemImage: "arrow.up")
                }
            }
            if canMoveDown {
                Button {
                    DSHaptics.selection()
                    model.moveSplitRule(id: sub.id, offset: 1)
                } label: {
                    Label(t("下移优先级"), systemImage: "arrow.down")
                }
            }
            if !sub.isBuiltIn {
                Button(role: .destructive) {
                    pendingDeleteRule = sub
                } label: {
                    Label(t("删除"), systemImage: "trash")
                }
            }
        }
    }

    // MARK: - Bottom Dual Action Buttons

    private var importBottomButton: some View {
        HStack(spacing: 10) {
            Button {
                activeSheet = .addSubscription
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "plus")
                        .font(.caption.weight(.bold))
                    Text(t("导入 URL 订阅"))
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                }
                .foregroundStyle(DSTheme.sapphire)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.10))
                )
            }
            .buttonStyle(DSTactileButtonStyle())

            Button {
                activeSheet = .addCustom
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "plus")
                        .font(.caption.weight(.bold))
                    Text(t("添加自定义规则"))
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                }
                .foregroundStyle(DSTheme.sapphire)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.10))
                )
            }
            .buttonStyle(DSTactileButtonStyle())
        }
        .padding(.top, 4)
    }

    // MARK: - Helpers

    private var cardSurface: some View {
        SettingsBentoCardSurface()
    }

    private func actionColor(_ action: RuleAction) -> Color {
        switch action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private func iconForSubscription(_ sub: RuleSubscription) -> String {
        if sub.isCustom { return "slider.horizontal.3" }
        if sub.isBuiltIn { return "globe.asia.australia.fill" }
        switch sub.action {
        case .reject: return "shield.slash.fill"
        case .direct: return "network"
        case .proxy: return "globe"
        }
    }

    private static let ruleCountFormatter: NumberFormatter = {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        return f
    }()

    private func formatRuleCount(_ count: Int) -> String {
        Self.ruleCountFormatter.string(from: NSNumber(value: count)) ?? "\(count)"
    }
}

// MARK: - Add / Edit Subscription Sheet

private struct RuleSubscriptionEditorSheet: View {
    var model: VPNModel
    let existing: RuleSubscription?
    let canMoveUp: Bool
    let canMoveDown: Bool

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var rowBackground: Color {
        SettingsBentoColors.cardFill(isDark: colorScheme == .dark)
    }
    @State private var name: String
    @State private var url: String
    @State private var action: RuleAction
    @State private var updateInterval: RuleUpdateInterval
    @State private var customHoursText: String
    @State private var includeApplePushDirect: Bool
    @State private var outboundID: UInt16
    @State private var fallbackPolicy: UInt8
    @State private var saving = false
    @State private var saveTaskToken = UUID()
    @State private var errorMessage: String?
    @State private var showDeleteConfirm = false
    @State private var saveTask: Task<Void, Never>?

    init(model: VPNModel, existing: RuleSubscription?, canMoveUp: Bool, canMoveDown: Bool) {
        self.model = model
        self.existing = existing
        self.canMoveUp = canMoveUp
        self.canMoveDown = canMoveDown
        _name = State(initialValue: existing?.name ?? "")
        _url = State(initialValue: existing?.url ?? "")
        _action = State(initialValue: existing?.action ?? .reject)
        _updateInterval = State(initialValue: existing?.updateInterval ?? .daily)
        _customHoursText = State(initialValue: String(existing?.customIntervalHours ?? 24))
        _includeApplePushDirect = State(initialValue: existing?.effectiveIncludeApplePushDirect ?? false)
        _outboundID = State(initialValue: existing?.outboundID ?? 0)
        _fallbackPolicy = State(initialValue: existing?.fallbackPolicy ?? 0)
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack {
                        Text(t("名称"))
                            .frame(width: 72, alignment: .leading)
                        TextField(t("例如：广告拦截规则"), text: $name)
                    }
                    HStack(alignment: .top) {
                        Text(t("规则链接"))
                            .frame(width: 72, alignment: .leading)
                            .padding(.top, 2)
                        TextField("https://...", text: $url, axis: .vertical)
                            .font(.system(.footnote, design: .monospaced))
                            .lineLimit(2...5)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                    }
                } header: {
                    Text(t("规则信息"))
                }
                .listRowBackground(rowBackground)

                Section {
                    HStack(spacing: 4) {
                        ForEach(RuleAction.allCases) { item in
                            let selected = action == item
                            Button {
                                action = item
                            } label: {
                                Text(t(LocalizedText(item.label)))
                                    .font(.subheadline.weight(selected ? .semibold : .medium))
                                    .foregroundStyle(selected ? .white : .primary)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(
                                        Capsule().fill(selected ? colorFor(item) : Color.clear)
                                    )
                            }
                            .buttonStyle(DSTactileButtonStyle())
                        }
                    }
                    .padding(3)
                    .background(Capsule().fill(colorScheme == .dark ? Color.white.opacity(0.08) : Color(.systemGray6)))
                    .listRowInsets(EdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12))
                } header: {
                    Text(t("分流策略"))
                } footer: {
                    Text(t("IP 规则支持代理/直连/拒绝（按列表顺序优先生效）；域名规则在原生 L3 模式下仅支持 DNS 拦截（拒绝）。"))
                }
                .listRowBackground(rowBackground)



                Section {
                    NavigationLink {
                        SettingsSelectionList(
                            title: t("更新频率"),
                            choices: RuleUpdateInterval.allCases,
                            selection: $updateInterval
                        ) { t(LocalizedText($0.label)) }
                    } label: {
                        HStack {
                            Text(t("更新频率"))
                            Spacer()
                            Text(t(LocalizedText(updateInterval.label)))
                                .foregroundStyle(.secondary)
                        }
                    }

                    if updateInterval == .custom {
                        HStack {
                            Text(t("自定义间隔"))
                            Spacer()
                            TextField("24", text: $customHoursText)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                                .frame(width: 72)
                            Text(t("小时"))
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text(t("自动更新"))
                } footer: {
                    Text(t("支持 12 小时 / 每天 / 每 3 天 / 每周 / 仅手动 / 自定义小时。"))
                }
                .listRowBackground(rowBackground)

                if existing?.id == RuleSubscription.presetAppleID {
                    Section {
                        Toggle(t("包含推送子域 (push.apple.com)"), isOn: $includeApplePushDirect)
                    } header: {
                        Text(t("Apple 推送补充"))
                    } footer: {
                        Text(t("社区 apple.txt 默认排除 push.apple.com 推送子域（走海外代理）。开启后将把 push.apple.com 一并纳入 Apple 直连。"))
                    }
                    .listRowBackground(rowBackground)
                }

                if let existing {
                    if canMoveUp || canMoveDown {
                        Section {
                            if canMoveUp {
                                Button {
                                    DSHaptics.selection()
                                    model.moveSplitRule(id: existing.id, offset: -1)
                                    dismiss()
                                } label: {
                                    Label(t("上移优先级"), systemImage: "arrow.up")
                                }
                                .disabled(saving)
                            }
                            if canMoveDown {
                                Button {
                                    DSHaptics.selection()
                                    model.moveSplitRule(id: existing.id, offset: 1)
                                    dismiss()
                                } label: {
                                    Label(t("下移优先级"), systemImage: "arrow.down")
                                }
                                .disabled(saving)
                            }
                        } header: {
                            Text(t("匹配顺序"))
                        }
                        .listRowBackground(rowBackground)
                    }

                    if !existing.isBuiltIn {
                        Section {
                            Button(role: .destructive) {
                                showDeleteConfirm = true
                            } label: {
                                HStack {
                                    Spacer()
                                    Text(t("删除此规则订阅"))
                                    Spacer()
                                }
                            }
                            .disabled(saving)
                        }
                        .listRowBackground(rowBackground)
                    }
                }

                Section {
                    Button {
                        saveTask?.cancel()
                        saveTask = Task { await saveAndFetch() }
                    } label: {
                        HStack(spacing: 8) {
                            Spacer()
                            if saving {
                                ProgressView().tint(.white).controlSize(.small)
                                Text(t("正在验证并保存…"))
                                    .font(.headline)
                                    .foregroundStyle(.white)
                            } else {
                                Text(t(existing == nil ? "下载并验证规则" : "保存并立即更新"))
                                    .font(.headline)
                                    .foregroundStyle(.white)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(DSTactileButtonStyle(scale: 0.98))
                    .listRowBackground(DSTheme.sapphire)
                    .disabled(saving || url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .scrollIndicators(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .scrollContentBackground(.hidden)
            .background(SettingsBentoBackground())
            .navigationTitle(t(existing == nil ? "添加规则订阅" : "编辑规则订阅"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(t("取消")) {
                        saveTask?.cancel()
                        saving = false
                        dismiss()
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(t("保存")) {
                        saveTask?.cancel()
                        saveTask = Task { await saveOnly() }
                    }
                    .disabled(saving || url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .alert(
                t("删除此规则订阅？"),
                isPresented: $showDeleteConfirm
            ) {
                Button(t("取消"), role: .cancel) {}
                Button(t("删除"), role: .destructive) {
                    if let existing {
                        DSHaptics.warning()
                        model.deleteSplitRule(id: existing.id)
                    }
                    dismiss()
                }
            } message: {
                Text(existing.map { "「\($0.name)」\(t("将被永久删除，无法恢复。"))" } ?? "")
            }
            .alert(
                t("规则订阅提示"),
                isPresented: Binding(
                    get: { errorMessage != nil },
                    set: { if !$0 { errorMessage = nil } }
                )
            ) {
                Button(t("好")) { errorMessage = nil }
            } message: {
                Text(errorMessage.map { t(LocalizedText($0)) } ?? "")
            }
            .onDisappear {
                saveTask?.cancel()
            }
        }
    }

    private func buildSubscription() -> RuleSubscription {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackName = URL(string: trimmedURL)?.lastPathComponent.nilIfEmpty ?? t("自定义规则")
        let hours = max(1, min(720, Int(customHoursText.trimmingCharacters(in: .whitespaces)) ?? 24))
        return RuleSubscription(
            id: existing?.id ?? UUID(),
            name: trimmedName.isEmpty ? fallbackName : trimmedName,
            url: trimmedURL,
            action: action,
            enabled: existing?.enabled ?? true,
            updateInterval: updateInterval,
            customIntervalHours: hours,
            isBuiltIn: existing?.isBuiltIn ?? false,
            lastUpdatedAt: existing?.lastUpdatedAt,
            ipCount: existing?.ipCount ?? 0,
            domainCount: existing?.domainCount ?? 0,
            lastError: nil,
            includeApplePushDirect: existing?.id == RuleSubscription.presetAppleID ? includeApplePushDirect : existing?.includeApplePushDirect,
            outboundID: action == .proxy ? outboundID : 0,
            fallbackPolicy: fallbackPolicy
        )
    }

    private func cleanUpNonProxyBindingIfNeeded(_ sub: RuleSubscription) {
        guard sub.action != .proxy,
              let target = model.gladosRuleBindings[sub.id.uuidString] else { return }
        let remaining = Set(model.boundRuleIDs(for: target).filter { $0 != sub.id.uuidString })
        model.updateRuleBindings(for: target, selectedRuleIDs: remaining)
    }

    private func saveOnly() async {
        let token = UUID()
        saveTaskToken = token
        saving = true
        defer { if saveTaskToken == token { saving = false } }
        let sub = buildSubscription()
        let urlChanged = existing == nil || existing?.url != sub.url
        if let err = await model.saveSplitRule(sub, fetchNow: urlChanged) {
            guard !Task.isCancelled, saveTaskToken == token else { return }
            errorMessage = err
        } else {
            cleanUpNonProxyBindingIfNeeded(sub)
            guard !Task.isCancelled, saveTaskToken == token else { return }
            dismiss()
        }
    }

    private func saveAndFetch() async {
        let token = UUID()
        saveTaskToken = token
        saving = true
        defer { if saveTaskToken == token { saving = false } }
        let sub = buildSubscription()
        if let err = await model.saveSplitRule(sub, fetchNow: true) {
            guard !Task.isCancelled, saveTaskToken == token else { return }
            errorMessage = err
        } else {
            cleanUpNonProxyBindingIfNeeded(sub)
            guard !Task.isCancelled, saveTaskToken == token else { return }
            dismiss()
        }
    }

    private func colorFor(_ item: RuleAction) -> Color {
        switch item {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}


// MARK: - Add / Edit Custom Split Rule Group Sheet (Per-Row Independent Match Type & Action)

private struct CustomSplitRuleEditorSheet: View {
    private struct EditableRow: Identifiable {
        let id: UUID
        var pattern: String
        var matchType: CustomRuleMatchType
        var action: RuleAction

        init(id: UUID = UUID(), pattern: String = "", matchType: CustomRuleMatchType = .suffix, action: RuleAction = .proxy) {
            self.id = id
            self.pattern = pattern
            self.matchType = matchType
            self.action = action
        }
    }

    var model: VPNModel
    let existing: RuleSubscription?
    let canMoveUp: Bool
    let canMoveDown: Bool

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var name: String
    @State private var rows: [EditableRow]
    @State private var invalidRowIDs: Set<UUID> = []
    @State private var showDeleteGroupConfirm = false
    @State private var outboundID: UInt16
    @State private var fallbackPolicy: UInt8
    @State private var errorMessage: String?
    @State private var saving = false
    @State private var saveTaskToken = UUID()
    @State private var saveTask: Task<Void, Never>?

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    init(model: VPNModel, existing: RuleSubscription?, canMoveUp: Bool, canMoveDown: Bool) {
        self.model = model
        self.existing = existing
        self.canMoveUp = canMoveUp
        self.canMoveDown = canMoveDown
        _name = State(initialValue: existing?.name ?? "")
        let initial = (existing?.customEntries ?? []).map {
            EditableRow(id: $0.id, pattern: $0.pattern, matchType: $0.matchType, action: $0.action)
        }
        _rows = State(initialValue: initial.isEmpty ? [EditableRow()] : initial)
        _outboundID = State(initialValue: existing?.outboundID ?? 0)
        _fallbackPolicy = State(initialValue: existing?.fallbackPolicy ?? 0)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SettingsBentoBackground()

                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        // Group Name
                        VStack(alignment: .leading, spacing: 8) {
                            Text(t("名称"))
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(.secondary)
                            TextField(t("例如：工作常用"), text: $name)
                                .font(.body)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 12)
                                .background(fieldBackground(invalid: false))
                        }

                        // Per-row rule items
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text(t("规则明细"))
                                    .font(.footnote.weight(.medium))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text("\(rows.count) \(t("条"))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }

                            ForEach(rows) { row in
                                ruleItemCard(for: row)
                            }

                            Button {
                                let lastAction = rows.last?.action ?? .proxy
                                withAnimation(.easeInOut(duration: 0.18)) {
                                    rows.append(EditableRow(pattern: "", matchType: .suffix, action: lastAction))
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    Spacer()
                                    Image(systemName: "plus")
                                        .font(.caption.weight(.bold))
                                    Text(t("添加一条规则"))
                                    Spacer()
                                }
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(DSTheme.sapphire)
                                .padding(.vertical, 11)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                                .strokeBorder(DSTheme.sapphire.opacity(0.35), style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
                                        )
                                )
                            }
                            .buttonStyle(DSTactileButtonStyle())

                            Text(t("支持域名后缀、精确域名、关键词及 IPv4 / CIDR；粘贴完整网址将自动提取域名。"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        if let errorMessage {
                            Text(t(LocalizedText(errorMessage)))
                                .font(.caption)
                                .foregroundStyle(.red)
                        }

                        // Save CTA
                        Button {
                            guard !saving else { return }
                            saveTask?.cancel()
                            saveTask = Task { await saveGroup() }
                        } label: {
                            HStack(spacing: 6) {
                                if saving {
                                    ProgressView().tint(.white).controlSize(.small)
                                }
                                Text(t("保存并生效"))
                                    .font(.subheadline.weight(.semibold))
                            }
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                            .background(
                                RoundedRectangle(cornerRadius: 14, style: .continuous)
                                    .fill(
                                        LinearGradient(
                                            colors: [Color(red: 0.14, green: 0.56, blue: 1.0), DSTheme.sapphire],
                                            startPoint: .top,
                                            endPoint: .bottom
                                        )
                                    )
                                    .shadow(color: DSTheme.sapphire.opacity(0.28), radius: 8, y: 3)
                            )
                        }
                        .buttonStyle(DSTactileButtonStyle())
                        .disabled(saving)

                        // Ordering & Delete controls for existing group
                        if let existing {
                            HStack(spacing: 10) {
                                if canMoveUp {
                                    Button {
                                        DSHaptics.selection()
                                        model.moveSplitRule(id: existing.id, offset: -1)
                                        dismiss()
                                    } label: {
                                        Label(t("上移"), systemImage: "arrow.up")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.primary)
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 10)
                                            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color(.secondarySystemGroupedBackground)))
                                    }
                                    .buttonStyle(DSTactileButtonStyle())
                                    .disabled(saving)
                                }
                                if canMoveDown {
                                    Button {
                                        DSHaptics.selection()
                                        model.moveSplitRule(id: existing.id, offset: 1)
                                        dismiss()
                                    } label: {
                                        Label(t("下移"), systemImage: "arrow.down")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.primary)
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 10)
                                            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color(.secondarySystemGroupedBackground)))
                                    }
                                    .buttonStyle(DSTactileButtonStyle())
                                    .disabled(saving)
                                }
                                Button(role: .destructive) {
                                    showDeleteGroupConfirm = true
                                } label: {
                                    Label(t("删除整组"), systemImage: "trash")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.red)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 10)
                                        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.red.opacity(isDark ? 0.16 : 0.09)))
                                }
                                .buttonStyle(DSTactileButtonStyle())
                                .disabled(saving)
                            }
                            .padding(.top, 2)
                        }
                    }
                    .padding(20)
                }
                .scrollIndicators(.hidden)
                .scrollDismissesKeyboard(.interactively)
            }
            .navigationTitle(t(existing == nil ? "添加自定义规则" : "编辑自定义规则"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        dismiss()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.footnote.weight(.bold))
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityLabel(t("关闭"))
                }
            }
        }
        .alert(
            t("删除自定义规则组？"),
            isPresented: $showDeleteGroupConfirm
        ) {
            Button(t("取消"), role: .cancel) {}
            Button(t("删除整组"), role: .destructive) {
                if let existing {
                    DSHaptics.warning()
                    model.deleteSplitRule(id: existing.id)
                }
                dismiss()
            }
        } message: {
            Text(existing.map { "「\($0.name)」\(t("中的所有自定义规则将被移除，无法恢复。"))" } ?? "")
        }
        .onDisappear {
            saveTask?.cancel()
            saveTask = nil
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func ruleItemCard(for row: EditableRow) -> some View {
        let isInvalid = invalidRowIDs.contains(row.id)
        return VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 10) {
                TextField(placeholderFor(row.matchType), text: patternBinding(for: row.id))
                    .font(.system(.callout, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .environment(\.layoutDirection, .leftToRight)

                if rows.count > 1 {
                    Button {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            rows.removeAll { $0.id == row.id }
                            invalidRowIDs.remove(row.id)
                            errorMessage = nil
                        }
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.red)
                    }
                    .accessibilityLabel(t("删除"))
                    .buttonStyle(DSTactileButtonStyle())
                }
            }

            HStack(spacing: 8) {
                Menu {
                    ForEach(CustomRuleMatchType.allCases) { mode in
                        Button {
                            setMatchType(mode, for: row.id)
                        } label: {
                            HStack {
                                Text(t(LocalizedText(mode.label)))
                                if row.matchType == mode { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(t(LocalizedText(row.matchType.label)))
                            .font(.caption.weight(.medium))
                        Image(systemName: "chevron.down")
                            .font(.system(size: 9, weight: .bold))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Capsule().fill(isDark ? Color.white.opacity(0.09) : Color(.systemGray6)))
                }

                Menu {
                    ForEach(RuleAction.allCases) { act in
                        Button {
                            setAction(act, for: row.id)
                        } label: {
                            HStack {
                                Text(t(LocalizedText(act.label)))
                                if row.action == act { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(t(LocalizedText(row.action.label)))
                            .font(.caption.weight(.semibold))
                        Image(systemName: "chevron.down")
                            .font(.system(size: 9, weight: .bold))
                    }
                    .foregroundStyle(.white)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Capsule().fill(actionColor(row.action)))
                }

                Spacer()
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(fieldBackground(invalid: isInvalid))
    }

    private func placeholderFor(_ mode: CustomRuleMatchType) -> String {
        switch mode {
        case .suffix: return "openai.com"
        case .exact: return "nas.home.lan"
        case .keyword: return "google"
        case .ip: return "185.199.108.0/24"
        }
    }

    private func patternBinding(for id: UUID) -> Binding<String> {
        Binding(
            get: { rows.first(where: { $0.id == id })?.pattern ?? "" },
            set: { newValue in
                guard let idx = rows.firstIndex(where: { $0.id == id }) else { return }
                rows[idx].pattern = newValue
                invalidRowIDs.remove(id)
                errorMessage = nil
                if rows[idx].matchType != .ip && CustomSplitRuleHelper.detectIPv4(newValue) {
                    rows[idx].matchType = .ip
                }
            }
        )
    }

    private func setMatchType(_ mode: CustomRuleMatchType, for id: UUID) {
        guard let idx = rows.firstIndex(where: { $0.id == id }) else { return }
        rows[idx].matchType = mode
        invalidRowIDs.remove(id)
        errorMessage = nil
    }

    private func setAction(_ action: RuleAction, for id: UUID) {
        guard let idx = rows.firstIndex(where: { $0.id == id }) else { return }
        rows[idx].action = action
    }

    private func actionColor(_ action: RuleAction) -> Color {
        switch action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private func fieldBackground(invalid: Bool) -> some View {
        RoundedRectangle(cornerRadius: 14, style: .continuous)
            .fill(isDark ? Color(white: 0.14) : Color.white)
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(
                        invalid ? Color.red.opacity(0.85) : (isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)),
                        lineWidth: invalid ? 1.2 : 0.8
                    )
            )
    }

    private func saveGroup() async {
        invalidRowIDs.removeAll()
        errorMessage = nil

        var validated: [CustomSplitRuleEntry] = []
        var seen = Set<String>()
        var firstError: String?

        for row in rows {
            let raw = row.pattern.trimmingCharacters(in: .whitespacesAndNewlines)
            if raw.isEmpty { continue }
            do {
                let normalized = try CustomSplitRuleHelper.normalizePattern(raw, matchType: row.matchType)
                let dedupKey = "\(row.matchType.rawValue)|\(normalized)"
                if let existingIdx = validated.firstIndex(where: { "\($0.matchType.rawValue)|\($0.pattern)" == dedupKey }) {
                    validated[existingIdx].action = row.action
                } else if !seen.contains(dedupKey) {
                    seen.insert(dedupKey)
                    validated.append(CustomSplitRuleEntry(id: row.id, pattern: normalized, matchType: row.matchType, action: row.action))
                }
            } catch {
                invalidRowIDs.insert(row.id)
                if firstError == nil { firstError = error.localizedDescription }
            }
        }

        if let firstError {
            errorMessage = firstError
            return
        }
        guard !validated.isEmpty else {
            errorMessage = "请至少填写 1 条有效规则。"
            return
        }

        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedName = trimmedName.isEmpty ? (validated.first?.pattern ?? t("自定义规则")) : trimmedName

        let group = RuleSubscription(
            id: existing?.id ?? UUID(),
            name: resolvedName,
            url: "",
            action: validated[0].action,
            enabled: existing?.enabled ?? true,
            updateInterval: .manual,
            customIntervalHours: 24,
            isBuiltIn: false,
            lastUpdatedAt: Date(),
            ipCount: validated.filter { $0.matchType == .ip }.count,
            domainCount: validated.filter { $0.matchType != .ip }.count,
            lastError: nil,
            isCustom: true,
            customEntries: validated,
            outboundID: validated.contains(where: { $0.action == .proxy }) ? outboundID : 0,
            fallbackPolicy: fallbackPolicy
        )

        let token = UUID()
        saveTaskToken = token
        saving = true
        defer {
            if saveTaskToken == token {
                saving = false
                saveTask = nil
            }
        }
        let issue = await model.saveCustomSplitRuleGroup(group)
        guard !Task.isCancelled, saveTaskToken == token else { return }
        if let issue {
            errorMessage = issue
        } else {
            if !validated.contains(where: { $0.action == .proxy }), let target = model.gladosRuleBindings[group.id.uuidString] {
                let remaining = Set(model.boundRuleIDs(for: target).filter { $0 != group.id.uuidString })
                model.updateRuleBindings(for: target, selectedRuleIDs: remaining)
            }
            dismiss()
        }
    }
}
