import SwiftUI
import UIKit

struct SplitRuleLogView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase

    enum ActionFilter: String, CaseIterable, Identifiable {
        case all, proxy, direct, reject
        var id: String { rawValue }
        var label: String {
            switch self {
            case .all: return "全部"
            case .proxy: return "代理"
            case .direct: return "直连"
            case .reject: return "拒绝"
            }
        }
    }

    enum ProtoFilter: String, CaseIterable, Identifiable {
        case all, tcp, udp, dns
        var id: String { rawValue }
        var label: String {
            switch self {
            case .all: return "全部协议"
            case .tcp: return "TCP"
            case .udp: return "UDP"
            case .dns: return "DNS"
            }
        }
    }

    @State private var snapshot = SplitRuleLogSnapshot.empty
    @State private var actionFilter: ActionFilter = .all
    @State private var protoFilter: ProtoFilter = .all
    @State private var searchText = ""
    @State private var paused = false
    @State private var selectedEntry: SplitRuleLogEntry?
    @State private var copiedToast: String?
    @State private var toastTask: Task<Void, Never>?
    @State private var clearEpoch = 0
    @State private var clearingLogs = false
    @State private var clearTaskToken = UUID()
    @State private var clearTask: Task<Void, Never>?
    @State private var actionTask: Task<Void, Never>?
    @State private var confirmClearLogs = false
    @Namespace private var filterPillNamespace

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var filteredEntries: [SplitRuleLogEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return snapshot.entries.filter { entry in
            switch actionFilter {
            case .all: break
            case .proxy: if entry.action != .proxy { return false }
            case .direct: if entry.action != .direct { return false }
            case .reject: if entry.action != .reject { return false }
            }
            switch protoFilter {
            case .all: break
            case .tcp: if entry.proto != "TCP" { return false }
            case .udp: if entry.proto != "UDP" { return false }
            case .dns: if entry.proto != "DNS" { return false }
            }
            if !q.isEmpty {
                let matchesHost = entry.host.lowercased().contains(q)
                let matchesIP = entry.resolvedIP.lowercased().contains(q)
                let matchesRule = entry.ruleDetail.lowercased().contains(q)
                if !matchesHost && !matchesIP && !matchesRule { return false }
            }
            return true
        }
    }

    var body: some View {
        let entries = filteredEntries
        VStack(spacing: 0) {
            VStack(spacing: 10) {
                actionFilterBar
                searchAndProtoBar
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 10)

            if entries.isEmpty {
                emptyStateView
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(entries.enumerated()), id: \.element.id) { index, entry in
                            logRow(entry)
                            if index + 1 < entries.count {
                                Divider()
                                    .padding(.leading, 25)
                            }
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous))
                    .overlay(SettingsBentoCardBorder())
                    .background(SettingsBentoCardSurface(showsBorder: false))
                    .padding(.horizontal, 16)
                    .padding(.bottom, 28)
                }
                .scrollIndicators(.hidden)
                .scrollDismissesKeyboard(.interactively)
            }
        }
        .background(SettingsBentoBackground())
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                VStack(spacing: 1) {
                    HStack(spacing: 5) {
                        Text(t("分流日志"))
                            .font(.headline)
                        Circle()
                            .fill(statusDotColor)
                            .frame(width: 7, height: 7)
                    }
                    Text(t(statusSubtitle))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                Button {
                    DSHaptics.tap()
                    paused.toggle()
                } label: {
                    Image(systemName: paused ? "play.fill" : "pause")
                        .font(.subheadline.weight(.semibold))
                }
                .accessibilityLabel(t(paused ? "继续记录" : "暂停记录"))

                Button(role: .destructive) {
                    confirmClearLogs = true
                } label: {
                    Image(systemName: "trash")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(snapshot.entries.isEmpty ? Color(.tertiaryLabel) : Color.red)
                }
                .accessibilityLabel(t("清空日志"))
                .disabled(snapshot.entries.isEmpty)
            }
        }
        .overlay(alignment: .bottom) {
            if let toast = copiedToast {
                DSFloatingToast(text: toast)
                    .padding(.bottom, 20)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .onDisappear {
            toastTask?.cancel()
            toastTask = nil
            clearTask?.cancel()
            clearTask = nil
            actionTask?.cancel()
            actionTask = nil
        }
        .alert(
            t("清空全部分流日志？"),
            isPresented: $confirmClearLogs
        ) {
            Button(t("取消"), role: .cancel) {}
            Button(t("清空日志"), role: .destructive) {
                let token = UUID()
                clearTaskToken = token
                clearingLogs = true
                clearEpoch &+= 1
                snapshot = .empty
                clearTask?.cancel()
                clearTask = Task {
                    defer {
                        if clearTaskToken == token {
                            clearEpoch &+= 1
                            clearingLogs = false
                            clearTask = nil
                        }
                    }
                    DSHaptics.warning()
                    await model.clearSplitRuleLogs()
                    guard !Task.isCancelled, clearTaskToken == token else { return }
                    showToast(t("已清空分流日志"))
                }
            }
        } message: {
            Text(t("将清空当前记录的域名与 IP 分流命中日志，不影响分流规则配置。"))
        }
        .sheet(item: $selectedEntry) { entry in
            SplitRuleLogDetailSheet(
                entry: entry,
                language: model.settings.language,
                onCopy: { text, label in
                    DSHaptics.success()
                    UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: text]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)])
                    showToast(label)
                },
                onFilterHost: { host in
                    searchText = host
                    selectedEntry = nil
                },
                onQuickAddRule: { pattern, matchType, action in
                    actionTask?.cancel()
                    actionTask = Task {
                        let res = await model.addRuleFromSplitLog(pattern: pattern, matchType: matchType, action: action, originalAction: entry.action, originalDetail: entry.ruleDetail)
                        guard !Task.isCancelled else { return }
                        if selectedEntry?.id == entry.id {
                            selectedEntry = nil
                        }
                        showToast(t(res.message))
                    }
                }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .task(id: "\(model.connected)-\(paused)-\(scenePhase == .active)") {
            let initialEpoch = clearEpoch
            let initial = await Task.detached(priority: .userInitiated) {
                SplitRuleLogStore.shared.loadSnapshot()
            }.value
            if !Task.isCancelled && !clearingLogs && initialEpoch == clearEpoch {
                snapshot = initial
            }
            guard scenePhase == .active && !paused && model.connected else { return }
            while !Task.isCancelled {
                if !clearingLogs {
                    let epochBefore = clearEpoch
                    if let latest = await model.fetchSplitRuleLogs(),
                       !Task.isCancelled,
                       !clearingLogs,
                       epochBefore == clearEpoch,
                       latest != snapshot {
                        snapshot = latest
                    }
                }
                do { try await Task.sleep(for: .milliseconds(800)) } catch { break }
            }
        }
    }

    // MARK: - Plan A: Minimal Segmented Action Filter Capsule (No Counts)

    private var actionFilterBar: some View {
        let allCases = ActionFilter.allCases
        return HStack(spacing: 0) {
            ForEach(Array(allCases.enumerated()), id: \.element.id) { index, item in
                let selected = actionFilter == item
                let nextSelected = (index + 1 < allCases.count) && (actionFilter == allCases[index + 1])
                Button {
                    DSHaptics.tap()
                    withAnimation(.snappy(duration: 0.22)) {
                        actionFilter = item
                    }
                } label: {
                    HStack(spacing: 5) {
                        if !selected && item != .all {
                            Circle()
                                .fill(filterAccentColor(item))
                                .frame(width: 6, height: 6)
                        }
                        Text(t(LocalizedText(item.label)))
                            .font(.footnote.weight(selected ? .semibold : .medium))
                            .foregroundStyle(selected ? .white : .primary)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 7)
                    .background {
                        if selected {
                            Capsule()
                                .fill(filterAccentColor(item))
                                .matchedGeometryEffect(id: "splitLogActiveFilterPill", in: filterPillNamespace)
                                .shadow(color: filterAccentColor(item).opacity(isDark ? 0.35 : 0.22), radius: 5, y: 2)
                        }
                    }
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])

                if index + 1 < allCases.count {
                    Rectangle()
                        .fill(isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.08))
                        .frame(width: 0.5, height: 14)
                        .opacity((selected || nextSelected) ? 0 : 1)
                }
            }
        }
        .padding(3)
        .background(
            Capsule()
                .fill(isDark ? Color.white.opacity(0.07) : Color.black.opacity(0.055))
                .overlay(
                    Capsule()
                        .strokeBorder(isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.05), lineWidth: 0.75)
                )
        )
    }

    // MARK: - Frosted Capsule Search Bar + Inline Protocol Dropdown

    private var searchAndProtoBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.footnote.weight(.medium))
                .foregroundStyle(.secondary)

            TextField(t("搜索域名、IP 或规则"), text: $searchText)
                .font(.subheadline)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)

            if !searchText.isEmpty {
                Button {
                    searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(.tertiary)
                }
                .accessibilityLabel(t("清除"))
                .buttonStyle(DSTactileButtonStyle())
            }

            Menu {
                ForEach(ProtoFilter.allCases) { proto in
                    Button {
                        protoFilter = proto
                    } label: {
                        HStack {
                            Text(t(LocalizedText(proto.label)))
                            if protoFilter == proto {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            } label: {
                HStack(spacing: 3) {
                    Text(t(LocalizedText(protoFilter.label)))
                        .font(.caption.weight(.semibold))
                    Image(systemName: "chevron.down")
                        .font(.system(size: 9, weight: .bold))
                }
                .foregroundStyle(protoFilter == .all ? .secondary : DSTheme.sapphire)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    Capsule().fill(isDark ? Color.white.opacity(0.09) : Color(.systemGray6))
                )
            }
        }
        .padding(.leading, 13)
        .padding(.trailing, 7)
        .padding(.vertical, 7)
        .background(
            Capsule()
                .fill(SettingsBentoColors.cardFill(isDark: isDark))
                .overlay(
                    Capsule()
                        .strokeBorder(isDark ? Color.white.opacity(0.11) : Color.black.opacity(0.06), lineWidth: 0.75)
                )
                .shadow(color: Color.black.opacity(isDark ? 0.20 : 0.03), radius: 6, y: 2)
        )
    }

    // MARK: - Compact Two-Line Unified Bento Log Row

    private func logRow(_ entry: SplitRuleLogEntry) -> some View {
        Button {
            selectedEntry = entry
        } label: {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 1.5, style: .continuous)
                    .fill(actionColor(entry.action))
                    .frame(width: 3)
                    .padding(.vertical, 2)

                VStack(alignment: .leading, spacing: 5) {
                    HStack(alignment: .center, spacing: 8) {
                        Text(entry.displayTarget)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Spacer(minLength: 4)

                        Text(t(LocalizedText(entry.action.label)))
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(actionColor(entry.action))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2.5)
                            .background(
                                Capsule().fill(actionColor(entry.action).opacity(isDark ? 0.22 : 0.12))
                            )
                    }

                    HStack(alignment: .center, spacing: 6) {
                        Text(entry.proto)
                            .font(.system(size: 10, weight: .semibold, design: .rounded))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                RoundedRectangle(cornerRadius: 5, style: .continuous)
                                    .fill(isDark ? Color.white.opacity(0.08) : Color(.systemGray6))
                            )

                        Text(entry.ruleDetail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)

                        Spacer(minLength: 6)

                        Text(Self.formatTime(entry.timestamp))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
        .contextMenu {
            if let quickTarget = Self.defaultQuickRuleTarget(for: entry) {
                Section {
                    Button {
                        actionTask?.cancel()
                        DSHaptics.success()
                        actionTask = Task {
                            let res = await model.addRuleFromSplitLog(pattern: quickTarget.pattern, matchType: quickTarget.matchType, action: .proxy, originalAction: entry.action, originalDetail: entry.ruleDetail)
                            guard !Task.isCancelled else { return }
                            showToast(t(res.message))
                        }
                    } label: {
                        Label(t("设为代理"), systemImage: "globe")
                    }
                    Button {
                        actionTask?.cancel()
                        DSHaptics.success()
                        actionTask = Task {
                            let res = await model.addRuleFromSplitLog(pattern: quickTarget.pattern, matchType: quickTarget.matchType, action: .direct, originalAction: entry.action, originalDetail: entry.ruleDetail)
                            guard !Task.isCancelled else { return }
                            showToast(t(res.message))
                        }
                    } label: {
                        Label(t("设为直连"), systemImage: "arrow.forward.circle")
                    }
                    Button(role: .destructive) {
                        actionTask?.cancel()
                        DSHaptics.warning()
                        actionTask = Task {
                            let res = await model.addRuleFromSplitLog(pattern: quickTarget.pattern, matchType: quickTarget.matchType, action: .reject, originalAction: entry.action, originalDetail: entry.ruleDetail)
                            guard !Task.isCancelled else { return }
                            showToast(t(res.message))
                        }
                    } label: {
                        Label(t("设为拒绝"), systemImage: "hand.raised")
                    }
                }
            }
            if !entry.host.isEmpty {
                Button {
                    DSHaptics.success()
                    UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: entry.host]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)])
                    showToast(t("已复制域名"))
                } label: {
                    Label(t("复制域名"), systemImage: "doc.on.doc")
                }
            }
            if !entry.resolvedIP.isEmpty {
                Button {
                    DSHaptics.success()
                    UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: entry.resolvedIP]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)])
                    showToast(t("已复制 IP"))
                } label: {
                    Label(t("复制 IP"), systemImage: "network")
                }
            }
            let filterTarget = !entry.host.isEmpty ? entry.host : entry.resolvedIP
            if !filterTarget.isEmpty {
                Button {
                    searchText = filterTarget
                } label: {
                    Label(t(entry.host.isEmpty ? "仅看此 IP" : "仅看此域名"), systemImage: "line.3.horizontal.decrease.circle")
                }
            }
        }
    }

    // MARK: - Empty State

    private var emptyStateView: some View {
        VStack(spacing: 10) {
            Spacer()
            Image(systemName: model.connected ? "doc.text.magnifyingglass" : "bolt.slash")
                .font(.system(size: 34, weight: .light))
                .foregroundStyle(.secondary)
            Text(t(emptyTitle))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)
            Text(t(emptySubtitle))
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 36)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Helpers

    private var statusDotColor: Color {
        if !model.connected { return Color(.systemGray3) }
        return paused ? .orange : DSTheme.emerald
    }

    private var statusSubtitle: LocalizedText {
        if !model.connected { return "未连接" }
        return paused ? "已暂停" : "实时记录中"
    }

    private var emptyTitle: LocalizedText {
        if !model.connected { return "VPN 未连接" }
        if !searchText.isEmpty || actionFilter != .all || protoFilter != .all { return "无匹配记录" }
        return "等待新的网络请求"
    }

    private var emptySubtitle: LocalizedText {
        if !model.connected { return "连接 VPN 后将自动记录代理、直连与广告拦截命中明细。" }
        if !searchText.isEmpty || actionFilter != .all || protoFilter != .all { return "尝试清空搜索词或切换筛选条件。" }
        return "浏览网页或打开应用后，分流命中记录会实时显示在这里。"
    }

    private func filterAccentColor(_ filter: ActionFilter) -> Color {
        switch filter {
        case .all: return DSTheme.sapphire
        case .proxy: return DSTheme.sapphire
        case .direct: return Color(red: 0.04, green: 0.56, blue: 0.39)
        case .reject: return Color(.systemRed)
        }
    }

    private func actionColor(_ action: RuleAction) -> Color {
        switch action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private func showToast(_ text: String) {
        toastTask?.cancel()
        withAnimation(.easeInOut(duration: 0.2)) { copiedToast = text }
        toastTask = Task {
            try? await Task.sleep(for: .seconds(1.5))
            guard !Task.isCancelled else { return }
            withAnimation(.easeInOut(duration: 0.2)) {
                copiedToast = nil
            }
        }
    }

    @MainActor
    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    @MainActor
    static func formatTime(_ ts: TimeInterval) -> String {
        timeFormatter.string(from: Date(timeIntervalSince1970: ts))
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 { return "\(bytes)B" }
        let kb = Double(bytes) / 1024.0
        if kb < 1024 { return String(format: "%.1fKB", kb) }
        let mb = kb / 1024.0
        if mb < 1024 { return String(format: "%.1fMB", mb) }
        let gb = mb / 1024.0
        return String(format: "%.2fGB", gb)
    }

    static func defaultQuickRuleTarget(for entry: SplitRuleLogEntry) -> (pattern: String, matchType: CustomRuleMatchType)? {
        let host = entry.host.trimmingCharacters(in: .whitespacesAndNewlines)
        if !host.isEmpty && !CustomSplitRuleHelper.isIPv6Literal(host) {
            if CustomSplitRuleHelper.detectIPv4(host) {
                return (host, .ip)
            }
            if let root = CustomSplitRuleHelper.extractRootDomain(from: host) {
                return (root, .suffix)
            }
            return (host, .exact)
        }
        let ip = entry.resolvedIP.trimmingCharacters(in: .whitespacesAndNewlines)
        if CustomSplitRuleHelper.detectIPv4(ip) {
            return (ip, .ip)
        }
        return nil
    }
}

// MARK: - Request Detail Half-Sheet

private struct SplitRuleLogDetailSheet: View {
    let entry: SplitRuleLogEntry
    let language: AppLanguage
    let onCopy: (String, String) -> Void
    let onFilterHost: (String) -> Void
    let onQuickAddRule: (String, CustomRuleMatchType, RuleAction) -> Void
    @State private var useRootDomain = true
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: language) }

    private var actionColor: Color {
        switch entry.action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private static let fullTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM/dd HH:mm:ss"
        return f
    }()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                // Header
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(entry.displayTarget)
                            .font(.headline)
                            .lineLimit(2)
                        Text(t(LocalizedText(entry.action.label)))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(actionColor)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Capsule().fill(actionColor.opacity(isDark ? 0.22 : 0.12)))
                        Spacer(minLength: 0)
                    }
                    Text(entry.proto)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                // Key-value detail card
                VStack(spacing: 0) {
                    detailRow(t("命中策略"), value: t(LocalizedText(entry.action.label)), valueColor: actionColor)
                    Divider().padding(.leading, 14)
                    detailRow(t("规则来源"), value: entry.ruleDetail)
                    if !entry.resolvedIP.isEmpty {
                        Divider().padding(.leading, 14)
                        detailRow(t("目标地址"), value: entry.port > 0 ? "\(entry.resolvedIP):\(entry.port)" : entry.resolvedIP)
                    }
                    Divider().padding(.leading, 14)
                    detailRow(t("记录时间"), value: Self.fullTimeFormatter.string(from: Date(timeIntervalSince1970: entry.timestamp)))
                    if entry.action == .proxy && (entry.rxBytes > 0 || entry.txBytes > 0) {
                        Divider().padding(.leading, 14)
                        detailRow(t("会话流量"), value: "↓ \(SplitRuleLogView.formatBytes(entry.rxBytes))  ↑ \(SplitRuleLogView.formatBytes(entry.txBytes))")
                    } else if !entry.note.isEmpty {
                        Divider().padding(.leading, 14)
                        detailRow(t("处理结果"), value: entry.note)
                    }
                }
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(Color(.secondarySystemGroupedBackground))
                )

                // One-tap add to Log Custom Rules
                quickRuleSection

                // Quick action buttons
                HStack(spacing: 10) {
                    if !entry.host.isEmpty {
                        Button {
                            onCopy(entry.host, t("已复制域名"))
                        } label: {
                            Text(t("复制域名"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 11)
                                .background(Capsule().fill(Color(.secondarySystemGroupedBackground)))
                        }
                        .buttonStyle(DSTactileButtonStyle())
                    }

                    if !entry.resolvedIP.isEmpty {
                        Button {
                            onCopy(entry.resolvedIP, t("已复制 IP"))
                        } label: {
                            Text(t("复制 IP"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 11)
                                .background(Capsule().fill(Color(.secondarySystemGroupedBackground)))
                        }
                        .buttonStyle(DSTactileButtonStyle())
                    }

                    let filterTarget = !entry.host.isEmpty ? entry.host : entry.resolvedIP
                    if !filterTarget.isEmpty {
                        Button {
                            onFilterHost(filterTarget)
                        } label: {
                            Text(t(entry.host.isEmpty ? "仅看此 IP" : "仅看此域名"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(DSTheme.sapphire)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 11)
                                .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
                        }
                        .buttonStyle(DSTactileButtonStyle())
                    }
                }

                }
                .padding(.horizontal, 18)
                .padding(.top, 10)
                .padding(.bottom, 20)
            }
            .scrollIndicators(.hidden)
            .background(SettingsBentoBackground())
            .navigationTitle(t("请求详情"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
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
    }

    @ViewBuilder
    private var quickRuleSection: some View {
        let host = entry.host.trimmingCharacters(in: .whitespacesAndNewlines)
        let rootDomain = CustomSplitRuleHelper.extractRootDomain(from: host)
        let hostIsIPv4 = CustomSplitRuleHelper.detectIPv4(host)
        let hostIsIPv6 = CustomSplitRuleHelper.isIPv6Literal(host)
        let resolvedIPv4 = CustomSplitRuleHelper.detectIPv4(entry.resolvedIP) ? entry.resolvedIP : nil

        let target: (pattern: String, matchType: CustomRuleMatchType)? = {
            if !host.isEmpty && !hostIsIPv6 {
                if hostIsIPv4 { return (host, .ip) }
                if let root = rootDomain, useRootDomain { return (root, .suffix) }
                return (host, .exact)
            }
            if let ip = resolvedIPv4 { return (ip, .ip) }
            return nil
        }()

        VStack(spacing: 10) {
            if let root = rootDomain {
                HStack(spacing: 4) {
                    Button {
                        withAnimation(.snappy(duration: 0.18)) { useRootDomain = true }
                    } label: {
                        Text("\(t("主域名")) *\(root.hasPrefix(".") ? root : "." + root)")
                            .font(.caption.weight(useRootDomain ? .semibold : .medium))
                            .foregroundStyle(useRootDomain ? .primary : .secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .padding(.horizontal, 8)
                            .background(
                                Capsule().fill(useRootDomain ? (isDark ? Color(white: 0.24) : Color.white) : Color.clear)
                            )
                    }
                    .buttonStyle(DSTactileButtonStyle())
                    .accessibilityAddTraits(useRootDomain ? .isSelected : [])

                    Button {
                        withAnimation(.snappy(duration: 0.18)) { useRootDomain = false }
                    } label: {
                        Text("\(t("仅")) \(host)")
                            .font(.caption.weight(!useRootDomain ? .semibold : .medium))
                            .foregroundStyle(!useRootDomain ? .primary : .secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .padding(.horizontal, 8)
                            .background(
                                Capsule().fill(!useRootDomain ? (isDark ? Color(white: 0.24) : Color.white) : Color.clear)
                            )
                    }
                    .buttonStyle(DSTactileButtonStyle())
                    .accessibilityAddTraits(!useRootDomain ? .isSelected : [])
                }
                .padding(3)
                .background(Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.systemGray5)))
            }

            if let target {
                HStack(spacing: 8) {
                    quickRuleButton(title: t("设为代理"), color: DSTheme.sapphire) {
                        onQuickAddRule(target.pattern, target.matchType, .proxy)
                    }
                    quickRuleButton(title: t("设为直连"), color: Color(red: 0.04, green: 0.56, blue: 0.39)) {
                        onQuickAddRule(target.pattern, target.matchType, .direct)
                    }
                    quickRuleButton(title: t("设为拒绝"), color: Color(.systemRed)) {
                        onQuickAddRule(target.pattern, target.matchType, .reject)
                    }
                }
                Text(t("将自动写入「日志自定义规则」并立即生效"))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else {
                Text(t("当前分流索引暂不支持纯 IPv6 地址规则"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Color(.secondarySystemGroupedBackground))
                    )
            }
        }
    }

    private func quickRuleButton(title: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 11)
                .background(Capsule().fill(color))
        }
        .buttonStyle(DSTactileButtonStyle())
    }

    private func detailRow(_ label: String, value: String, valueColor: Color = .primary) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }
}
