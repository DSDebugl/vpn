import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct AnyTLSSubscriptionsManageView: View {
    var model: VPNModel

    @Environment(\.colorScheme) private var colorScheme
    @State private var showImportSheet = false
    @State private var importMode: ImportMode = .subscriptionURL
    @State private var urlInput = ""
    @State private var contentInput = ""
    @State private var nameInput = ""
    @State private var editingSubscription: GLaDOSSubscriptionBundle?
    @State private var editNameInput = ""
    @State private var editURLInput = ""
    @State private var pendingDeleteSubscription: GLaDOSSubscriptionBundle?
    @State private var refreshingSubscriptionID: String?
    @State private var refreshingAll = false
    @State private var toastMessage: String?
    @State private var toastTask: Task<Void, Never>?
    @State private var refreshTask: Task<Void, Never>?
    @State private var refreshTaskToken = UUID()

    private var isBusyWorking: Bool {
        model.isAnyTLSBusy || refreshingAll || refreshingSubscriptionID != nil
    }

    private var isDark: Bool { colorScheme == .dark }
    private var rowBackground: Color {
        SettingsBentoColors.cardFill(isDark: isDark)
    }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private enum ImportMode: String, CaseIterable, Identifiable {
        case subscriptionURL = "订阅链接"
        case rawContent = "订阅文本"
        case singleURI = "单条节点"
        var id: String { rawValue }
    }

    private func isActiveSubscription(_ sub: GLaDOSSubscriptionBundle) -> Bool {
        let activeID = model.gladosActiveSubscriptionID ?? model.gladosSubscriptions.first?.id
        return sub.id == activeID
    }

    private var hasAnyRefreshableURL: Bool {
        model.gladosSubscriptions.contains { model.gladosStore.subscriptionURL(for: $0.id) != nil }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            if model.gladosSubscriptions.isEmpty && model.gladosManualNodes.isEmpty {
                emptyStateView
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        if let err = model.gladosError, !err.isEmpty {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                                Text(t(LocalizedText(err)))
                                    .font(.caption)
                                    .foregroundStyle(Color(.label))
                                Spacer()
                            }
                            .padding(12)
                            .background(
                                RoundedRectangle(cornerRadius: 14, style: .continuous)
                                    .fill(Color.orange.opacity(isDark ? 0.18 : 0.10))
                            )
                        }

                        if let toast = toastMessage {
                            HStack(spacing: 8) {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(DSTheme.emerald)
                                Text(toast)
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer()
                            }
                            .padding(12)
                            .background(
                                RoundedRectangle(cornerRadius: 14, style: .continuous)
                                    .fill(DSTheme.emerald.opacity(isDark ? 0.18 : 0.10))
                            )
                            .transition(.opacity)
                        }

                        if !model.gladosSubscriptions.isEmpty {
                            Text(t("同时仅启用 1 个订阅 · 切换后自动载入对应节点分组"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .center)
                                .padding(.top, 2)

                            ForEach(model.gladosSubscriptions) { sub in
                                subscriptionCard(sub, active: isActiveSubscription(sub))
                            }
                        }

                        // Manual nodes section
                        VStack(alignment: .leading, spacing: 8) {
                            Text(t("手动自建节点"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 4)
                                .padding(.top, model.gladosSubscriptions.isEmpty ? 2 : 6)

                            NavigationLink {
                                ManualAnyTLSNodesView(model: model)
                            } label: {
                                manualNodesCard
                            }
                            .buttonStyle(DSTactileButtonStyle())
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 10)
                    .padding(.bottom, 28)
                }
                .scrollIndicators(.hidden)
                .scrollDismissesKeyboard(.interactively)
            }
        }
        .navigationTitle(t("订阅管理"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                if hasAnyRefreshableURL {
                    Button {
                        guard !isBusyWorking else { return }
                        let token = UUID()
                        refreshTaskToken = token
                        refreshingAll = true
                        refreshTask?.cancel()
                        refreshTask = Task { @MainActor in
                            defer {
                                if refreshTaskToken == token {
                                    refreshingAll = false
                                    refreshTask = nil
                                }
                            }
                            DSHaptics.tap()
                            await model.refreshAllGLaDOSSubscriptions()
                            if !Task.isCancelled, refreshTaskToken == token, model.gladosError == nil {
                                showToast(t("已更新全部订阅"))
                            }
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(refreshingAll ? DSTheme.sapphire : .primary)
                            .symbolEffect(.rotate, isActive: refreshingAll)
                    }
                    .tint(refreshingAll ? DSTheme.sapphire : .primary)
                    .disabled(isBusyWorking)
                    .accessibilityLabel(t("全部更新"))
                }

                Button {
                    guard !isBusyWorking else { return }
                    model.gladosError = nil
                    showImportSheet = true
                } label: {
                    Image(systemName: "plus")
                        .font(.subheadline.weight(.semibold))
                }
                .disabled(isBusyWorking)
                .accessibilityLabel(t("导入订阅"))
            }
        }
        .onAppear {
            model.gladosError = nil
            model.reloadGLaDOSState()
        }
        .onDisappear {
            toastTask?.cancel()
            refreshTask?.cancel()
            refreshTask = nil
        }
        .sheet(isPresented: $showImportSheet) {
            importSheet
        }
        .sheet(item: $editingSubscription, onDismiss: { model.gladosError = nil }) { sub in
            editSubscriptionSheet(sub)
        }
        .alert(
            t("删除订阅"),
            isPresented: Binding(
                get: { pendingDeleteSubscription != nil },
                set: { if !$0 { pendingDeleteSubscription = nil } }
            ),
            presenting: pendingDeleteSubscription
        ) { sub in
            Button(t("取消"), role: .cancel) { pendingDeleteSubscription = nil }
            Button(t("删除"), role: .destructive) {
                guard !isBusyWorking else { pendingDeleteSubscription = nil; return }
                DSHaptics.warning()
                model.deleteGLaDOSSubscription(id: sub.id)
                pendingDeleteSubscription = nil
            }
        } message: { sub in
            Text("\(t("确定删除订阅"))「\(sub.name)」\(t("及其关联的自定义分组与规则绑定吗？"))")
        }
    }

    // MARK: - Empty State

    private var emptyStateView: some View {
        VStack(spacing: 14) {
            if model.gladosImporting {
                ProgressView()
                    .controlSize(.large)
                Text(t("正在导入订阅…"))
                    .font(.headline)
            } else {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .font(.largeTitle)
                    .foregroundStyle(DSTheme.sapphire)
                Text(t("尚未导入 AnyTLS 订阅"))
                    .font(.headline)
                Text(t("支持订阅链接、Clash YAML / Base64 订阅文本，或单条 anytls:// 节点链接。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                if let err = model.gladosError, !err.isEmpty {
                    Text(t(LocalizedText(err)))
                        .font(.caption)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                }
                Button {
                    guard !isBusyWorking else { return }
                    model.gladosError = nil
                    showImportSheet = true
                } label: {
                    Text(t("导入订阅或节点"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 20)
                        .padding(.vertical, 10)
                        .background(Capsule().fill(DSTheme.sapphire))
                }
                .buttonStyle(DSTactileButtonStyle())
                .disabled(isBusyWorking)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(28)
        .background(SettingsBentoCardSurface())
        .padding(.horizontal, 16)
    }

    // MARK: - Subscription Card (Refined Bento + Integrated 3-Column Footer)

    private func subscriptionCard(_ sub: GLaDOSSubscriptionBundle, active: Bool) -> some View {
        let hasURL = model.gladosStore.subscriptionURL(for: sub.id) != nil
        let isRefreshing = refreshingSubscriptionID == sub.id || (refreshingAll && hasURL)
        let hiddenCount = sub.nodes.filter { model.gladosHiddenNodeIDs.contains($0.id) }.count
        let visibleCount = max(0, sub.nodes.count - hiddenCount)
        let iconTint: Color = active ? DSTheme.emerald : Color(.systemGray)

        return VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 11) {
                // Header: Pastel Badge + Name + Status/Activate Capsule
                HStack(spacing: 11) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill(iconTint.opacity(isDark ? 0.22 : 0.13))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(iconTint.opacity(isDark ? 0.40 : 0.22), lineWidth: 0.75)
                            )
                            .frame(width: 34, height: 34)
                        Image(systemName: "antenna.radiowaves.left.and.right")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(isDark ? iconTint.opacity(0.95) : iconTint)
                    }

                    Text(sub.name.isEmpty ? t("AnyTLS 订阅") : sub.name)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(Color(.label))
                        .lineLimit(1)

                    Spacer(minLength: 8)

                    if active {
                        Text(t("使用中"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(DSTheme.emerald)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(
                                Capsule()
                                    .fill(DSTheme.emerald.opacity(isDark ? 0.22 : 0.13))
                            )
                    } else {
                        Button {
                            withAnimation(.spring(response: 0.26, dampingFraction: 0.86)) {
                                DSHaptics.selection()
                                model.setActiveGLaDOSSubscription(id: sub.id)
                            }
                            if model.gladosError == nil && model.gladosActiveSubscriptionID == sub.id {
                                showToast("\(t("已切换至"))「\(sub.name)」")
                            }
                        } label: {
                            Text(t("启用"))
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(DSTheme.sapphire)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 4.5)
                                .background(
                                    Capsule()
                                        .fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.13))
                                )
                        }
                        .buttonStyle(DSTactileButtonStyle())
                        .disabled(isBusyWorking || model.nodeSwitchingUnavailable)
                    }
                }

                // Metadata Row: Nodes & Traffic | Expiry Tag
                HStack(alignment: .center, spacing: 8) {
                    Text(primaryMetadataText(sub, visibleCount: visibleCount))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)

                    Spacer(minLength: 6)

                    if let expiry = expiryBadgeText(sub) {
                        Text(expiry)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Color(.secondaryLabel))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(
                                Capsule()
                                    .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
                            )
                    }
                }

                // Sleek 4pt Progress Bar
                if let ratio = usageRatio(sub) {
                    GeometryReader { geo in
                        let clamped = min(1.0, max(0.0, ratio))
                        let w = max(0, geo.size.width)
                        ZStack(alignment: .leading) {
                            Capsule()
                                .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                            Capsule()
                                .fill(
                                    active
                                        ? LinearGradient(colors: [DSTheme.sapphire, DSTheme.emerald], startPoint: .leading, endPoint: .trailing)
                                        : LinearGradient(colors: [Color(.systemGray3), Color(.systemGray2)], startPoint: .leading, endPoint: .trailing)
                                )
                                .frame(width: min(w, max(clamped > 0 ? 8 : 0, w * CGFloat(clamped))))
                        }
                    }
                    .frame(height: 4)
                }

                // Updated time + hidden note
                HStack(spacing: 8) {
                    Text(relativeTimeText(sub.updatedAt))
                        .font(.caption2)
                        .foregroundStyle(Color(.tertiaryLabel))
                    if hiddenCount > 0 {
                        Text("· \(t("已隐藏")) \(hiddenCount) \(t("条节点"))")
                            .font(.caption2)
                            .foregroundStyle(Color(.tertiaryLabel))
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 15)
            .padding(.bottom, 13)

            // Integrated 3-Column Flush Action Footer
            SettingsHairlineDivider()

            HStack(spacing: 0) {
                Button {
                    guard hasURL, !isBusyWorking else { return }
                    let token = UUID()
                    refreshTaskToken = token
                    refreshingSubscriptionID = sub.id
                    refreshTask?.cancel()
                    refreshTask = Task { @MainActor in
                        defer {
                            if refreshTaskToken == token {
                                refreshingSubscriptionID = nil
                                refreshTask = nil
                            }
                        }
                        DSHaptics.tap()
                        await model.refreshGLaDOSSubscription(id: sub.id)
                        if !Task.isCancelled, refreshTaskToken == token, model.gladosError == nil {
                            showToast("「\(sub.name)」\(t("已更新"))")
                        }
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "arrow.clockwise")
                            .font(.caption.weight(.semibold))
                            .symbolEffect(.rotate, isActive: isRefreshing)
                        Text(t(isRefreshing ? "更新中" : (hasURL ? "更新订阅" : "本地导入")))
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(isRefreshing ? DSTheme.sapphire : (hasURL ? Color(.label) : Color(.tertiaryLabel)))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .contentShape(Rectangle())
                }
                .buttonStyle(DSTactileButtonStyle(scale: 0.97))
                .disabled(!hasURL || isBusyWorking)

                Rectangle()
                    .fill(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06))
                    .frame(width: 0.75, height: 16)

                Button {
                    editNameInput = sub.name
                    editURLInput = model.gladosStore.subscriptionURL(for: sub.id)?.absoluteString ?? ""
                    editingSubscription = sub
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "pencil")
                            .font(.caption.weight(.semibold))
                        Text(t("编辑"))
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(Color(.label))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .contentShape(Rectangle())
                }
                .buttonStyle(DSTactileButtonStyle())
                .disabled(isBusyWorking)

                Rectangle()
                    .fill(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06))
                    .frame(width: 0.75, height: 16)

                Menu {
                    if let url = model.gladosStore.subscriptionURL(for: sub.id) {
                        Button {
                            DSHaptics.success()
                            UIPasteboard.general.setItems(
                                [[UTType.utf8PlainText.identifier: url.absoluteString]],
                                options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)]
                            )
                            showToast(t("已复制订阅链接"))
                        } label: {
                            Label(t("复制订阅链接"), systemImage: "doc.on.doc")
                        }
                    }

                    if hiddenCount > 0 {
                        Button {
                            model.restoreHiddenGLaDOSNodes(forSubscriptionID: sub.id)
                            showToast("\(t("已恢复")) \(hiddenCount) \(t("条隐藏节点"))")
                        } label: {
                            Label("\(t("恢复隐藏节点")) (\(hiddenCount))", systemImage: "eye")
                        }
                        .disabled(isBusyWorking)
                    }

                    if !active {
                        Button {
                            DSHaptics.selection()
                            model.setActiveGLaDOSSubscription(id: sub.id)
                            if model.gladosError == nil && model.gladosActiveSubscriptionID == sub.id {
                                showToast("\(t("已切换至"))「\(sub.name)」")
                            }
                        } label: {
                            Label(t("设为当前启用订阅"), systemImage: "checkmark.circle")
                        }
                        .disabled(isBusyWorking || model.nodeSwitchingUnavailable)
                    }

                    Divider()

                    Button(role: .destructive) {
                        pendingDeleteSubscription = sub
                    } label: {
                        Label(t("删除订阅"), systemImage: "trash")
                    }
                    .disabled(isBusyWorking)
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "ellipsis.circle")
                            .font(.caption.weight(.semibold))
                        Text(t("更多"))
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(Color(.label))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .contentShape(Rectangle())
                }
            }
        }
        .background(SettingsBentoCardSurface())
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(active ? DSTheme.emerald.opacity(isDark ? 0.48 : 0.36) : Color.clear, lineWidth: 1)
        )
    }

    private var manualNodesCard: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.purple.opacity(isDark ? 0.22 : 0.13))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(Color.purple.opacity(isDark ? 0.40 : 0.22), lineWidth: 0.75)
                    )
                    .frame(width: 34, height: 34)
                Image(systemName: "link")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(isDark ? Color.purple.opacity(0.95) : .purple)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(t("自建节点"))
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Color(.label))
                Text(model.gladosManualNodes.isEmpty
                     ? t("点击添加单条 anytls:// 手动节点")
                     : "\(model.gladosManualNodes.count) \(t("个手动节点 · 长期有效"))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Color(.tertiaryLabel))
        }
        .padding(14)
        .background(SettingsBentoCardSurface())
    }

    // MARK: - Formatting Helpers

    private func usageRatio(_ sub: GLaDOSSubscriptionBundle) -> Double? {
        guard let used = sub.usedBytes, let total = sub.totalBytes, total > 0 else { return nil }
        return Double(used) / Double(total)
    }

    private func primaryMetadataText(_ sub: GLaDOSSubscriptionBundle, visibleCount: Int) -> String {
        if let used = sub.usedBytes, let total = sub.totalBytes, total > 0 {
            return "\(visibleCount) \(t("节点")) · \(VPNModel.formatTraffic(UInt64(max(0, used)))) / \(VPNModel.formatTraffic(UInt64(max(0, total))))"
        }
        return "\(visibleCount) \(t("节点"))"
    }

    private func relativeTimeText(_ date: Date) -> String {
        let diff = max(0, Int(Date().timeIntervalSince(date)))
        if diff < 60 { return t("刚刚更新") }
        if diff < 3600 { return "\(diff / 60) \(t("分钟前更新"))" }
        if diff < 86400 { return "\(diff / 3600) \(t("小时前更新"))" }
        return "\(diff / 86400) \(t("天前更新"))"
    }

    private func expiryBadgeText(_ sub: GLaDOSSubscriptionBundle) -> String? {
        guard let ts = sub.expireTimestamp, ts > 0 else { return nil }
        let expDate = Date(timeIntervalSince1970: ts)
        if expDate <= Date() { return t("已过期") }
        let days = max(0, Calendar.current.dateComponents([.day], from: Date(), to: expDate).day ?? 0)
        return "\(t("剩")) \(days) \(t("天"))"
    }

    private func showToast(_ text: String) {
        toastTask?.cancel()
        withAnimation(.easeInOut(duration: 0.2)) {
            toastMessage = text
        }
        toastTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2.2))
            guard !Task.isCancelled else { return }
            if toastMessage == text {
                withAnimation(.easeInOut(duration: 0.2)) {
                    toastMessage = nil
                }
            }
        }
    }

    // MARK: - Edit Subscription Sheet

    private func editSubscriptionSheet(_ sub: GLaDOSSubscriptionBundle) -> some View {
        NavigationStack {
            Form {
                Section(t("订阅备注名称")) {
                    TextField(t("例如：Glados"), text: $editNameInput)
                }
                .listRowBackground(rowBackground)

                Section {
                    TextField(t("https://...（留空则仅保留本地订阅）"), text: $editURLInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                } header: {
                    Text(t("订阅更新链接"))
                } footer: {
                    Text(t("修改名称或更新链接不会影响已创建的自定义分组与分流规则绑定。"))
                }
                .listRowBackground(rowBackground)

                if let err = model.gladosError, !err.isEmpty {
                    Section {
                        Text(t(LocalizedText(err)))
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    .listRowBackground(rowBackground)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollIndicators(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(SettingsBentoBackground())
            .navigationTitle(t("编辑订阅"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) {
                        model.gladosError = nil
                        editingSubscription = nil
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("保存")) {
                        model.gladosError = nil
                        model.updateGLaDOSSubscription(
                            id: sub.id,
                            name: editNameInput,
                            urlString: editURLInput
                        )
                        if model.gladosError == nil {
                            editingSubscription = nil
                            showToast(t("订阅信息已保存"))
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(isBusyWorking || editNameInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    // MARK: - Import Sheet

    private var importSheet: some View {
        NavigationStack {
            Form {
                Section(t("导入方式")) {
                    Picker(t("方式"), selection: $importMode) {
                        ForEach(ImportMode.allCases) { mode in
                            Text(t(LocalizedText(mode.rawValue))).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                }
                .listRowBackground(rowBackground)

                if importMode != .singleURI {
                    Section(t("订阅备注名称")) {
                        TextField(t("例如：我的机场订阅"), text: $nameInput)
                    }
                    .listRowBackground(rowBackground)
                }

                switch importMode {
                case .subscriptionURL:
                    Section(t("订阅链接")) {
                        TextField("https://...", text: $urlInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                    }
                    .listRowBackground(rowBackground)
                case .rawContent:
                    Section(t("粘贴 Clash YAML / Base64 / URI 列表")) {
                        TextEditor(text: $contentInput)
                            .frame(minHeight: 160)
                            .font(.caption.monospaced())
                    }
                    .listRowBackground(rowBackground)
                case .singleURI:
                    Section(t("粘贴 anytls:// 节点链接")) {
                        TextField(t("anytls://password@host:port?sni=...#名称"), text: $contentInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    .listRowBackground(rowBackground)
                }

                if let err = model.gladosError, !err.isEmpty {
                    Section {
                        Text(t(LocalizedText(err)))
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    .listRowBackground(rowBackground)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollIndicators(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(SettingsBentoBackground())
            .navigationTitle(t("导入 AnyTLS"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) { model.gladosError = nil; showImportSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("导入")) {
                        guard !isBusyWorking else { return }
                        model.gladosError = nil
                        let cleanName = nameInput.trimmingCharacters(in: .whitespacesAndNewlines)
                        switch importMode {
                        case .subscriptionURL:
                            let u = urlInput
                            showImportSheet = false
                            urlInput = ""
                            contentInput = ""
                            nameInput = ""
                            Task { await model.importGLaDOSSubscription(urlString: u, name: cleanName) }
                        case .rawContent:
                            model.importGLaDOSContent(contentInput, name: cleanName)
                            if model.gladosError == nil {
                                showImportSheet = false
                                urlInput = ""
                                contentInput = ""
                                nameInput = ""
                            }
                        case .singleURI:
                            model.addManualAnyTLSNode(uri: contentInput)
                            if model.gladosError == nil {
                                showImportSheet = false
                                urlInput = ""
                                contentInput = ""
                                nameInput = ""
                            }
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(isBusyWorking || (importMode == .subscriptionURL
                              ? urlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                              : contentInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                }
            }
        }
    }
}

// MARK: - Manual AnyTLS Nodes Management View

struct ManualAnyTLSNodesView: View {
    var model: VPNModel

    @Environment(\.colorScheme) private var colorScheme
    @State private var showAddSheet = false
    @State private var newURIInput = ""
    @State private var editingNode: AnyTLSNode?
    @State private var editURIInput = ""
    @State private var pendingDeleteNode: AnyTLSNode?
    @State private var copiedNodeID: String?
    @State private var copyResetTask: Task<Void, Never>?

    private var isDark: Bool { colorScheme == .dark }
    private var rowBackground: Color {
        SettingsBentoColors.cardFill(isDark: isDark)
    }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func regionTint(_ code: String) -> Color {
        switch code {
        case "JP": return DSTheme.sapphire
        case "SG": return .teal
        case "HK": return .cyan
        case "US": return .indigo
        case "TW": return DSTheme.emerald
        default: return .purple
        }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let err = model.gladosError, !err.isEmpty {
                        Text(t(LocalizedText(err)))
                            .font(.caption)
                            .foregroundStyle(.red)
                            .padding(.horizontal, 4)
                    }

                    if model.gladosManualNodes.isEmpty {
                        VStack(spacing: 12) {
                            Image(systemName: "link.badge.plus")
                                .font(.title2)
                                .foregroundStyle(.purple)
                            Text(t("暂无手动自建节点"))
                                .font(.subheadline.weight(.semibold))
                            Text(t("添加的单条 anytls:// 节点独立保存，不受订阅刷新影响。"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                            Button {
                                model.gladosError = nil
                                newURIInput = ""
                                showAddSheet = true
                            } label: {
                                Text(t("添加手动节点"))
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.white)
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 8)
                                    .background(Capsule().fill(DSTheme.sapphire))
                            }
                            .buttonStyle(DSTactileButtonStyle())
                            .disabled(model.isAnyTLSBusy)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(24)
                        .background(SettingsBentoCardSurface())
                    } else {
                        VStack(spacing: 0) {
                            ForEach(Array(model.gladosManualNodes.enumerated()), id: \.element.id) { idx, node in
                                if idx > 0 {
                                    SettingsHairlineDivider(leading: 56)
                                }
                                manualNodeRow(node)
                            }
                        }
                        .background(SettingsBentoCardSurface())
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 28)
            }
            .scrollIndicators(.hidden)
        }
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle(t("自建节点"))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            model.gladosError = nil
        }
        .onDisappear {
            copyResetTask?.cancel()
        }
        .toolbar {
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                if !model.gladosManualNodes.isEmpty {
                    Button {
                        guard !model.isAnyTLSBusy else { return }
                        Task { await model.measureGLaDOSNodes(nodes: model.gladosManualNodes) }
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
                        .foregroundStyle(model.gladosMeasuring ? DSTheme.sapphire : .primary)
                    }
                    .disabled(model.isAnyTLSBusy)
                }

                Button {
                    model.gladosError = nil
                    newURIInput = ""
                    showAddSheet = true
                } label: {
                    Image(systemName: "plus")
                        .font(.subheadline.weight(.semibold))
                }
                .accessibilityLabel(t("添加手动节点"))
                .disabled(model.isAnyTLSBusy)
            }
        }
        .sheet(isPresented: $showAddSheet) {
            NavigationStack {
                Form {
                    Section(t("粘贴 anytls:// 节点链接")) {
                        TextField(t("anytls://password@host:port?sni=...#名称"), text: $newURIInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .onChange(of: newURIInput) { _, _ in
                                model.gladosError = nil
                            }
                    }
                    .listRowBackground(rowBackground)

                    if let err = model.gladosError, !err.isEmpty {
                        Section {
                            Text(t(LocalizedText(err)))
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                        .listRowBackground(rowBackground)
                    }
                }
                .scrollContentBackground(.hidden)
                .scrollIndicators(.hidden)
                .scrollDismissesKeyboard(.interactively)
                .background(SettingsBentoBackground())
                .navigationTitle(t("添加手动节点"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(t("取消")) {
                            model.gladosError = nil
                            showAddSheet = false
                        }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button(t("添加")) {
                            model.gladosError = nil
                            model.addManualAnyTLSNode(uri: newURIInput)
                            if model.gladosError == nil {
                                showAddSheet = false
                                newURIInput = ""
                            }
                        }
                        .fontWeight(.semibold)
                        .disabled(newURIInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
        .sheet(item: $editingNode) { node in
            NavigationStack {
                Form {
                    Section(t("编辑 anytls:// 节点链接")) {
                        TextEditor(text: $editURIInput)
                            .frame(minHeight: 110)
                            .font(.caption.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .onChange(of: editURIInput) { _, _ in
                                model.gladosError = nil
                            }
                    }
                    .listRowBackground(rowBackground)

                    if let err = model.gladosError, !err.isEmpty {
                        Section {
                            Text(t(LocalizedText(err)))
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                        .listRowBackground(rowBackground)
                    }
                }
                .scrollContentBackground(.hidden)
                .scrollIndicators(.hidden)
                .scrollDismissesKeyboard(.interactively)
                .background(SettingsBentoBackground())
                .navigationTitle(t("编辑手动节点"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(t("取消")) {
                            model.gladosError = nil
                            editingNode = nil
                        }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button(t("保存")) {
                            model.gladosError = nil
                            model.updateManualAnyTLSNode(oldID: node.id, uri: editURIInput)
                            if model.gladosError == nil {
                                editingNode = nil
                            }
                        }
                        .fontWeight(.semibold)
                        .disabled(editURIInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
        .alert(
            t("删除手动节点"),
            isPresented: Binding(
                get: { pendingDeleteNode != nil },
                set: { if !$0 { pendingDeleteNode = nil } }
            ),
            presenting: pendingDeleteNode
        ) { node in
            Button(t("取消"), role: .cancel) { pendingDeleteNode = nil }
            Button(t("删除"), role: .destructive) {
                model.deleteGLaDOSNode(id: node.id)
                pendingDeleteNode = nil
            }
        } message: { node in
            Text(t("确定永久删除手动节点") + "「\(node.localizedDisplayName)」" + t("吗？"))
        }
    }

    private func manualNodeRow(_ node: AnyTLSNode) -> some View {
        let code = node.regionBadgeCode
        let tint = regionTint(code)
        let ms = model.gladosLatenciesMs[node.id]
        let isActive = model.activeGLaDOSNode?.id == node.id

        return HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(tint.opacity(isDark ? 0.22 : 0.13))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .strokeBorder(tint.opacity(isDark ? 0.40 : 0.22), lineWidth: 0.75)
                    )
                    .frame(width: 32, height: 32)
                Text(code)
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(node.localizedDisplayName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.label))
                        .lineLimit(1)
                    if isActive {
                        Text(t("使用中"))
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(DSTheme.emerald)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.20 : 0.12)))
                    }
                }
                Text("\(node.server):\(node.port)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            if let ms {
                let isTimeout = ms < 0
                let pillTint: Color = isTimeout ? .secondary : DSTheme.latencyColor(ms)
                Text(isTimeout ? t("超时") : "\(ms) ms")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(pillTint)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3.5)
                    .background(Capsule().fill(pillTint.opacity(isDark ? 0.18 : 0.12)))
            }

            Menu {
                if !isActive {
                    Button {
                        model.selectGLaDOSNode(node)
                    } label: {
                        Label(t("设为当前主线路"), systemImage: "bolt.fill")
                    }
                    .disabled(model.nodeSwitchingUnavailable || model.isAnyTLSBusy)
                }

                Button {
                    model.gladosError = nil
                    let fullNode = model.gladosStore.node(withID: node.id) ?? node
                    editURIInput = fullNode.shareURI
                    editingNode = node
                } label: {
                    Label(t("编辑链接"), systemImage: "pencil")
                }
                .disabled(model.isAnyTLSBusy)

                Button {
                    let fullNode = model.gladosStore.node(withID: node.id) ?? node
                    DSHaptics.success()
                    UIPasteboard.general.setItems(
                        [[UTType.utf8PlainText.identifier: fullNode.shareURI]],
                        options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)]
                    )
                    copiedNodeID = node.id
                    copyResetTask?.cancel()
                    copyResetTask = Task {
                        try? await Task.sleep(for: .seconds(2))
                        guard !Task.isCancelled else { return }
                        copiedNodeID = nil
                    }
                } label: {
                    Label(t(copiedNodeID == node.id ? "已复制链接" : "复制 anytls:// 链接"), systemImage: "doc.on.doc")
                }

                Divider()

                Button(role: .destructive) {
                    pendingDeleteNode = node
                } label: {
                    Label(t("删除节点"), systemImage: "trash")
                }
                .disabled(model.isAnyTLSBusy)
            } label: {
                Image(systemName: "ellipsis")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color(.secondaryLabel))
                    .padding(8)
                    .contentShape(Rectangle())
            }
            .accessibilityLabel(t("更多"))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }
}
