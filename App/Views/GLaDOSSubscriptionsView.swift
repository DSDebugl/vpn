import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct GLaDOSSubscriptionsView: View {
    var model: VPNModel

    @Environment(\.colorScheme) private var colorScheme
    @State private var expandedGroupIDs: Set<String> = []
    @State private var sortByLatencyGroups: Set<String> = []
    @State private var isBatchMode = false
    @State private var batchSelectedNodeIDs: Set<String> = []
    @State private var batchMoveContext: BatchMoveSheetContext?
    @State private var batchMeasureTask: Task<Void, Never>?
    @State private var batchMeasureToken = UUID()

    @State private var newGroupTargetSub: VPNModel.GLaDOSSubscriptionGroupSection?
    @State private var newGroupName = ""
    @State private var renamingGroup: AnyTLSNodeGroup?
    @State private var renameGroupText = ""
    @State private var pendingDeleteGroup: AnyTLSNodeGroup?
    @State private var pendingDeleteManualNode: AnyTLSNode?
    @State private var bindingContext: RuleBindingSheetContext?
    @State private var batchRuleBindingNodeIDs: [String]?
    @State private var batchAddContext: BatchAddNodesContext?
    @State private var toastMessage: String?
    @State private var toastTask: Task<Void, Never>?
    @State private var deferredBatchAddTask: Task<Void, Never>?

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private struct RuleBindingSheetContext: Identifiable {
        let target: AnyTLSRuleTarget
        let title: String
        var id: String { target.id }
    }

    private struct BatchAddNodesContext: Identifiable {
        let subscriptionScopeID: String
        let subscriptionTitle: String
        let targetGroup: AnyTLSNodeGroup
        var id: String { "\(subscriptionScopeID):\(targetGroup.id)" }
    }

    private struct BatchMoveSheetContext: Identifiable {
        let subSection: VPNModel.GLaDOSSubscriptionGroupSection
        let nodeIDs: [String]
        var id: String { "\(subSection.scopeID):\(nodeIDs.joined(separator: ","))" }
    }

    private var primarySection: VPNModel.GLaDOSSubscriptionGroupSection? {
        model.gladosSubscriptionSections.first(where: { !$0.isManual }) ?? model.gladosSubscriptionSections.first
    }

    private var totalGroupCount: Int {
        model.gladosGroups.count
    }

    private var batchSelectedNodes: [AnyTLSNode] {
        model.allGLaDOSNodes.filter { batchSelectedNodeIDs.contains($0.id) }
    }

    private var batchMoveTargetSection: VPNModel.GLaDOSSubscriptionGroupSection? {
        let selectedIDs = batchSelectedNodeIDs
        guard !selectedIDs.isEmpty else { return nil }
        let matched = model.gladosSubscriptionSections.filter { section in
            section.groups.contains { item in
                item.nodes.contains { selectedIDs.contains($0.id) }
            }
        }
        return matched.count == 1 ? matched.first : nil
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()
            mainScrollContent
        }
        .navigationTitle(t(isBatchMode ? "批量整理" : "节点与分组"))
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(isBatchMode)
        .toolbar {
            if isBatchMode {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(t("取消")) {
                        withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                            isBatchMode = false
                            batchSelectedNodeIDs.removeAll()
                        }
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(t("完成")) {
                        withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                            isBatchMode = false
                            batchSelectedNodeIDs.removeAll()
                        }
                    }
                    .fontWeight(.semibold)
                }
            } else {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        guard !model.isAnyTLSBusy else { return }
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
                }
            }
        }
        .safeAreaInset(edge: .bottom) {
            if isBatchMode {
                batchFloatingDock
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .onAppear {
            model.gladosError = nil
            model.reloadGLaDOSState()
        }
        .onDisappear {
            toastTask?.cancel()
            deferredBatchAddTask?.cancel()
            batchMeasureTask?.cancel()
            batchMeasureTask = nil
        }
        .onChange(of: model.allGLaDOSNodes.map(\.id)) { _, validIDs in
            let validSet = Set(validIDs)
            batchSelectedNodeIDs = batchSelectedNodeIDs.intersection(validSet)
        }
        .alert(
            t("新建自定义分组"),
            isPresented: Binding(
                get: { newGroupTargetSub != nil },
                set: { if !$0 { newGroupTargetSub = nil } }
            ),
            presenting: newGroupTargetSub
        ) { sub in
            TextField(t("例如：常用高速 / 流媒体专用"), text: $newGroupName)
            Button(t("取消"), role: .cancel) { newGroupTargetSub = nil }
            Button(t("创建")) {
                guard !model.isAnyTLSBusy else { newGroupTargetSub = nil; return }
                let name = newGroupName
                let scopeID = sub.scopeID
                let title = t(LocalizedText(sub.title))
                newGroupTargetSub = nil
                if let created = model.createGLaDOSCustomGroup(name: name, subscriptionID: scopeID) {
                    let ctx = BatchAddNodesContext(
                        subscriptionScopeID: scopeID,
                        subscriptionTitle: title,
                        targetGroup: created
                    )
                    deferredBatchAddTask?.cancel()
                    deferredBatchAddTask = Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(250))
                        guard !Task.isCancelled else { return }
                        batchAddContext = ctx
                    }
                }
            }
        } message: { sub in
            Text(t("将在") + "「\(t(LocalizedText(sub.title)))」" + t("下创建独立分组，创建后可立即勾选迁入节点。"))
        }
        .alert(
            t("重命名分组"),
            isPresented: Binding(
                get: { renamingGroup != nil },
                set: { if !$0 { renamingGroup = nil } }
            ),
            presenting: renamingGroup
        ) { grp in
            TextField(t("分组名称"), text: $renameGroupText)
            Button(t("取消"), role: .cancel) { renamingGroup = nil }
            Button(t("保存")) {
                model.renameGLaDOSCustomGroup(id: grp.id, name: renameGroupText)
                renamingGroup = nil
            }
        }
        .alert(
            t("删除自定义分组"),
            isPresented: Binding(
                get: { pendingDeleteGroup != nil },
                set: { if !$0 { pendingDeleteGroup = nil } }
            ),
            presenting: pendingDeleteGroup
        ) { grp in
            Button(t("取消"), role: .cancel) { pendingDeleteGroup = nil }
            Button(t("删除"), role: .destructive) {
                DSHaptics.warning()
                model.deleteGLaDOSCustomGroup(id: grp.id)
                pendingDeleteGroup = nil
            }
        } message: { grp in
            Text(t("删除分组") + "「\(grp.name)」" + t("后，组内节点将恢复按国家自动分组或待定分组。"))
        }
        .alert(
            t("删除手动节点"),
            isPresented: Binding(
                get: { pendingDeleteManualNode != nil },
                set: { if !$0 { pendingDeleteManualNode = nil } }
            ),
            presenting: pendingDeleteManualNode
        ) { node in
            Button(t("取消"), role: .cancel) { pendingDeleteManualNode = nil }
            Button(t("删除"), role: .destructive) {
                DSHaptics.warning()
                model.deleteGLaDOSNode(id: node.id)
                pendingDeleteManualNode = nil
            }
        } message: { node in
            Text(t("确定永久删除手动节点") + "「\(node.localizedDisplayName)」" + t("吗？"))
        }
        .sheet(item: $bindingContext) { ctx in
            AnyTLSRuleBindingSheet(model: model, target: ctx.target, targetTitle: ctx.title)
        }
        .sheet(isPresented: Binding(
            get: { batchRuleBindingNodeIDs != nil },
            set: { if !$0 { batchRuleBindingNodeIDs = nil } }
        )) {
            if let ids = batchRuleBindingNodeIDs {
                BatchRuleBindingSheet(model: model, nodeIDs: ids) { targetName in
                    batchRuleBindingNodeIDs = nil
                    showToast(t("已更新分流规则绑定：") + targetName)
                }
            }
        }
        .sheet(item: $batchAddContext) { ctx in
            BatchAddNodesSheet(
                model: model,
                subscriptionScopeID: ctx.subscriptionScopeID,
                subscriptionTitle: ctx.subscriptionTitle,
                targetGroup: ctx.targetGroup
            )
        }
        .sheet(item: $batchMoveContext) { ctx in
            BatchMoveTargetSheet(
                model: model,
                subSection: ctx.subSection,
                selectedNodeIDs: ctx.nodeIDs
            ) { targetName in
                batchMoveContext = nil
                showToast(t("已移入") + "「\(targetName)」")
                withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                    batchSelectedNodeIDs.removeAll()
                    isBatchMode = false
                }
            }
        }
    }

    // MARK: - Main Scroll Content (Flat 2-Level Hierarchy)

    private var mainScrollContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if let err = model.gladosError, !err.isEmpty {
                    Text(t(LocalizedText(err)))
                        .font(.caption)
                        .foregroundStyle(.red)
                        .padding(.horizontal, 6)
                }

                if let switchErr = model.nodeSwitchError, !switchErr.isEmpty {
                    Text(t(LocalizedText(switchErr)))
                        .font(.caption)
                        .foregroundStyle(.red)
                        .padding(.horizontal, 6)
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

                if model.gladosSubscriptionSections.isEmpty {
                    emptyStateView
                } else {
                    if isBatchMode {
                        Text(t("已选") + " \(batchSelectedNodes.count) " + t("条节点 · 支持跨分组勾选"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .center)
                            .padding(.top, 2)
                    } else {
                        activeSubscriptionStatusStrip
                        quickActionToolbar
                    }

                    if !isBatchMode && model.activeSubscriptionHiddenNodeCount > 0 {
                        hiddenNodesRecoveryBanner
                    }

                    ForEach(model.gladosSubscriptionSections) { subSection in
                        if subSection.isManual && model.gladosSubscriptionSections.count > 1 {
                            HStack(spacing: 6) {
                                Text(t("手动自建节点"))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text("\(subSection.totalNodeCount) " + t("节点"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 4)
                            .padding(.top, 8)
                        }

                        ForEach(subSection.groups) { grpSection in
                            groupCard(grpSection, in: subSection)
                        }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)
            .padding(.bottom, isBatchMode ? 96 : 28)
        }
        .scrollIndicators(.hidden)
        .scrollDismissesKeyboard(.interactively)
    }

    // MARK: - Top Slim Status Strip (Replaces Redundant Outer Accordion)

    private var activeSubscriptionStatusStrip: some View {
        let title = t(LocalizedText(model.activeGLaDOSSubscriptionRemark))
        let nodeCount = model.allGLaDOSNodes.count

        return HStack(spacing: 10) {
            Circle()
                .fill(DSTheme.emerald)
                .frame(width: 8, height: 8)

            Text(t("当前生效：") + "\(title) · \(nodeCount) " + t("节点"))
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Color(.label))
                .lineLimit(1)

            Spacer(minLength: 8)

            NavigationLink {
                AnyTLSSubscriptionsManageView(model: model)
            } label: {
                HStack(spacing: 3) {
                    Text(t("切换订阅"))
                        .font(.caption.weight(.semibold))
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                }
                .foregroundStyle(DSTheme.sapphire)
            }
            .buttonStyle(DSTactileButtonStyle())
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(SettingsBentoCardSurface())
    }

    // MARK: - Quick Action Toolbar (+ 新建分组 | 批量整理 | N 组 · 默认收起)

    private var quickActionToolbar: some View {
        HStack(spacing: 8) {
            if let targetSub = primarySection {
                Button {
                    newGroupName = ""
                    newGroupTargetSub = targetSub
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.caption.weight(.bold))
                        Text(t("新建分组"))
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundStyle(Color(.label))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.10) : Color(.secondarySystemGroupedBackground))
                            .overlay(
                                Capsule()
                                    .strokeBorder(isDark ? Color.white.opacity(0.14) : Color.black.opacity(0.06), lineWidth: 0.75)
                            )
                    )
                }
                .buttonStyle(DSTactileButtonStyle())
            }

            Button {
                withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                    isBatchMode = true
                    batchSelectedNodeIDs.removeAll()
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "checklist")
                        .font(.caption.weight(.semibold))
                    Text(t("批量整理"))
                        .font(.caption.weight(.semibold))
                }
                .foregroundStyle(Color(.label))
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(
                    Capsule()
                        .fill(isDark ? Color.white.opacity(0.10) : Color(.secondarySystemGroupedBackground))
                        .overlay(
                            Capsule()
                                .strokeBorder(isDark ? Color.white.opacity(0.14) : Color.black.opacity(0.06), lineWidth: 0.75)
                        )
                )
            }
            .buttonStyle(DSTactileButtonStyle())
            .disabled(model.allGLaDOSNodes.isEmpty)

            Spacer(minLength: 6)

            Text("\(totalGroupCount) " + t("组 · 默认收起"))
                .font(.caption)
                .foregroundStyle(Color(.secondaryLabel))
        }
        .padding(.vertical, 2)
    }

    private var hiddenNodesRecoveryBanner: some View {
        let count = model.activeSubscriptionHiddenNodeCount
        return HStack(spacing: 8) {
            Image(systemName: "eye.slash")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(t("当前订阅已隐藏") + " \(count) " + t("条节点"))
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Button(t("恢复显示")) {
                model.restoreHiddenGLaDOSNodes(forSubscriptionID: model.activeGLaDOSSubscription?.id)
                showToast(t("已恢复") + " \(count) " + t("条隐藏节点"))
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(DSTheme.sapphire)
            .buttonStyle(DSTactileButtonStyle())
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(isDark ? Color.white.opacity(0.06) : Color.black.opacity(0.035))
        )
    }

    // MARK: - Empty State

    private var emptyStateView: some View {
        VStack(spacing: 12) {
            Image(systemName: "rectangle.3.group")
                .font(.title2)
                .foregroundStyle(DSTheme.sapphire)
            Text(t("暂无 AnyTLS 订阅"))
                .font(.subheadline.weight(.semibold))
            Text(t("请先在「订阅管理」导入订阅链接或单条节点，导入后即可按分组整理与绑定分流规则。"))
                .font(.caption)
                .foregroundStyle(Color(.secondaryLabel))
                .multilineTextAlignment(.center)
            NavigationLink {
                AnyTLSSubscriptionsManageView(model: model)
            } label: {
                Text(t("前往订阅管理"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Capsule().fill(DSTheme.sapphire))
            }
            .buttonStyle(DSTactileButtonStyle())
        }
        .frame(maxWidth: .infinity)
        .padding(24)
        .background(SettingsBentoCardSurface())
    }

    // MARK: - Single-Level Group Card (All Groups Equal Rights)

    private func groupCard(
        _ section: VPNModel.GLaDOSGroupSection,
        in subSection: VPNModel.GLaDOSSubscriptionGroupSection
    ) -> some View {
        let group = section.group
        let isExpanded = expandedGroupIDs.contains(group.id)
        let boundRules = model.boundRuleNames(for: .group(id: group.id))
        let fastest = model.fastestNode(inGroupID: group.id)
        let isSortedByLatency = sortByLatencyGroups.contains(group.id)
        let displayedNodes = orderedNodes(section.nodes, sortByLatency: isSortedByLatency)
        let groupNodeIDs = Set(section.nodes.map(\.id))
        let allSelectedInGroup = !groupNodeIDs.isEmpty && groupNodeIDs.isSubset(of: batchSelectedNodeIDs)

        return VStack(spacing: 0) {
            HStack(spacing: 11) {
                Button {
                    withAnimation(.spring(response: 0.24, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGroupIDs.remove(group.id)
                        } else {
                            expandedGroupIDs.insert(group.id)
                        }
                    }
                } label: {
                    HStack(spacing: 11) {
                        groupBadge(for: group)

                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(t(LocalizedText(group.name))) · \(section.nodes.count) " + t("节点"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(Color(.label))
                                .lineLimit(1)

                            if !boundRules.isEmpty {
                                Text(t("分流: ") + boundRules.joined(separator: " / "))
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(.purple)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(
                                        Capsule()
                                            .fill(Color.purple.opacity(isDark ? 0.22 : 0.12))
                                    )
                                    .lineLimit(1)
                            } else {
                                Text(defaultGroupSubtitle(for: group))
                                    .font(.caption2)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                            }
                        }

                        Spacer(minLength: 6)

                        if !isBatchMode, let ms = fastest?.latencyMs, ms > 0 {
                            let tint = DSTheme.latencyColor(ms)
                            Text("\(ms) ms")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(tint)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3.5)
                                .background(Capsule().fill(tint.opacity(isDark ? 0.20 : 0.12)))
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(DSTactileButtonStyle())

                if isBatchMode {
                    if !section.nodes.isEmpty {
                        Button(t(allSelectedInGroup ? "取消本组" : "全选本组")) {
                            if allSelectedInGroup {
                                batchSelectedNodeIDs.subtract(groupNodeIDs)
                            } else {
                                batchSelectedNodeIDs.formUnion(groupNodeIDs)
                                expandedGroupIDs.insert(group.id)
                            }
                        }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(DSTheme.sapphire)
                        .buttonStyle(DSTactileButtonStyle())
                    }
                } else {
                    Menu {
                        Button {
                            bindingContext = RuleBindingSheetContext(
                                target: .group(id: group.id),
                                title: t(LocalizedText(group.name))
                            )
                        } label: {
                            Label(t("关联分流规则"), systemImage: "link")
                        }
                        .disabled(model.isAnyTLSBusy)

                        Button {
                            guard !model.isAnyTLSBusy else { return }
                            DSHaptics.tap()
                            Task { await model.measureGLaDOSGroup(id: group.id) }
                        } label: {
                            Label(t("仅测此组延迟"), systemImage: "speedometer")
                        }
                        .disabled(section.nodes.isEmpty || model.isAnyTLSBusy)

                        Button {
                            batchAddContext = BatchAddNodesContext(
                                subscriptionScopeID: subSection.scopeID,
                                subscriptionTitle: t(LocalizedText(subSection.title)),
                                targetGroup: group
                            )
                        } label: {
                            Label(t("批量移入节点"), systemImage: "plus.circle")
                        }
                        .disabled(model.isAnyTLSBusy)

                        Button {
                            if isSortedByLatency {
                                sortByLatencyGroups.remove(group.id)
                            } else {
                                sortByLatencyGroups.insert(group.id)
                            }
                        } label: {
                            Label(
                                t(isSortedByLatency ? "恢复默认顺序" : "按延迟升序排列"),
                                systemImage: "arrow.up.arrow.down"
                            )
                        }

                        if !group.isSystem {
                            Divider()

                            Button {
                                renameGroupText = group.name
                                renamingGroup = group
                            } label: {
                                Label(t("重命名分组"), systemImage: "pencil")
                            }

                            Button(role: .destructive) {
                                pendingDeleteGroup = group
                            } label: {
                                Label(t("删除分组"), systemImage: "trash")
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Color(.secondaryLabel))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 8)
                            .contentShape(Rectangle())
                    }
                    .accessibilityLabel(t("更多"))
                }

                Button {
                    withAnimation(.spring(response: 0.24, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGroupIDs.remove(group.id)
                        } else {
                            expandedGroupIDs.insert(group.id)
                        }
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color(.secondaryLabel))
                        .padding(6)
                        .contentShape(Rectangle())
                }
                .buttonStyle(DSTactileButtonStyle())
                .accessibilityLabel(t(isExpanded ? "收起分组" : "展开分组"))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            if isExpanded {
                if displayedNodes.isEmpty {
                    SettingsHairlineDivider()
                    Text(t("该分组下暂无节点，可通过右上角「…」移入节点"))
                        .font(.caption2)
                        .foregroundStyle(Color(.secondaryLabel))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                } else {
                    ForEach(displayedNodes) { node in
                        SettingsHairlineDivider(leading: isBatchMode ? 48 : 14)
                        nodeRow(node, currentGroup: group, in: subSection)
                    }
                }
            }
        }
        .background(SettingsBentoCardSurface())
    }

    // MARK: - Unified Clean Node Row

    private func nodeRow(
        _ node: AnyTLSNode,
        currentGroup: AnyTLSNodeGroup,
        in subSection: VPNModel.GLaDOSSubscriptionGroupSection
    ) -> some View {
        let nodeRules = model.boundRuleNames(for: .node(id: node.id))
        let ms = model.gladosLatenciesMs[node.id]
        let isSelectedInBatch = batchSelectedNodeIDs.contains(node.id)
        let isManual = model.isManualAnyTLSNode(node)
        let isActive = model.activeGLaDOSNode?.id == node.id

        return HStack(spacing: 10) {
            if isBatchMode {
                Image(systemName: isSelectedInBatch ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelectedInBatch ? DSTheme.sapphire : Color(.tertiaryLabel))
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(node.localizedDisplayName)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Color(.label))
                        .lineLimit(1)

                    if isActive {
                        Text(t("使用中"))
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14), in: Capsule())
                            .foregroundStyle(DSTheme.emerald)
                    }

                    if node.isFixedIP {
                        Text(t("固定IP"))
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14), in: Capsule())
                            .foregroundStyle(DSTheme.emerald)
                    }
                    if node.trafficMultiplier.isFinite && node.trafficMultiplier > 1.0 {
                        Text("\(Int(min(node.trafficMultiplier, 999)))×")
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(Color.orange.opacity(isDark ? 0.22 : 0.14), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                }

                if !nodeRules.isEmpty {
                    Text(t("分流: ") + nodeRules.joined(separator: " / "))
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.purple)
                        .lineLimit(1)
                }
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

            if !isBatchMode {
                Menu {
                    if !isActive {
                        Button {
                            model.nodeSwitchError = nil
                            model.gladosError = nil
                            DSHaptics.selection()
                            model.selectGLaDOSNode(node)
                            if model.nodeSwitchError == nil && model.gladosError == nil {
                                showToast(t("已设为当前主线路"))
                            }
                        } label: {
                            Label(t("设为当前主线路"), systemImage: "bolt.fill")
                        }
                        .disabled(model.nodeSwitchingUnavailable || model.isAnyTLSBusy)
                    }

                    Menu {
                        ForEach(subSection.groups) { target in
                            if target.group.id != currentGroup.id {
                                Button(t(LocalizedText(target.group.name))) {
                                    model.moveGLaDOSNode(id: node.id, toGroupID: target.group.id)
                                }
                                .disabled(model.isAnyTLSBusy)
                            }
                        }
                        if !currentGroup.isPendingGroup && !subSection.groups.contains(where: { $0.group.isPendingGroup }) {
                            Button(t("待定分组")) {
                                model.moveGLaDOSNode(id: node.id, toGroupID: AnyTLSNode.scopedPendingGroupID(scopeID: subSection.scopeID))
                            }
                            .disabled(model.isAnyTLSBusy)
                        }
                        Button(t("恢复按国家自动识别")) {
                            model.moveGLaDOSNode(id: node.id, toGroupID: nil)
                        }
                        .disabled(model.isAnyTLSBusy)
                    } label: {
                        Label(t("移动至分组"), systemImage: "folder")
                    }

                    Button {
                        bindingContext = RuleBindingSheetContext(
                            target: .node(id: node.id),
                            title: node.localizedDisplayName
                        )
                    } label: {
                        Label(t("关联分流规则"), systemImage: "link")
                    }
                    .disabled(model.isAnyTLSBusy)

                    Button {
                        let full = model.gladosStore.node(withID: node.id) ?? node
                        DSHaptics.success()
                        UIPasteboard.general.setItems(
                            [[UTType.utf8PlainText.identifier: full.shareURI]],
                            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)]
                        )
                        showToast(t("已复制节点链接"))
                    } label: {
                        Label(t("复制 anytls:// 链接"), systemImage: "doc.on.doc")
                    }

                    Divider()

                    if isManual {
                        Button(role: .destructive) {
                            pendingDeleteManualNode = node
                        } label: {
                            Label(t("删除手动节点"), systemImage: "trash")
                        }
                        .disabled(model.isAnyTLSBusy)
                    } else {
                        Button(role: .destructive) {
                            DSHaptics.warning()
                            model.hideGLaDOSNode(id: node.id)
                            showToast(t("已隐藏节点（更新订阅后保持隐藏）"))
                        } label: {
                            Label(t("隐藏此节点"), systemImage: "eye.slash")
                        }
                        .disabled(model.isAnyTLSBusy)
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.secondaryLabel))
                        .padding(6)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel(t("更多"))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .contentShape(Rectangle())
        .onTapGesture {
            guard isBatchMode else { return }
            if isSelectedInBatch {
                batchSelectedNodeIDs.remove(node.id)
            } else {
                batchSelectedNodeIDs.insert(node.id)
            }
        }
    }

    // MARK: - Floating Liquid Glass Batch Dock

    private var batchFloatingDock: some View {
        let selectedNodes = batchSelectedNodes
        let disabled = selectedNodes.isEmpty
        let moveDisabled = disabled || batchMoveTargetSection == nil

        return HStack(spacing: 0) {
            Button {
                guard let sub = batchMoveTargetSection else { return }
                let ids = selectedNodes.map(\.id)
                guard !ids.isEmpty else { return }
                batchMoveContext = BatchMoveSheetContext(subSection: sub, nodeIDs: ids)
            } label: {
                VStack(spacing: 4) {
                    Image(systemName: "folder.fill")
                        .font(.body)
                    Text(t("移动分组"))
                        .font(.caption2.weight(.semibold))
                }
                .foregroundStyle(moveDisabled ? Color(.tertiaryLabel) : DSTheme.sapphire)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
            .buttonStyle(DSTactileButtonStyle())
            .disabled(moveDisabled)

            Rectangle()
                .fill(isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.08))
                .frame(width: 0.75, height: 24)

            Button {
                let orderedIDs = batchSelectedNodes.map(\.id)
                guard !orderedIDs.isEmpty else { return }
                batchRuleBindingNodeIDs = orderedIDs
            } label: {
                VStack(spacing: 4) {
                    Image(systemName: "link")
                        .font(.body.weight(.semibold))
                    Text(t("关联规则"))
                        .font(.caption2.weight(.semibold))
                }
                .foregroundStyle(disabled ? Color(.tertiaryLabel) : .purple)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
            .buttonStyle(DSTactileButtonStyle())
            .disabled(disabled)

            Rectangle()
                .fill(isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.08))
                .frame(width: 0.75, height: 24)

            Button {
                let targets = batchSelectedNodes
                guard !targets.isEmpty, !model.isAnyTLSBusy else { return }
                batchMeasureTask?.cancel()
                let token = UUID()
                batchMeasureToken = token
                batchMeasureTask = Task { @MainActor in
                    defer {
                        if batchMeasureToken == token {
                            batchMeasureTask = nil
                        }
                    }
                    DSHaptics.tap()
                    await model.measureGLaDOSNodes(nodes: targets)
                    if !Task.isCancelled, batchMeasureToken == token, model.gladosError == nil {
                        showToast(t("已完成") + " \(targets.count) " + t("条节点测速"))
                    }
                }
            } label: {
                VStack(spacing: 4) {
                    if model.gladosMeasuring {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "speedometer")
                            .font(.body)
                    }
                    Text(t("批量测速"))
                        .font(.caption2.weight(.semibold))
                }
                .foregroundStyle((disabled || model.isAnyTLSBusy) ? Color(.tertiaryLabel) : DSTheme.emerald)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
            .buttonStyle(DSTactileButtonStyle())
            .disabled(disabled || model.isAnyTLSBusy)
        }
        .background(
            Capsule()
                .fill(.ultraThinMaterial)
                .overlay(
                    Capsule()
                        .strokeBorder(isDark ? Color.white.opacity(0.16) : Color.white.opacity(0.80), lineWidth: 1)
                )
                .shadow(color: Color.black.opacity(isDark ? 0.35 : 0.10), radius: 16, x: 0, y: 6)
        )
        .padding(.horizontal, 28)
        .padding(.bottom, 10)
    }

    // MARK: - Helpers

    private func defaultGroupSubtitle(for group: AnyTLSNodeGroup) -> String {
        if !group.isSystem { return t("自定义分组") }
        if group.isPendingGroup { return t("未识别地区") }
        return t("默认跟随主线路")
    }

    private func orderedNodes(_ nodes: [AnyTLSNode], sortByLatency: Bool) -> [AnyTLSNode] {
        guard sortByLatency else { return nodes }
        return nodes.sorted { lhs, rhs in
            let lms = model.gladosLatenciesMs[lhs.id]
            let rms = model.gladosLatenciesMs[rhs.id]
            let lKey = lms.flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            let rKey = rms.flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            if lKey != rKey { return lKey < rKey }
            return lhs.localizedDisplayName < rhs.localizedDisplayName
        }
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

    private func groupBadge(for group: AnyTLSNodeGroup) -> some View {
        let (label, tint): (String?, Color) = {
            if !group.isSystem {
                return (nil, .purple)
            }
            if let code = group.regionCode?.uppercased(), !code.isEmpty {
                let normalized = code == "UK" ? "GB" : code
                return (normalized, regionColor(for: normalized))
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
                .frame(width: 32, height: 32)

            if let label {
                Text(label)
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            } else {
                Image(systemName: group.isPendingGroup ? "tray.fill" : "folder.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            }
        }
    }

    private func regionColor(for code: String) -> Color {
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
}

// MARK: - Batch Move Target Sheet

private struct BatchMoveTargetSheet: View {
    var model: VPNModel
    let subSection: VPNModel.GLaDOSSubscriptionGroupSection
    let selectedNodeIDs: [String]
    let onMoved: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(t("将已选的") + " \(selectedNodeIDs.count) " + t("条节点移入目标分组："))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    if let err = model.gladosError, !err.isEmpty {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(Color.orange)
                                .font(.caption)
                            Text(t(LocalizedText(err)))
                                .font(.caption)
                                .foregroundStyle(Color(.label))
                            Spacer(minLength: 0)
                        }
                        .padding(12)
                        .background(SettingsBentoCardSurface())
                    }

                    VStack(spacing: 0) {
                        ForEach(Array(subSection.groups.enumerated()), id: \.element.id) { idx, item in
                            if idx > 0 { SettingsHairlineDivider(leading: 16) }
                            Button {
                                model.gladosError = nil
                                model.moveGLaDOSNodes(ids: selectedNodeIDs, toGroupID: item.group.id)
                                if model.gladosError == nil {
                                    onMoved(t(LocalizedText(item.group.name)))
                                }
                            } label: {
                                HStack {
                                    Text(t(LocalizedText(item.group.name)))
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Spacer()
                                    Text("\(item.nodes.count) " + t("条"))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .padding(.horizontal, 16)
                                .padding(.vertical, 13)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle())
                        }

                        if !subSection.groups.contains(where: { $0.group.isPendingGroup }) {
                            if !subSection.groups.isEmpty { SettingsHairlineDivider(leading: 16) }
                            Button {
                                model.gladosError = nil
                                model.moveGLaDOSNodes(ids: selectedNodeIDs, toGroupID: AnyTLSNode.scopedPendingGroupID(scopeID: subSection.scopeID))
                                if model.gladosError == nil {
                                    onMoved(t("待定分组"))
                                }
                            } label: {
                                HStack {
                                    Text(t("待定分组"))
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Spacer()
                                    Text("0 " + t("条"))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .padding(.horizontal, 16)
                                .padding(.vertical, 13)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle())
                        }

                        SettingsHairlineDivider(leading: 16)

                        Button {
                            model.gladosError = nil
                            model.moveGLaDOSNodes(ids: selectedNodeIDs, toGroupID: nil)
                            if model.gladosError == nil {
                                onMoved(t("按国家自动识别"))
                            }
                        } label: {
                            HStack {
                                Image(systemName: "arrow.uturn.backward")
                                    .font(.caption.weight(.semibold))
                                Text(t("恢复按国家自动识别"))
                                    .font(.subheadline.weight(.medium))
                                Spacer()
                            }
                            .foregroundStyle(DSTheme.sapphire)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(DSTactileButtonStyle())
                    }
                    .background(SettingsBentoCardSurface())
                }
                .padding(16)
            }
            .scrollIndicators(.hidden)
            .background(SettingsBentoBackground())
            .navigationTitle(t("移动至分组"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) { dismiss() }
                }
            }
        }
    }
}

// MARK: - Batch Rule Binding Sheet

private struct BatchRuleBindingSheet: View {
    var model: VPNModel
    let nodeIDs: [String]
    let onSaved: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var selectedRuleIDs: Set<String> = []
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var primaryNodeID: String? { nodeIDs.first }

    private var primaryNodeName: String {
        guard let firstID = primaryNodeID,
              let node = model.allGLaDOSNodes.first(where: { $0.id == firstID }) else {
            return t("AnyTLS 节点")
        }
        return node.localizedDisplayName
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(t("目标节点：") + primaryNodeName)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(DSTheme.sapphire)
                        Text(t("已选") + " \(nodeIDs.count) " + t("条节点；勾选的分流规则将绑定至首条节点作为分流出口（单条分流规则对应一个目标）。"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(SettingsBentoCardSurface())

                    if let err = model.gladosError, !err.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(t(LocalizedText(err)))
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(SettingsBentoCardSurface())
                    }

                    let proxySubs = model.splitRuleConfig.subscriptions.filter { sub in
                        sub.isCustom ? sub.customEntries.contains(where: { $0.action == .proxy }) : (sub.action == .proxy)
                    }
                    if proxySubs.isEmpty {
                        Text(t("暂无可关联的代理分流规则，请先在「分流规则」中添加代理规则。"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                            .frame(maxWidth: .infinity)
                            .padding(20)
                            .background(SettingsBentoCardSurface())
                    } else {
                        VStack(spacing: 0) {
                            ForEach(Array(proxySubs.enumerated()), id: \.element.id) { idx, sub in
                                if idx > 0 { SettingsHairlineDivider(leading: 16) }
                                let isSelected = selectedRuleIDs.contains(sub.id.uuidString)
                                Button {
                                    if isSelected {
                                        selectedRuleIDs.remove(sub.id.uuidString)
                                    } else {
                                        selectedRuleIDs.insert(sub.id.uuidString)
                                    }
                                } label: {
                                    HStack {
                                        Text(sub.name)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(Color(.label))
                                        Spacer()
                                        Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                            .font(.title3)
                                            .foregroundStyle(isSelected ? DSTheme.sapphire : Color(.secondaryLabel))
                                    }
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 12)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(DSTactileButtonStyle())
                            }
                        }
                        .background(SettingsBentoCardSurface())
                    }
                }
                .padding(16)
            }
            .scrollIndicators(.hidden)
            .background(SettingsBentoBackground())
            .navigationTitle(t("批量关联分流规则"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) {
                        model.gladosError = nil
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("确认")) {
                        model.gladosError = nil
                        if let firstID = primaryNodeID {
                            model.updateRuleBindings(for: .node(id: firstID), selectedRuleIDs: selectedRuleIDs)
                        }
                        if model.gladosError == nil {
                            onSaved(primaryNodeName)
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(model.isAnyTLSBusy || !model.splitRuleConfig.subscriptions.contains(where: { $0.isCustom ? $0.customEntries.contains(where: { $0.action == .proxy }) : ($0.action == .proxy) }) || primaryNodeID == nil)
                }
            }
            .onAppear {
                model.gladosError = nil
                let proxyRuleIDs = Set(model.splitRuleConfig.subscriptions.filter {
                    $0.isCustom ? $0.customEntries.contains(where: { $0.action == .proxy }) : ($0.action == .proxy)
                }.map { $0.id.uuidString })
                if let firstID = primaryNodeID {
                    selectedRuleIDs = Set(model.boundRuleIDs(for: .node(id: firstID))).intersection(proxyRuleIDs)
                }
            }
        }
    }
}

// MARK: - Batch Add Nodes Sheet

private struct BatchAddNodesSheet: View {
    var model: VPNModel
    let subscriptionScopeID: String
    let subscriptionTitle: String
    let targetGroup: AnyTLSNodeGroup

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedNodeIDs: Set<String> = []

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private struct CandidateNode: Identifiable {
        let node: AnyTLSNode
        let currentGroupName: String
        var id: String { node.id }
    }

    private var candidateNodes: [CandidateNode] {
        guard let sub = model.gladosSubscriptionSections.first(where: { $0.scopeID == subscriptionScopeID }) else {
            return []
        }
        var result: [CandidateNode] = []
        for grpSec in sub.groups where grpSec.group.id != targetGroup.id {
            for node in grpSec.nodes {
                result.append(CandidateNode(node: node, currentGroupName: grpSec.group.name))
            }
        }
        return result
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SettingsBentoBackground()

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "folder.fill", tint: .purple)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(t("目标分组：") + "\(t(LocalizedText(targetGroup.name))) · " + t("所属订阅：") + t(LocalizedText(subscriptionTitle)))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color(.label))
                                    .lineLimit(2)
                                Text(t("勾选节点将从原分组迁入此分组（单节点仅归属一个分组）"))
                                    .font(.caption2)
                                    .foregroundStyle(Color(.secondaryLabel))
                            }
                            Spacer(minLength: 4)
                        }
                        .padding(14)
                        .background(SettingsBentoCardSurface())

                        if let err = model.gladosError, !err.isEmpty {
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(Color.orange)
                                    .font(.caption)
                                Text(t(LocalizedText(err)))
                                    .font(.caption)
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 0)
                            }
                            .padding(12)
                            .background(SettingsBentoCardSurface())
                        }

                        if candidateNodes.isEmpty {
                            Text(t("该订阅下暂无其他可迁入的节点。"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                                .frame(maxWidth: .infinity)
                                .padding(20)
                                .background(SettingsBentoCardSurface())
                        } else {
                            VStack(spacing: 0) {
                                ForEach(Array(candidateNodes.enumerated()), id: \.element.id) { idx, item in
                                    if idx > 0 {
                                        SettingsHairlineDivider(leading: 58)
                                    }
                                    candidateRow(item)
                                }
                            }
                            .background(SettingsBentoCardSurface())
                        }
                    }
                    .padding(16)
                }
                .scrollIndicators(.hidden)
            }
            .navigationTitle(t("移入节点"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(selectedNodeIDs.isEmpty ? t("确认移入") : t("确认移入") + " (\(selectedNodeIDs.count))") {
                        model.gladosError = nil
                        model.moveGLaDOSNodes(ids: Array(selectedNodeIDs), toGroupID: targetGroup.id)
                        if model.gladosError == nil {
                            dismiss()
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(selectedNodeIDs.isEmpty)
                }
            }
        }
    }

    private func candidateRow(_ item: CandidateNode) -> some View {
        let isSelected = selectedNodeIDs.contains(item.id)
        let code = item.node.regionBadgeCode
        let tint: Color = {
            switch code {
            case "JP": return DSTheme.sapphire
            case "SG": return .teal
            case "HK": return .cyan
            case "US": return .indigo
            case "TW": return DSTheme.emerald
            default: return .purple
            }
        }()

        return Button {
            if isSelected {
                selectedNodeIDs.remove(item.id)
            } else {
                selectedNodeIDs.insert(item.id)
            }
        } label: {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(tint.opacity(isDark ? 0.22 : 0.13))
                        .frame(width: 30, height: 30)
                    Text(code)
                        .font(.system(size: 11, weight: .bold, design: .rounded))
                        .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(item.node.localizedDisplayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Color(.label))
                            .lineLimit(1)

                        if item.node.trafficMultiplier.isFinite && item.node.trafficMultiplier > 1.0 {
                            Text("\(Int(min(item.node.trafficMultiplier, 999)))×")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.orange.opacity(0.16), in: Capsule())
                                .foregroundStyle(.orange)
                        }
                        if item.node.isFixedIP {
                            Text(t("固定IP"))
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(DSTheme.emerald.opacity(0.16), in: Capsule())
                                .foregroundStyle(DSTheme.emerald)
                        }
                    }

                    Text(t("当前分组：") + t(LocalizedText(item.currentGroupName)))
                        .font(.caption2)
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? DSTheme.sapphire : Color(.secondaryLabel))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
    }
}

// MARK: - 1-to-1 Rule Binding Sheet

private struct AnyTLSRuleBindingSheet: View {
    var model: VPNModel
    let target: AnyTLSRuleTarget
    let targetTitle: String

    @Environment(\.dismiss) private var dismiss
    @State private var selectedRuleIDs: Set<String> = []
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(t("目标：") + targetTitle)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(DSTheme.sapphire)
                        Text(t("勾选规则即可关联至当前目标；若规则已关联其他分组或节点，勾选后将自动更新为当前目标。"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(SettingsBentoCardSurface())

                    if let err = model.gladosError, !err.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(t(LocalizedText(err)))
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(SettingsBentoCardSurface())
                    }

                    let proxySubs = model.splitRuleConfig.subscriptions.filter { sub in
                        sub.isCustom ? sub.customEntries.contains(where: { $0.action == .proxy }) : (sub.action == .proxy)
                    }
                    if proxySubs.isEmpty {
                        Text(t("暂无可关联的代理分流规则，请先在「分流规则」中添加代理规则。"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                            .frame(maxWidth: .infinity)
                            .padding(20)
                            .background(SettingsBentoCardSurface())
                    } else {
                        VStack(spacing: 0) {
                            ForEach(Array(proxySubs.enumerated()), id: \.element.id) { idx, sub in
                                if idx > 0 { SettingsHairlineDivider(leading: 16) }
                                ruleRow(sub)
                            }
                        }
                        .background(SettingsBentoCardSurface())
                    }
                }
                .padding(16)
            }
            .scrollIndicators(.hidden)
            .background(SettingsBentoBackground())
            .navigationTitle(t("关联分流规则"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) {
                        model.gladosError = nil
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("确认更新")) {
                        model.gladosError = nil
                        model.updateRuleBindings(for: target, selectedRuleIDs: selectedRuleIDs)
                        if model.gladosError == nil {
                            dismiss()
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(model.isAnyTLSBusy || !model.splitRuleConfig.subscriptions.contains(where: { $0.isCustom ? $0.customEntries.contains(where: { $0.action == .proxy }) : ($0.action == .proxy) }))
                }
            }
            .onAppear {
                model.gladosError = nil
                let proxyRuleIDs = Set(model.splitRuleConfig.subscriptions.filter {
                    $0.isCustom ? $0.customEntries.contains(where: { $0.action == .proxy }) : ($0.action == .proxy)
                }.map { $0.id.uuidString })
                selectedRuleIDs = Set(model.boundRuleIDs(for: target)).intersection(proxyRuleIDs)
            }
        }
    }

    private func ruleRow(_ sub: RuleSubscription) -> some View {
        let isSelected = selectedRuleIDs.contains(sub.id.uuidString)
        let currentOwnerLabel = model.ruleBindingDisplayLabel(forRuleID: sub.id.uuidString)
        let boundElsewhere = !isSelected && currentOwnerLabel != nil && model.gladosRuleBindings[sub.id.uuidString] != target

        return Button {
            if isSelected {
                selectedRuleIDs.remove(sub.id.uuidString)
            } else {
                selectedRuleIDs.insert(sub.id.uuidString)
            }
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(sub.name)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.label))

                    if isSelected {
                        Text(t("已关联：") + targetTitle)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(DSTheme.sapphire)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(DSTheme.sapphire.opacity(0.16)))
                    } else if let owner = currentOwnerLabel, boundElsewhere {
                        Text(t("当前关联：") + t(LocalizedText(owner)) + t("（勾选将更新至此）"))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.purple)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(Color.purple.opacity(0.15)))
                    } else {
                        Text(t("当前关联：跟随主线路"))
                            .font(.caption2)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                }

                Spacer(minLength: 8)

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? DSTheme.sapphire : Color(.secondaryLabel))
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(DSTactileButtonStyle())
    }
}
