import AuthenticationServices
import SwiftUI

// MARK: - Node Account Sub-Page (Auto vs Personal: Zero Trust / WARP+ / Manual Import)

struct NodeAccountView: View {
    var model: VPNModel

    private enum LoginTab: String, CaseIterable, Identifiable {
        case email, warpPlus
        var id: String { rawValue }
        var label: LocalizedText {
            switch self {
            case .email: return "邮箱登录"
            case .warpPlus: return "WARP+ 密钥"
            }
        }
    }

    @State private var loginTab: LoginTab = .email
    @State private var teamName = ""
    @State private var pastedToken = ""
    @State private var showTokenFallback = false
    @State private var licenseKey = ""
    @State private var busy = false
    @State private var statusAlert: String?
    @State private var showLogoutConfirm = false
    @State private var accountPendingLogout: WARPAccount?
    @State private var showManualImport = false
    @State private var authHelper = CloudflareAccessAuth()
    @State private var accountActionTask: Task<Void, Never>?
    @Environment(\.colorScheme) private var colorScheme

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var cardBorder: Color {
        colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)
    }

    private var inputBackground: Color {
        colorScheme == .dark ? Color.black.opacity(0.28) : Color(.tertiarySystemGroupedBackground)
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                // Card 1: 获取方式 (自动获取 | 我的账号)
                VStack(alignment: .leading, spacing: 8) {
                    sectionHeader("获取方式")
                    VStack(alignment: .leading, spacing: 11) {
                        HStack(spacing: 4) {
                            ForEach(UserSettings.AccountMode.allCases) { mode in
                                let selected = model.settings.accountMode == mode
                                Button {
                                    guard model.settings.accountMode != mode else { return }
                                    DSHaptics.selection()
                                    withAnimation(.spring(response: 0.28, dampingFraction: 0.86)) {
                                        do {
                                            try model.setAccountMode(mode)
                                        } catch {
                                            statusAlert = error.localizedDescription
                                        }
                                    }
                                } label: {
                                    Text(t(LocalizedText(mode.label)))
                                        .font(.subheadline.weight(selected ? .semibold : .regular))
                                        .foregroundStyle(selected ? Color.white : Color(.secondaryLabel))
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 8)
                                        .background(
                                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                                .fill(selected ? DSTheme.sapphire : Color.clear)
                                        )
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .disabled(busy)
                                .accessibilityIdentifier("accountMode_\(mode.rawValue)")
                            }
                        }
                        .padding(3)
                        .background(
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .fill(Color(.tertiarySystemFill))
                        )

                        Text(t(model.settings.accountMode == .personal
                               ? "开启后不再临时注册，全程使用专属账号获取节点"
                               : "默认使用自动免费方式获取节点，开箱即用"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))

                        if model.active {
                            Label(t("VPN 已连接，切换或更换账号前请先断开连接"), systemImage: "exclamationmark.triangle.fill")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                    }
                    .padding(16)
                    .background(cardSurface)
                }

                if model.settings.accountMode == .personal {
                // Saved Personal Accounts List (supports multiple coexisting accounts & switching)
                if !model.savedPersonalAccounts.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        sectionHeader("已保存的个人账号")
                        VStack(spacing: 0) {
                            ForEach(Array(model.savedPersonalAccounts.enumerated()), id: \.element.identityFingerprint) { idx, acct in
                                let isCurrent = model.personalAccount?.identityFingerprint == acct.identityFingerprint
                                HStack(spacing: 12) {
                                    Button {
                                        guard !isCurrent else { return }
                                        DSHaptics.selection()
                                        withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                                            do {
                                                try model.selectPersonalAccount(acct)
                                            } catch {
                                                statusAlert = error.localizedDescription
                                            }
                                        }
                                    } label: {
                                        HStack(spacing: 12) {
                                            Image(systemName: isCurrent ? "checkmark.circle.fill" : "circle")
                                                .font(.title3)
                                                .foregroundStyle(isCurrent ? .green : Color(.tertiaryLabel))
                                            VStack(alignment: .leading, spacing: 3) {
                                                HStack(spacing: 6) {
                                                    Text(acct.accountLabel.isEmpty ? t("已绑定专属账号") : acct.accountLabel)
                                                        .font(.body.weight(.semibold))
                                                        .foregroundStyle(Color(.label))
                                                        .lineLimit(1)
                                                    if isCurrent {
                                                        Text(t("使用中"))
                                                            .font(.caption2.weight(.semibold))
                                                            .foregroundStyle(.green)
                                                            .padding(.horizontal, 7)
                                                            .padding(.vertical, 2)
                                                            .background(Capsule().fill(Color.green.opacity(0.14)))
                                                    }
                                                }
                                                Text(t(LocalizedText(acct.origin.label)) + " · " + acct.ipv4)
                                                    .font(.caption)
                                                    .foregroundStyle(Color(.secondaryLabel))
                                            }
                                            Spacer(minLength: 4)
                                        }
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(busy || model.active)

                                    Button(t("退出登录")) {
                                        accountPendingLogout = acct
                                        showLogoutConfirm = true
                                    }
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.red)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .background(Capsule().fill(Color.red.opacity(0.14)))
                                    .disabled(busy || model.active)
                                }
                                .padding(16)
                                if idx < model.savedPersonalAccounts.count - 1 {
                                    Divider().padding(.leading, 48)
                                }
                            }
                        }
                        .background(cardSurface)
                    }
                }

                // Card 2: 登录专属账号
                VStack(alignment: .leading, spacing: 8) {
                    sectionHeader("登录专属账号")
                    VStack(alignment: .leading, spacing: 14) {
                        HStack(spacing: 4) {
                            ForEach(LoginTab.allCases) { tab in
                                let selected = loginTab == tab
                                Button {
                                    withAnimation(.easeInOut(duration: 0.18)) { loginTab = tab }
                                } label: {
                                    Text(t(tab.label))
                                        .font(.subheadline.weight(selected ? .semibold : .regular))
                                        .foregroundStyle(selected ? Color.white : Color(.secondaryLabel))
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 8)
                                        .background(
                                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                                .fill(selected ? DSTheme.sapphire : Color.clear)
                                        )
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(3)
                        .background(
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .fill(Color(.tertiarySystemFill))
                        )

                        if loginTab == .email {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(t("团队名称"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.label))

                                HStack(spacing: 6) {
                                    TextField("my-team", text: $teamName)
                                        .font(.subheadline)
                                        .autocorrectionDisabled()
                                        .textInputAutocapitalization(.never)
                                        .environment(\.layoutDirection, .leftToRight)
                                        .accessibilityIdentifier("zeroTrustTeamField")
                                    Text(".cloudflareaccess.com")
                                        .font(.caption)
                                        .foregroundStyle(Color(.tertiaryLabel))
                                        .lineLimit(1)
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 11)
                                .background(
                                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                                        .fill(inputBackground)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                                .strokeBorder(cardBorder, lineWidth: 0.8)
                                        )
                                )
                            }

                            let isCoolingDown = model.registrationCooldownSeconds > 0
                            Button {
                                runAccountAction { await startZeroTrustLogin() }
                            } label: {
                                HStack(spacing: 8) {
                                    if busy { ProgressView().tint(.white).controlSize(.small) }
                                    Text(isCoolingDown ? "\(t("限流冷却中")) (\(model.registrationCooldownSeconds)s)" : t(busy ? "正在打开登录…" : "前往 Cloudflare 邮箱登录"))
                                        .font(.subheadline.weight(.semibold).monospacedDigit())
                                }
                                .foregroundStyle(.white)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(LinearGradient(
                                            colors: [Color(red: 0.14, green: 0.56, blue: 1.0), DSTheme.sapphire],
                                            startPoint: .top, endPoint: .bottom
                                        ))
                                        .shadow(color: DSTheme.sapphire.opacity(0.32), radius: 8, y: 3)
                                )
                            }
                            .buttonStyle(DSTactileButtonStyle(scale: 0.975))
                            .disabled(busy || model.active || isCoolingDown)
                            .opacity(busy || model.active || isCoolingDown ? 0.6 : 1)
                            .accessibilityIdentifier("zeroTrustLoginButton")

                            Text(t("通过官方安全网页收验证码登录，App 不接触密码"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))

                            DisclosureGroup(t("网页未自动跳回？粘贴令牌完成绑定"), isExpanded: $showTokenFallback) {
                                VStack(spacing: 10) {
                                    TextField(t("粘贴回调链接或 eyJ... 令牌"), text: $pastedToken, axis: .vertical)
                                        .font(.system(.caption, design: .monospaced))
                                        .lineLimit(2...4)
                                        .autocorrectionDisabled()
                                        .textInputAutocapitalization(.never)
                                        .padding(10)
                                        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(inputBackground))
                                    Button {
                                        triggerBindPastedZeroTrustToken()
                                    } label: {
                                        HStack(spacing: 8) {
                                            if busy {
                                                ProgressView()
                                                    .tint(DSTheme.sapphire)
                                                    .controlSize(.small)
                                            }
                                            Text(isCoolingDown ? "\(t("限流冷却中")) (\(model.registrationCooldownSeconds)s)" : t(busy ? "验证中…" : "验证并绑定"))
                                                .font(.subheadline.weight(.semibold).monospacedDigit())
                                        }
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 10)
                                        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(DSTheme.sapphire.opacity(0.18)))
                                        .foregroundStyle(DSTheme.sapphire)
                                    }
                                    .buttonStyle(DSTactileButtonStyle(scale: 0.975))
                                    .disabled(busy || model.active || isCoolingDown)
                                    .opacity(busy || model.active || isCoolingDown ? 0.65 : 1)
                                }
                                .padding(.top, 8)
                            }
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                        } else {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(t("WARP+ 密钥"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.label))

                                TextField("XXXXXXXX-XXXXXXXX-XXXXXXXX", text: $licenseKey)
                                    .font(.system(.subheadline, design: .monospaced))
                                    .autocorrectionDisabled()
                                    .textInputAutocapitalization(.never)
                                    .environment(\.layoutDirection, .leftToRight)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 11)
                                    .background(
                                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                                            .fill(inputBackground)
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                                    .strokeBorder(cardBorder, lineWidth: 0.8)
                                            )
                                    )
                                    .accessibilityIdentifier("warpPlusLicenseField")
                            }

                            let isCoolingDown = model.registrationCooldownSeconds > 0
                            Button {
                                runAccountAction { await bindWarpPlusLicense() }
                            } label: {
                                HStack(spacing: 8) {
                                    if busy { ProgressView().tint(.white).controlSize(.small) }
                                    Text(isCoolingDown ? "\(t("限流冷却中")) (\(model.registrationCooldownSeconds)s)" : t(busy ? "绑定中…" : "绑定 WARP+ 密钥"))
                                        .font(.subheadline.weight(.semibold).monospacedDigit())
                                }
                                .foregroundStyle(.white)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(LinearGradient(
                                            colors: [Color(red: 0.14, green: 0.56, blue: 1.0), DSTheme.sapphire],
                                            startPoint: .top, endPoint: .bottom
                                        ))
                                        .shadow(color: DSTheme.sapphire.opacity(0.32), radius: 8, y: 3)
                                )
                            }
                            .buttonStyle(DSTactileButtonStyle(scale: 0.975))
                            .disabled(busy || model.active || isCoolingDown)
                            .opacity(busy || model.active || isCoolingDown ? 0.6 : 1)
                            .accessibilityIdentifier("warpPlusBindButton")

                            Text(t("支持官方 1.1.1.1 客户端 26 位密钥，绑定后升级高速路由"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                        }

                        HStack {
                            Spacer()
                            Button {
                                showManualImport = true
                            } label: {
                                HStack(spacing: 3) {
                                    Text(t("已有凭证？手动导入"))
                                    Image(systemName: "chevron.right")
                                        .font(.caption2.weight(.semibold))
                                }
                                .font(.caption.weight(.medium))
                                .foregroundStyle(DSTheme.sapphire)
                            }
                            .buttonStyle(.plain)
                            .disabled(busy || model.active)
                            Spacer()
                        }
                        .padding(.top, 2)
                    }
                    .padding(16)
                    .background(cardSurface)
                }
                }
            }
                .animation(.spring(response: 0.28, dampingFraction: 0.86), value: model.settings.accountMode)
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle(t("节点账号"))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            model.refreshPersonalAccount()
            if teamName.isEmpty, let savedTeam = model.personalAccount?.teamName { teamName = savedTeam }
        }
        .onDisappear {
            accountActionTask?.cancel()
            accountActionTask = nil
        }
        .sheet(isPresented: $showManualImport) {
            ManualCredentialSheet(model: model)
        }
        .confirmationDialog(t("退出专属账号"), isPresented: $showLogoutConfirm, titleVisibility: .visible) {
            Button(t("仅本机退出"), role: .destructive) {
                let target = accountPendingLogout
                accountPendingLogout = nil
                runAccountAction { await performLogout(target, revokeRemote: false) }
            }
            if let acct = accountPendingLogout ?? model.personalAccount, acct.origin != .imported, !acct.token.isEmpty {
                Button(t("退出并注销 Cloudflare 后台设备"), role: .destructive) {
                    let target = accountPendingLogout
                    accountPendingLogout = nil
                    runAccountAction { await performLogout(target, revokeRemote: true) }
                }
            }
            Button(t("取消"), role: .cancel) {
                accountPendingLogout = nil
            }
        } message: {
            if let target = accountPendingLogout,
               model.savedPersonalAccounts.count > 1 {
                if model.personalAccount?.identityFingerprint == target.identityFingerprint {
                    Text(t("移除当前账号后将自动切换到其他已保存账号。"))
                } else {
                    Text(t("将从本机已保存账号列表中移除该账号。"))
                }
            } else {
                Text(t("退出后将自动切回「自动获取」模式。"))
            }
        }
        .alert(t("账号提示"), isPresented: Binding(get: { statusAlert != nil }, set: { if !$0 { statusAlert = nil } })) {
            Button(t("好")) { statusAlert = nil }
        } message: {
            Text(statusAlert.map { t(LocalizedText($0)) } ?? "")
        }
    }

    private func sectionHeader(_ title: LocalizedText) -> some View {
        Text(t(title))
            .font(.caption.weight(.medium))
            .foregroundStyle(Color(.secondaryLabel))
            .padding(.leading, 14)
    }

    private var cardSurface: some View {
        SettingsBentoCardSurface()
    }

    @MainActor
    private func runAccountAction(_ operation: @escaping @MainActor () async -> Void) {
        guard !busy, !model.active else { return }
        busy = true
        accountActionTask?.cancel()
        accountActionTask = Task { @MainActor in
            defer {
                busy = false
                accountActionTask = nil
            }
            await operation()
        }
    }

    private func startZeroTrustLogin() async {
        do {
            let (team, jwt) = try await authHelper.authenticate(teamName: teamName)
            try await model.loginZeroTrust(teamName: team, jwtToken: jwt)
            statusAlert = t("登录成功，已切换为您的 Zero Trust 专属账号。")
        } catch {
            if error is CancellationError { return }
            if (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin { return }
            statusAlert = error.localizedDescription
        }
    }

    @MainActor
    private func triggerBindPastedZeroTrustToken() {
        guard !busy, !model.active else { return }
        let cooldown = WARPRegistration.remainingRateLimitSeconds()
        if cooldown > 0 {
            model.syncRegistrationCooldown()
            statusAlert = LocalizedText("Cloudflare 暂时限制注册频率，请在 \(cooldown) 秒后重试。已保存的身份不会丢失。").localized(in: model.settings.language)
            return
        }
        let team = CloudflareAccessAuth.normalizedTeamName(teamName)
        guard CloudflareAccessAuth.isValidTeamName(team) else {
            statusAlert = t("请先填写有效的团队名称。")
            return
        }
        guard let jwt = CloudflareAccessAuth.extractJWT(from: pastedToken) else {
            statusAlert = t("未识别到有效的登录令牌，请粘贴完整的回调链接或 eyJ... 令牌。")
            return
        }
        runAccountAction {
            do {
                try await model.loginZeroTrust(teamName: team, jwtToken: jwt)
                pastedToken = ""
                showTokenFallback = false
                statusAlert = t("绑定成功，已切换为您的 Zero Trust 专属账号。")
            } catch {
                statusAlert = error.localizedDescription
            }
        }
    }

    private func bindWarpPlusLicense() async {
        do {
            try await model.loginWarpPlus(licenseKey: licenseKey)
            licenseKey = ""
            statusAlert = t("WARP+ 密钥绑定成功，已切换为您的专属账号。")
        } catch {
            statusAlert = error.localizedDescription
        }
    }

    private func performLogout(_ target: WARPAccount?, revokeRemote: Bool) async {
        do {
            if let target {
                try await model.removePersonalAccount(target, revokeRemote: revokeRemote)
            } else {
                try await model.logoutPersonalAccount(revokeRemote: revokeRemote)
            }
            if revokeRemote && (model.message.key.contains("未能通知") || model.message.key.contains("注销失败")) {
                statusAlert = t(model.message)
            }
        } catch {
            statusAlert = error.localizedDescription
        }
    }
}

// MARK: - Manual Credential Import Sheet

private struct ManualCredentialSheet: View {
    var model: VPNModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var label = ""
    @State private var privateKey = ""
    @State private var ipv4 = "172.16.0.2"
    @State private var ipv6 = ""
    @State private var reserved = ""
    @State private var peerPublicKey = ""
    @State private var errorText: String?

    private var rowBackground: Color {
        SettingsBentoColors.cardFill(isDark: colorScheme == .dark)
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            Form {
                Section(t("必填凭证")) {
                    TextField(t("备注名称（如 我的 Zero Trust）"), text: $label)
                    TextField(t("WireGuard 私钥（Base64）"), text: $privateKey)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }
                .listRowBackground(rowBackground)
                Section(t("可选参数（留空使用默认）")) {
                    TextField("IPv4 (172.16.0.2)", text: $ipv4)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField(t("IPv6（留空默认）"), text: $ipv6)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField(t("Reserved / Client ID（如 12,34,56）"), text: $reserved)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField(t("对端公钥（留空默认 Cloudflare 公钥）"), text: $peerPublicKey)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }
                .listRowBackground(rowBackground)
                if let errorText {
                    Section {
                        Text(t(LocalizedText(errorText))).font(.caption).foregroundStyle(.red)
                    }
                    .listRowBackground(rowBackground)
                }
            }
            .onChange(of: [privateKey, ipv4, ipv6, reserved, peerPublicKey]) { _, _ in
                errorText = nil
            }
            .scrollIndicators(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .scrollContentBackground(.hidden)
            .background(SettingsBentoBackground())
            .navigationTitle(t("手动导入凭证"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("导入并启用")) {
                        do {
                            try model.importPersonalAccount(
                                privateKey: privateKey, ipv4: ipv4, ipv6: ipv6,
                                reservedText: reserved, peerPublicKey: peerPublicKey, label: label
                            )
                            dismiss()
                        } catch {
                            errorText = error.localizedDescription
                        }
                    }
                    .disabled(privateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.active)
                }
            }
        }
    }
}

// MARK: - Resolver Settings Sub-Page (Unified Liquid Glass Bento Layout)

struct ResolverSettingsView: View {
    var model: VPNModel

    private struct Preset: Identifiable {
        let id: String
        let title: LocalizedText
        let shortTitle: LocalizedText
        let subtitle: LocalizedText
        let icon: String
        let tint: Color
        let value: String
    }

    private enum EditorTarget: Identifiable {
        case create
        case edit(UserSettings.CustomDNSEntry)
        case directDNS

        var id: String {
            switch self {
            case .create: return "create"
            case .edit(let entry): return entry.id.uuidString
            case .directDNS: return "directDNS"
            }
        }
    }

    private static let presets: [Preset] = [
        Preset(id: "quad9", title: "自动推荐 · Quad9 无日志", shortTitle: "Quad9 无日志", subtitle: "瑞士无日志加密解析", icon: "shield.fill", tint: DSTheme.sapphire, value: ""),
        Preset(id: "adguard", title: "AdGuard 去广告加密", shortTitle: "AdGuard 去广告", subtitle: "dns.adguard-dns.com", icon: "checkmark.shield.fill", tint: DSTheme.emerald, value: "https://dns.adguard-dns.com/dns-query"),
        Preset(id: "google", title: "Google 加密解析", shortTitle: "Google 加密解析", subtitle: "dns.google", icon: "network", tint: .teal, value: "https://dns.google/dns-query")
    ]

    @State private var editorTarget: EditorTarget?
    @State private var errorMessage: String?
    @State private var pendingDeleteEntry: UserSettings.CustomDNSEntry?
    @State private var toastMessage: String?
    @State private var toastDismissTask: Task<Void, Never>?
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }
    private var isDirectDNSActive: Bool {
        model.settings.routing.mode == .split && model.settings.privacyMode != .strict
    }
    private var parsedCustomDirectDNSList: [String] {
        let trimmed = model.settings.customDirectDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        return trimmed
            .split(whereSeparator: { $0 == "," || $0 == "，" || $0.isWhitespace })
            .map(String.init)
            .filter { !$0.isEmpty }
    }
    private var hasCustomDirectDNS: Bool {
        !parsedCustomDirectDNSList.isEmpty
    }

    init(model: VPNModel) {
        self.model = model
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var activeSelectedID: String? {
        guard !model.settings.doNotSetDNS else { return nil }
        let id = model.settings.selectedDNSID
        if Self.presets.contains(where: { $0.id == id }) { return id }
        if model.settings.customDNSEntries.contains(where: { $0.id.uuidString == id }) { return id }
        let trimmed = model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        if let preset = Self.presets.first(where: { $0.value == trimmed }) { return preset.id }
        return "quad9"
    }

    private var activeProxySummary: String {
        if model.settings.doNotSetDNS {
            return t("跟随系统")
        }
        if let selectedID = activeSelectedID {
            if let preset = Self.presets.first(where: { $0.id == selectedID }) {
                return t(preset.shortTitle)
            }
            if let entry = model.settings.customDNSEntries.first(where: { $0.id.uuidString == selectedID }) {
                return entry.name
            }
        }
        return t("Quad9 无日志")
    }

    private var activeDirectSummary: String {
        guard isDirectDNSActive else {
            return t("已自动禁用")
        }
        let customIPs = parsedCustomDirectDNSList
        if let first = customIPs.first {
            if customIPs.count > 1 {
                return "\(first) +\(customIPs.count - 1)"
            }
            return first
        }
        return t(model.settings.directDNSPort53Escape ? "自动 · 逃生已开" : "自动 · 仅直连")
    }

    private var directServerValueLabel: String {
        let customIPs = parsedCustomDirectDNSList
        guard let first = customIPs.first else {
            return t("自动")
        }
        if customIPs.count > 1 {
            return "\(first) +\(customIPs.count - 1)"
        }
        return first
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    // Card 0: Compact Dual-Column Active Overview
                    activeSummaryCard

                    // Card 1: Unified Proxy Encrypted DNS (Built-in + Custom + Inline Add)
                    VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
                        Text(t("代理加密解析"))
                            .font(.footnote.weight(.semibold))
                            .tracking(0.25)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)

                        VStack(spacing: 0) {
                            ForEach(Array(Self.presets.enumerated()), id: \.element.id) { index, preset in
                                if index > 0 {
                                    SettingsHairlineDivider()
                                }
                                let isSelected = activeSelectedID == preset.id
                                Button {
                                    selectPreset(preset)
                                } label: {
                                    HStack(spacing: 12) {
                                        SettingsGlassBadge(systemName: preset.icon, tint: preset.tint)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(t(preset.title))
                                                .font(.body.weight(.medium))
                                                .foregroundStyle(Color(.label))
                                            Text(t(preset.subtitle))
                                                .font(.caption)
                                                .foregroundStyle(Color(.secondaryLabel))
                                                .lineLimit(1)
                                        }
                                        Spacer(minLength: 10)
                                        SettingsCheckCircle(selected: isSelected)
                                    }
                                    .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                    .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(DSTactileButtonStyle(scale: 0.99, pressedOpacity: 0.88))
                            }

                            ForEach(model.settings.customDNSEntries) { entry in
                                SettingsHairlineDivider()
                                let isSelected = activeSelectedID == entry.id.uuidString
                                HStack(spacing: 12) {
                                    Button {
                                        selectCustomEntry(entry)
                                    } label: {
                                        HStack(spacing: 12) {
                                            SettingsGlassBadge(systemName: "server.rack", tint: .indigo)
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(entry.name)
                                                    .font(.body.weight(.medium))
                                                    .foregroundStyle(Color(.label))
                                                    .lineLimit(1)
                                                Text(entrySubtitle(entry))
                                                    .font(.caption)
                                                    .foregroundStyle(Color(.secondaryLabel))
                                                    .lineLimit(1)
                                            }
                                            Spacer(minLength: 8)
                                        }
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)

                                    Menu {
                                        Button {
                                            editorTarget = .edit(entry)
                                        } label: {
                                            Label(t("编辑"), systemImage: "square.and.pencil")
                                        }
                                        Button(role: .destructive) {
                                            pendingDeleteEntry = entry
                                        } label: {
                                            Label(t("删除"), systemImage: "trash")
                                        }
                                    } label: {
                                        Image(systemName: "ellipsis")
                                            .font(.subheadline.weight(.medium))
                                            .foregroundStyle(Color(.tertiaryLabel))
                                            .frame(width: 28, height: 28)
                                            .contentShape(Rectangle())
                                    }
                                    .accessibilityLabel(t("编辑"))

                                    Button {
                                        selectCustomEntry(entry)
                                    } label: {
                                        SettingsCheckCircle(selected: isSelected)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .contextMenu {
                                    Button {
                                        editorTarget = .edit(entry)
                                    } label: {
                                        Label(t("编辑"), systemImage: "square.and.pencil")
                                    }
                                    Button(role: .destructive) {
                                        pendingDeleteEntry = entry
                                    } label: {
                                        Label(t("删除"), systemImage: "trash")
                                    }
                                }
                            }

                            SettingsHairlineDivider()

                            Button {
                                editorTarget = .create
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "plus")
                                        .font(.system(size: 15, weight: .semibold))
                                        .foregroundStyle(DSTheme.sapphire)
                                        .frame(width: 28, height: 28)
                                    Text(t("添加自定义地址"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(DSTheme.sapphire)
                                    Spacer()
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle(scale: 0.99, pressedOpacity: 0.86))
                            .accessibilityIdentifier("addCustomDNSButton")
                        }
                        .clipShape(RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous))
                        .overlay(SettingsBentoCardBorder())
                        .background(SettingsBentoCardSurface(showsBorder: false))

                        VStack(alignment: .leading, spacing: 5) {
                            if let errorMessage {
                                Text(t(LocalizedText(errorMessage)))
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                            Text(t("长按或点击更多按钮可编辑与删除自定义项；规则分流与全局模式都会生效。"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 6)
                    }

                    // Card 2: Split-mode Direct DNS & Port-53 DoH Escape
                    VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
                        HStack {
                            Text(t("分流直连解析"))
                                .font(.footnote.weight(.semibold))
                                .tracking(0.25)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(t(isDirectDNSActive ? "已生效" : "已自动禁用"))
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(isDirectDNSActive ? DSTheme.emerald : Color(.secondaryLabel))
                                .padding(.horizontal, 9)
                                .padding(.vertical, 3)
                                .background(
                                    Capsule()
                                        .fill((isDirectDNSActive ? DSTheme.emerald : Color(.tertiaryLabel)).opacity(isDark ? 0.16 : 0.12))
                                        .overlay(
                                            Capsule()
                                                .strokeBorder(
                                                    (isDirectDNSActive ? DSTheme.emerald : Color(.tertiaryLabel)).opacity(isDark ? 0.28 : 0.18),
                                                    lineWidth: 0.6
                                                )
                                        )
                                )
                        }
                        .padding(.horizontal, 6)

                        VStack(spacing: 0) {
                            Button {
                                editorTarget = .directDNS
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: "arrow.triangle.branch", tint: DSTheme.cyan)
                                    Text(t("直连服务器"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Spacer(minLength: 10)
                                    HStack(spacing: 6) {
                                        Text(directServerValueLabel)
                                            .font(.subheadline)
                                            .foregroundStyle(Color(.secondaryLabel))
                                            .lineLimit(1)
                                        Image(systemName: "chevron.right")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(Color(.tertiaryLabel))
                                    }
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(DSTactileButtonStyle(scale: 0.99, pressedOpacity: 0.88))
                            .accessibilityIdentifier("directDNSServerButton")

                            SettingsHairlineDivider()

                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "bolt.shield.fill", tint: DSTheme.sapphire)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(t("53 端口受限自动逃生"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(t(hasCustomDirectDNS ? "自定义直连 DNS 时默认仅走指定地址" : "连续超时自动切至 DoH 443"))
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 10)
                                Toggle(
                                    t("53 端口受限自动逃生"),
                                    isOn: Binding(
                                        get: { model.settings.directDNSPort53Escape },
                                        set: { enabled in
                                            var next = model.settings
                                            next.directDNSPort53Escape = enabled
                                            apply(next)
                                        }
                                    )
                                )
                                .labelsHidden()
                                .tint(DSTheme.emerald)
                                .disabled(hasCustomDirectDNS)
                            }
                            .opacity(hasCustomDirectDNS ? 0.58 : 1.0)
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                        }
                        .clipShape(RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous))
                        .overlay(SettingsBentoCardBorder())
                        .background(SettingsBentoCardSurface(showsBorder: false))

                        Text(t("仅分流模式生效；全局或严格隐私模式下自动禁用，支持 1–4 个 IPv4 并自动防环路。"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .overlay(alignment: .bottom) {
                if let toastMessage {
                    DSFloatingToast(text: toastMessage)
                        .padding(.bottom, 18)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
        }
        .onDisappear {
            toastDismissTask?.cancel()
            toastDismissTask = nil
        }
        .navigationTitle(t("解析服务器"))
        .navigationBarTitleDisplayMode(.inline)
        .alert(
            t("删除自定义解析服务？"),
            isPresented: Binding(
                get: { pendingDeleteEntry != nil },
                set: { if !$0 { pendingDeleteEntry = nil } }
            )
        ) {
            Button(t("取消"), role: .cancel) { pendingDeleteEntry = nil }
            Button(t("删除"), role: .destructive) {
                if let target = pendingDeleteEntry {
                    deleteCustomEntry(target)
                }
                pendingDeleteEntry = nil
            }
        } message: {
            Text(pendingDeleteEntry.map { "「\($0.name)」\(t("将被删除；如当前正在使用，将自动切回默认解析服务。"))" } ?? "")
        }
        .sheet(item: $editorTarget) { target in
            switch target {
            case .create:
                CustomDNSEditorSheet(
                    language: model.settings.language,
                    existingEntry: nil
                ) { savedEntry in
                    try upsertCustomEntry(savedEntry, isNew: true)
                }
            case .edit(let entry):
                CustomDNSEditorSheet(
                    language: model.settings.language,
                    existingEntry: entry
                ) { savedEntry in
                    try upsertCustomEntry(savedEntry, isNew: false)
                }
            case .directDNS:
                DirectDNSEditorSheet(
                    language: model.settings.language,
                    initialValue: model.settings.customDirectDNS,
                    proxyV4Servers: TunnelNetworkSettings.effectiveDNSServers(for: model.settings)
                        .filter { IPAddressFamily.ipv4.contains($0) }
                ) { normalizedValue, hadRejected in
                    try saveCustomDirectDNS(normalizedValue, hadRejected: hadRejected)
                }
            }
        }
    }

    private var activeSummaryCard: some View {
        VStack(spacing: 0) {
            HStack(spacing: 0) {
                VStack(spacing: 5) {
                    HStack(spacing: 5) {
                        Image(systemName: "shield.fill")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(DSTheme.sapphire)
                        Text(t("代理通道"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                    Text(activeProxySummary)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.label))
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 10)

                Rectangle()
                    .fill(isDark ? Color.white.opacity(0.09) : Color.black.opacity(0.07))
                    .frame(width: 0.5, height: 32)

                VStack(spacing: 5) {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(isDirectDNSActive ? DSTheme.emerald : Color(.tertiaryLabel))
                            .frame(width: 7, height: 7)
                        Text(t("分流直连"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                    Text(activeDirectSummary)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(isDirectDNSActive ? Color(.label) : Color(.secondaryLabel))
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 10)
            }
            .padding(.vertical, 14)

            if model.settings.doNotSetDNS {
                Rectangle()
                    .fill(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06))
                    .frame(height: 0.5)

                HStack(spacing: 8) {
                    Image(systemName: "info.circle.fill")
                        .font(.caption)
                        .foregroundStyle(Color.orange)
                    Text(t("当前已启用「跟随系统 DNS」，以下预设与自定义 DNS 暂未接管；点选任一配置将自动恢复接管。"))
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: SettingsBentoMetrics.cardCornerRadius, style: .continuous))
        .overlay(SettingsBentoCardBorder())
        .background(SettingsBentoCardSurface(showsBorder: false))
    }

    private func entrySubtitle(_ entry: UserSettings.CustomDNSEntry) -> String {
        guard let first = entry.addresses.first else { return "" }
        if entry.addresses.count > 1 {
            return "\(first) · \(entry.addresses.count) \(t("个地址"))"
        }
        return first
    }

    private func selectPreset(_ preset: Preset) {
        var next = model.settings
        next.doNotSetDNS = false
        next.selectedDNSID = preset.id
        next.customDNS = preset.value
        guard next != model.settings else { errorMessage = nil; return }
        apply(next)
    }

    private func selectCustomEntry(_ entry: UserSettings.CustomDNSEntry) {
        var next = model.settings
        next.doNotSetDNS = false
        next.selectedDNSID = entry.id.uuidString
        next.customDNS = entry.joinedValue
        guard next != model.settings else { errorMessage = nil; return }
        apply(next)
    }

    private func upsertCustomEntry(_ entry: UserSettings.CustomDNSEntry, isNew: Bool) throws {
        var next = model.settings
        if let idx = next.customDNSEntries.firstIndex(where: { $0.id == entry.id }) {
            next.customDNSEntries[idx] = entry
            if next.selectedDNSID == entry.id.uuidString {
                next.doNotSetDNS = false
                next.customDNS = entry.joinedValue
            }
        } else {
            next.customDNSEntries.append(entry)
            if isNew {
                next.doNotSetDNS = false
                next.selectedDNSID = entry.id.uuidString
                next.customDNS = entry.joinedValue
            }
        }
        try applyThrowing(next)
    }

    private func deleteCustomEntry(_ entry: UserSettings.CustomDNSEntry) {
        var next = model.settings
        next.customDNSEntries.removeAll { $0.id == entry.id }
        if next.selectedDNSID == entry.id.uuidString {
            next.selectedDNSID = "quad9"
            next.customDNS = ""
        }
        apply(next)
    }

    private func saveCustomDirectDNS(_ normalizedValue: String, hadRejected: Bool) throws {
        var next = model.settings
        next.customDirectDNS = normalizedValue
        if next != model.settings {
            try applyThrowing(next)
        }
        if normalizedValue.isEmpty {
            showToast(t("已切换为自动直连解析"))
        } else if hadRejected {
            showToast(t("已应用有效地址，已自动过滤无效或冲突项。"))
        } else {
            showToast(t("已应用自定义直连 DNS"))
        }
    }

    private func showToast(_ message: String) {
        toastDismissTask?.cancel()
        withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
            toastMessage = message
        }
        toastDismissTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2.6))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.22)) {
                toastMessage = nil
            }
        }
    }

    private func applyThrowing(_ next: UserSettings) throws {
        _ = try next.dnsServers()
        try model.applySettings(next)
        errorMessage = nil
    }

    private func apply(_ next: UserSettings) {
        do {
            try applyThrowing(next)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct CustomDNSEditorSheet: View {
    private struct AddressRow: Identifiable {
        let id = UUID()
        var text: String
    }

    let language: AppLanguage
    let existingEntry: UserSettings.CustomDNSEntry?
    let onSave: (UserSettings.CustomDNSEntry) throws -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var name: String
    @State private var rows: [AddressRow]
    @State private var invalidRowIDs: Set<UUID> = []
    @State private var errorMessage: String?

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: language) }

    init(language: AppLanguage, existingEntry: UserSettings.CustomDNSEntry?, onSave: @escaping (UserSettings.CustomDNSEntry) throws -> Void) {
        self.language = language
        self.existingEntry = existingEntry
        self.onSave = onSave
        _name = State(initialValue: existingEntry?.name ?? "")
        let initialRows = (existingEntry?.addresses ?? []).filter { !$0.isEmpty }.map { AddressRow(text: $0) }
        _rows = State(initialValue: initialRows.isEmpty ? [AddressRow(text: "")] : Array(initialRows.prefix(8)))
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SettingsBentoBackground()

                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(t("名称"))
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(Color(.secondaryLabel))
                            TextField(t("例如：Cloudflare 安全解析"), text: $name)
                                .font(.body)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 12)
                                .background(inputBackground(invalid: false))
                                .accessibilityIdentifier("customDNSNameField")
                        }

                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text(t("解析地址"))
                                    .font(.footnote.weight(.medium))
                                    .foregroundStyle(Color(.secondaryLabel))
                                Spacer()
                                Text("\(rows.count) / 8")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(Color(.secondaryLabel))
                            }

                            ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                                HStack(spacing: 10) {
                                    TextField(t("https://、tls:// 或 IP 地址"), text: binding(for: row.id))
                                        .font(.system(.callout, design: .monospaced))
                                        .autocorrectionDisabled()
                                        .textInputAutocapitalization(.never)
                                        .environment(\.layoutDirection, .leftToRight)
                                        .padding(.horizontal, 14)
                                        .padding(.vertical, 11)
                                        .background(inputBackground(invalid: invalidRowIDs.contains(row.id)))
                                        .accessibilityIdentifier(index == 0 ? "customDNSField" : "customDNSField_\(index)")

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
                                        .buttonStyle(.plain)
                                    }
                                }
                            }

                            if rows.count < 8 {
                                Button {
                                    withAnimation(.easeInOut(duration: 0.18)) {
                                        rows.append(AddressRow(text: ""))
                                    }
                                } label: {
                                    HStack(spacing: 6) {
                                        Spacer()
                                        Image(systemName: "plus.circle")
                                        Text(t("添加备用/引导地址"))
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
                                .buttonStyle(.plain)
                            }

                            Text(t("支持 https://、tls:// 或 IP，最多添加 8 个"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                        }

                        if let errorMessage {
                            Text(t(LocalizedText(errorMessage)))
                                .font(.caption)
                                .foregroundStyle(.red)
                        }

                        Button {
                            validateAndSave()
                        } label: {
                            Text(t("保存"))
                                .font(.subheadline.weight(.semibold))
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
                        .buttonStyle(.plain)
                        .padding(.top, 4)
                    }
                    .padding(20)
                }
                .scrollIndicators(.hidden)
            }
            .navigationTitle(t(existingEntry == nil ? "添加自定义地址" : "编辑自定义地址"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        dismiss()
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .accessibilityLabel(t("关闭"))
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func binding(for id: UUID) -> Binding<String> {
        Binding(
            get: { rows.first(where: { $0.id == id })?.text ?? "" },
            set: { newValue in
                if let idx = rows.firstIndex(where: { $0.id == id }) {
                    rows[idx].text = newValue
                    invalidRowIDs.remove(id)
                    errorMessage = nil
                }
            }
        )
    }

    private func inputBackground(invalid: Bool) -> some View {
        RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(isDark ? Color.black.opacity(0.28) : Color(.tertiarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(
                        invalid ? Color.red.opacity(0.85) : (isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)),
                        lineWidth: invalid ? 1.2 : 0.8
                    )
            )
    }

    private func validateAndSave() {
        invalidRowIDs.removeAll()
        var firstError: String?
        var nonEmpty: [String] = []
        for row in rows {
            let trimmed = row.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            let tokens = trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "," || $0 == "，" }).map(String.init)
            for token in tokens {
                var probe = UserSettings()
                probe.customDNS = token
                do {
                    _ = try probe.dnsServers()
                    nonEmpty.append(token)
                } catch {
                    invalidRowIDs.insert(row.id)
                    if firstError == nil { firstError = error.localizedDescription }
                }
            }
        }
        if let firstError {
            errorMessage = firstError
            return
        }
        do {
            let validated = try UserSettings.validateDNSAddressList(nonEmpty)
            let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedName: String
            if !trimmedName.isEmpty {
                resolvedName = trimmedName
            } else if let first = validated.first, let host = URLComponents(string: first)?.host, !host.isEmpty {
                resolvedName = host
            } else {
                resolvedName = validated.first ?? t("自定义解析")
            }
            let entry = UserSettings.CustomDNSEntry(
                id: existingEntry?.id ?? UUID(),
                name: resolvedName,
                addresses: validated
            )
            if let existingEntry, entry == existingEntry {
                dismiss()
                return
            }
            try onSave(entry)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct DirectDNSEditorSheet: View {
    let language: AppLanguage
    let initialValue: String
    let proxyV4Servers: [String]
    let onSave: (String, Bool) throws -> Void

    private static let quickPresets: [(label: String, ip: String)] = [
        ("223.5.5.5", "223.5.5.5"),
        ("119.29.29.29", "119.29.29.29"),
        ("114.114.114.114", "114.114.114.114")
    ]

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var useCustom: Bool
    @State private var draft: String
    @State private var errorMessage: String?
    @FocusState private var isInputFocused: Bool

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: language) }

    init(
        language: AppLanguage,
        initialValue: String,
        proxyV4Servers: [String],
        onSave: @escaping (String, Bool) throws -> Void
    ) {
        self.language = language
        self.initialValue = initialValue
        self.proxyV4Servers = proxyV4Servers
        self.onSave = onSave
        let trimmed = initialValue.trimmingCharacters(in: .whitespacesAndNewlines)
        _useCustom = State(initialValue: !trimmed.isEmpty)
        _draft = State(initialValue: trimmed)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SettingsBentoBackground()

                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        SettingsBentoSection(title: t("分流直连解析")) {
                            Button {
                                isInputFocused = false
                                errorMessage = nil
                                withAnimation(.easeInOut(duration: 0.2)) {
                                    useCustom = false
                                }
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: "sparkles", tint: DSTheme.cyan)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(t("自动（跟随系统）"))
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(Color(.label))
                                        Text(t("连续超时自动切至 DoH 443"))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                            .lineLimit(1)
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: !useCustom)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            SettingsHairlineDivider()

                            Button {
                                errorMessage = nil
                                withAnimation(.easeInOut(duration: 0.2)) {
                                    useCustom = true
                                }
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: "arrow.triangle.branch", tint: DSTheme.sapphire)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(t("自定义 IPv4 地址"))
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(Color(.label))
                                        Text(t("自定义直连 DNS 时默认仅走指定地址"))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                            .lineLimit(1)
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: useCustom)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }

                        if useCustom {
                            VStack(alignment: .leading, spacing: 10) {
                                Text(t("直连 IPv4 地址"))
                                    .font(.footnote.weight(.medium))
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .padding(.horizontal, 4)

                                TextField("192.168.1.1, 223.5.5.5", text: $draft)
                                    .focused($isInputFocused)
                                    .font(.system(.callout, design: .monospaced))
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .keyboardType(.numbersAndPunctuation)
                                    .environment(\.layoutDirection, .leftToRight)
                                    .submitLabel(.done)
                                    .onSubmit { save() }
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 12)
                                    .background(inputBackground(invalid: errorMessage != nil))
                                    .accessibilityIdentifier("customDirectDNSField")

                                Text(t("常用直连地址（点击填入）"))
                                    .font(.caption)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .padding(.horizontal, 4)

                                ScrollView(.horizontal) {
                                    HStack(spacing: 8) {
                                        ForEach(Self.quickPresets, id: \.ip) { item in
                                            Button {
                                                appendQuickIP(item.ip)
                                            } label: {
                                                Text(item.label)
                                                    .font(.caption.monospaced().weight(.medium))
                                                    .lineLimit(1)
                                                    .fixedSize(horizontal: true, vertical: false)
                                                    .foregroundStyle(DSTheme.sapphire)
                                                    .padding(.horizontal, 10)
                                                    .padding(.vertical, 6)
                                                    .background(
                                                        Capsule()
                                                            .fill(DSTheme.sapphire.opacity(isDark ? 0.16 : 0.10))
                                                            .overlay(
                                                                Capsule()
                                                                    .strokeBorder(DSTheme.sapphire.opacity(isDark ? 0.30 : 0.18), lineWidth: 0.6)
                                                            )
                                                    )
                                            }
                                            .buttonStyle(DSTactileButtonStyle())
                                        }
                                    }
                                    .padding(.vertical, 1)
                                }
                                .scrollIndicators(.hidden)
                            }
                            .transition(.opacity.combined(with: .move(edge: .top)))
                        }

                        if let errorMessage {
                            Text(errorMessage)
                                .font(.caption)
                                .foregroundStyle(.red)
                                .padding(.horizontal, 4)
                        }

                        Text(t("仅分流模式生效；全局或严格隐私模式下自动禁用，支持 1–4 个 IPv4 并自动防环路。"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                            .padding(.horizontal, 4)
                    }
                    .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                    .padding(.vertical, 16)
                }
                .scrollIndicators(.hidden)
                .scrollDismissesKeyboard(.interactively)
            }
            .navigationTitle(t("直连服务器"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) {
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("保存")) {
                        save()
                    }
                    .fontWeight(.semibold)
                    .accessibilityIdentifier("applyCustomDirectDNSButton")
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func inputBackground(invalid: Bool) -> some View {
        RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(isDark ? Color(white: 0.12).opacity(0.95) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(
                        invalid
                            ? Color.red.opacity(0.75)
                            : (isDark ? Color.white.opacity(0.12) : Color.black.opacity(0.08)),
                        lineWidth: invalid ? 1.2 : 0.8
                    )
            )
    }

    private func appendQuickIP(_ ip: String) {
        errorMessage = nil
        var existing = draft
            .split(whereSeparator: { $0 == "," || $0 == "，" || $0.isWhitespace })
            .map(String.init)
            .filter { !$0.isEmpty }
        if !existing.contains(ip) && existing.count < 4 {
            existing.append(ip)
        }
        draft = existing.joined(separator: ", ")
    }

    private func save() {
        isInputFocused = false
        if !useCustom {
            do {
                try onSave("", false)
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
            }
            return
        }
        let trimmed = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            do {
                try onSave("", false)
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
            }
            return
        }
        let parsed = UserSettings.parseCustomDirectDNS(trimmed, excludingProxyV4: proxyV4Servers)
        guard !parsed.valid.isEmpty else {
            errorMessage = t("请输入 1–4 个有效 IPv4 地址（不可与代理 DNS 或回环/保留段冲突）。")
            return
        }
        let normalized = parsed.valid.joined(separator: ", ")
        do {
            try onSave(normalized, !parsed.rejected.isEmpty)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
