import AuthenticationServices
import Foundation
import UIKit

/// Native iOS `ASWebAuthenticationSession` wrapper for Cloudflare Zero Trust WARP email login.
/// Opens `https://<team>.cloudflareaccess.com/warp` so the user authenticates directly with Cloudflare
/// without the app ever handling their password.
@MainActor
final class CloudflareAccessAuth: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    private var activeSessionToken: UUID?

    nonisolated static func normalizedTeamName(_ raw: String) -> String {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let range = cleaned.range(of: "://") {
            cleaned = String(cleaned[range.upperBound...])
        }
        if let slash = cleaned.firstIndex(of: "/") {
            cleaned = String(cleaned[..<slash])
        }
        if cleaned.hasSuffix(".cloudflareaccess.com") {
            cleaned = String(cleaned.dropLast(".cloudflareaccess.com".count))
        }
        return cleaned.trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    nonisolated static func isValidTeamName(_ team: String) -> Bool {
        guard !team.isEmpty, team.count <= 63 else { return false }
        return team.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
            && !team.hasPrefix("-") && !team.hasSuffix("-")
    }

    /// Extracts a Cloudflare Access JWT from either a raw JWT string (`eyJ...`),
    /// a `com.cloudflare.warp://...token=...` callback URL, or an HTML meta refresh snippet.
    nonisolated static func extractJWT(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var searchStart = trimmed.startIndex
        while let range = trimmed.range(of: "token=", range: searchStart..<trimmed.endIndex) {
            let validBoundary: Bool
            if range.lowerBound == trimmed.startIndex {
                validBoundary = true
            } else {
                let prev = trimmed[trimmed.index(before: range.lowerBound)]
                validBoundary = prev == "?" || prev == "&" || prev == "#" || prev == ";" || prev == "\"" || prev == "'" || prev.isWhitespace
            }
            if validBoundary {
                let tail = String(trimmed[range.upperBound...])
                let token = tail.split(whereSeparator: { $0 == "&" || $0 == "\"" || $0 == "'" || $0.isWhitespace }).first.map(String.init) ?? ""
                if token.split(separator: ".").count == 3, token.count >= 40 { return token }
            }
            searchStart = range.upperBound
        }
        if trimmed.split(separator: ".").count == 3, trimmed.count >= 40,
           trimmed.allSatisfy({ $0.isASCII && !$0.isWhitespace }) {
            return trimmed
        }
        return nil
    }

    @MainActor
    func authenticate(teamName rawTeam: String) async throws -> (team: String, jwt: String) {
        let team = Self.normalizedTeamName(rawTeam)
        guard Self.isValidTeamName(team) else {
            throw WARPError.message("团队名称格式无效，请输入 Cloudflare Zero Trust 团队名（例如 my-team）。")
        }
        guard let url = URL(string: "https://\(team).cloudflareaccess.com/warp") else {
            throw WARPError.message("无法构建 Cloudflare 登录地址。")
        }
        struct AuthContinuationState {
            var continuation: CheckedContinuation<(team: String, jwt: String), Error>?
            var pendingResult: Result<(team: String, jwt: String), Error>?
            var settled = false
        }
        let state = LockedBox(AuthContinuationState())

        func attach(_ continuation: CheckedContinuation<(team: String, jwt: String), Error>) -> Result<(team: String, jwt: String), Error>? {
            state.withLock { s in
                if let pending = s.pendingResult {
                    s.pendingResult = nil
                    return pending
                }
                s.continuation = continuation
                return nil
            }
        }

        func finish(_ result: Result<(team: String, jwt: String), Error>) {
            let cont: CheckedContinuation<(team: String, jwt: String), Error>? = state.withLock { s in
                guard !s.settled else { return nil }
                s.settled = true
                if let c = s.continuation {
                    s.continuation = nil
                    return c
                }
                s.pendingResult = result
                return nil
            }
            cont?.resume(with: result)
        }

        let sessionToken = UUID()
        return try await withTaskCancellationHandler(operation: {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                if let early = attach(continuation) {
                    continuation.resume(with: early)
                    return
                }
                let auth = ASWebAuthenticationSession(url: url, callbackURLScheme: "com.cloudflare.warp") { [weak self] callbackURL, error in
                    Task { @MainActor in
                        if self?.activeSessionToken == sessionToken {
                            self?.session = nil
                            self?.activeSessionToken = nil
                        }
                    }
                    if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
                        finish(.failure(error))
                        return
                    }
                    if let error {
                        finish(.failure(WARPError.message("Cloudflare 网页登录未完成：\(error.localizedDescription)")))
                        return
                    }
                    guard let callbackURL, let jwt = Self.extractJWT(from: callbackURL.absoluteString) else {
                        finish(.failure(WARPError.message("未获取到登录令牌，请重试或使用下方「粘贴令牌」完成绑定。")))
                        return
                    }
                    finish(.success((team, jwt)))
                }
                auth.presentationContextProvider = self
                auth.prefersEphemeralWebBrowserSession = false
                self.session?.cancel()
                self.session = auth
                self.activeSessionToken = sessionToken
                if Task.isCancelled {
                    auth.cancel()
                    if self.activeSessionToken == sessionToken {
                        self.session = nil
                        self.activeSessionToken = nil
                    }
                    finish(.failure(CancellationError()))
                } else if !auth.start() {
                    if self.activeSessionToken == sessionToken {
                        self.session = nil
                        self.activeSessionToken = nil
                    }
                    finish(.failure(WARPError.message("无法启动系统安全浏览器，请稍后重试。")))
                }
            }
        }, onCancel: {
            Task { @MainActor [weak self] in
                if self?.activeSessionToken == sessionToken {
                    self?.session?.cancel()
                    self?.session = nil
                    self?.activeSessionToken = nil
                }
                finish(.failure(CancellationError()))
            }
        })
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
            ?? UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .first?.windows.first
            ?? ASPresentationAnchor()
    }
}
