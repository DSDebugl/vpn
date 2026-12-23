import Foundation
import NetworkExtension
import os

@MainActor
enum VPNConnectionAwaiter {
    static func wait(
        timeout: TimeInterval = 30,
        pollIntervalNanoseconds: UInt64 = 100_000_000,
        status: () -> NEVPNStatus,
        refresh: () -> Void,
        retryStart: ((Int) -> Void)? = nil,
        onTimeout: ((NEVPNStatus, Bool) -> Void)? = nil
    ) async throws {
        let startedAt = ProcessInfo.processInfo.systemUptime
        let deadline = startedAt + timeout
        var started = false
        var retryCount = 0
        let retryThresholds: [TimeInterval] = [2.0, 5.0]
        while true {
            try Task.checkCancellation(); refresh()
            let current = status()
            if current == .connected { return }
            if [.connecting, .reasserting].contains(current) { started = true }
            if started && [.disconnected, .invalid].contains(current) { throw WARPError.message("无法建立 VPN 隧道。") }
            let now = ProcessInfo.processInfo.systemUptime
            if !started && current == .invalid && (now - startedAt) >= 1.5 {
                throw WARPError.message("VPN 配置无效，请重新连接。")
            }
            if !started && current == .disconnected,
               retryCount < retryThresholds.count,
               (now - startedAt) >= retryThresholds[retryCount] {
                retryCount += 1
                retryStart?(retryCount)
            }
            guard now < deadline else {
                onTimeout?(current, started)
                throw WARPError.message("等待 VPN 连接超时。")
            }
            try await Task.sleep(for: .nanoseconds(pollIntervalNanoseconds))
        }
    }
}

@MainActor
enum ProviderMessageClient {
    typealias Transport = (Data, @escaping (Data?) -> Void) throws -> Void
    static func send(_ data: Data, timeout: TimeInterval = 20, using transport: Transport) async throws -> Data {
        let response = PendingProviderResponse()
        return try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { continuation in
                response.attach(continuation)
                let deadlineTask = Task {
                    let safeTimeout = timeout.isFinite ? max(0, timeout) : 20
                    do { try await Task.sleep(for: .seconds(safeTimeout)) } catch { return }
                    response.finish(.failure(WARPError.message("隧道响应超时。")))
                }
                response.setDeadline(deadlineTask)
                do {
                    try transport(data) { reply in
                        response.finish(reply.map(Result.success) ?? .failure(WARPError.message("隧道未返回响应。")))
                    }
                } catch {
                    response.finish(.failure(error))
                }
            }
        }, onCancel: {
            response.finish(.failure(CancellationError()))
        })
    }
}

@MainActor
enum DisconnectedPreparation {
    static func run(disconnect: () async -> Void, waitUntilDisconnected: () async throws -> Void, prepare: () -> Void) async throws {
        await disconnect()
        try await waitUntilDisconnected()
        prepare()
    }
}

private final class PendingProviderResponse: Sendable {
    private struct State {
        var continuation: CheckedContinuation<Data, Error>?
        var pendingResult: Result<Data, Error>?
        var completed = false
        var deadline: Task<Void, Never>?
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    func attach(_ continuation: CheckedContinuation<Data, Error>) {
        let immediate: Result<Data, Error>? = state.withLock { st in
            if st.completed, let result = st.pendingResult {
                st.pendingResult = nil
                return result
            }
            st.continuation = continuation
            return nil
        }
        if let immediate {
            continuation.resume(with: immediate)
        }
    }

    func setDeadline(_ task: Task<Void, Never>) {
        let shouldCancel = state.withLock { st -> Bool in
            if st.completed { return true }
            st.deadline = task
            return false
        }
        if shouldCancel {
            task.cancel()
        }
    }

    func finish(_ result: Result<Data, Error>) {
        let (continuation, deadline): (CheckedContinuation<Data, Error>?, Task<Void, Never>?) = state.withLock { st in
            guard !st.completed else { return (nil, nil) }
            st.completed = true
            let cont = st.continuation
            st.continuation = nil
            let dl = st.deadline
            st.deadline = nil
            if cont == nil {
                st.pendingResult = result
            }
            return (cont, dl)
        }
        deadline?.cancel()
        continuation?.resume(with: result)
    }
}
