import Foundation
import XCTest
@testable import DSVPN

final class RegistrationURLProtocol: URLProtocol, @unchecked Sendable {
    static var handler: ((URLRequest) throws -> (Int, Data))?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let handler = Self.handler, let url = request.url else {
            client?.urlProtocol(self, didFailWithError: URLError(.cancelled))
            return
        }
        do {
            let (code, data) = try handler(request)
            guard let response = HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"]) else {
                client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}

final class WARPRegistrationTests: XCTestCase {
    private func registrar(maxRetries: Int = 2) -> WARPRegistration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [RegistrationURLProtocol.self]
        return WARPRegistration(session: URLSession(configuration: configuration), maxRetries: maxRetries)
    }
    private func response(kind: WARPProtocol, identity: Bool = true) throws -> Data {
        var value: [String: Any] = ["config": ["peers": [["public_key": WARPConfiguration.peerKey,
            "endpoint": ["v4": "162.159.192.1:2408"]]],
            "interface": ["addresses": ["v4": "172.16.0.2", "v6": "2606:4700:110::1234"]]]]
        if identity { value["id"] = "mock-device"; value["token"] = "mock-token"; value["client_id"] = Data([1, 2, 3]).base64EncodedString() }
        return try JSONSerialization.data(withJSONObject: value)
    }
    func testRegistrationEmitsGranularProgressAndPersistsBeforeCompletion() async throws {
        let store = MemoryAccounts()
        let events = ProgressRecorder()
        RegistrationURLProtocol.handler = { [self] request in (200, try response(kind: .wg, identity: request.httpMethod == "POST")) }
        _ = try await registrar().ensureRegistered(kind: .wg, existing: nil, checkpoint: { try store.save($0) }, progress: { value in await events.append(value) })
        let values = await events.values
        XCTAssertEqual(values.map(\.stage), [.credentials, .registering, .enrolling, .validating, .registered])
        XCTAssertEqual(values.map(\.fraction), values.map(\.fraction).sorted())
        XCTAssertEqual(values.last?.fraction, PreparationProgress.registrationMilestone)
        XCTAssertTrue(try XCTUnwrap(store.load(.wg)).isRegistered)
    }

    override func tearDown() {
        RegistrationURLProtocol.handler = nil
        WARPRegistration.resetRateLimitCooldownForTesting()
        super.tearDown()
    }

    func testFailedEnrollmentResumesPatchWithoutAnotherPostOrKeyRotation() async throws {
        let store = MemoryAccounts()
        var posts = 0; var patches = 0
        RegistrationURLProtocol.handler = { [self] request in
            if request.httpMethod == "POST" { posts += 1; return (200, try response(kind: .wg)) }
            patches += 1
            if patches == 1 { return (503, Data("{}".utf8)) }
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer mock-token")
            return (200, try response(kind: .wg, identity: false))
        }
        do {
            _ = try await registrar(maxRetries: 0).ensureRegistered(kind: .wg, existing: nil) { try store.save($0) }
            XCTFail("first PATCH should fail")
        } catch {}
        let pending = try XCTUnwrap(store.load(.wg))
        XCTAssertEqual(pending.state, .enrolling)
        let final = try await registrar(maxRetries: 0).ensureRegistered(kind: .wg, existing: pending) { try store.save($0) }
        XCTAssertTrue(final.isRegistered)
        XCTAssertEqual(final.privateKey, pending.privateKey)
        XCTAssertEqual(final.reserved, [1, 2, 3])
        XCTAssertEqual(posts, 1); XCTAssertEqual(patches, 2)
    }

    func testAWGEnrollsCurve25519KeyAndPreservesReturnedAddresses() async throws {
        let store = MemoryAccounts()
        var methods: [String] = []
        RegistrationURLProtocol.handler = { [self] request in
            methods.append(request.httpMethod!)
            XCTAssertEqual(request.value(forHTTPHeaderField: "CF-Client-Version"), "a-6.11-2223")
            if request.httpMethod == "POST" { return (200, try response(kind: .awg)) }
            return (200, try response(kind: .awg, identity: false))
        }
        let account = try await registrar().ensureRegistered(kind: .awg, existing: nil) { try store.save($0) }
        XCTAssertEqual(methods, ["POST", "PATCH"])
        XCTAssertTrue(account.isRegistered)
        XCTAssertEqual(Data(base64Encoded: account.privateKey)?.count, 32)
        XCTAssertEqual(Data(base64Encoded: account.publicKey)?.count, 32)
        XCTAssertEqual(account.ipv6, "2606:4700:110::1234")
        XCTAssertEqual(account.endpoints.first?.host, "162.159.192.1")
        XCTAssertEqual(account.id, "mock-device")
    }

    func testRegisteredAccountDoesNotPerformAnyHTTPRequest() async throws {
        let store = MemoryAccounts()
        RegistrationURLProtocol.handler = { [self] _ in (200, try response(kind: .wg)) }
        let account = try await registrar().ensureRegistered(kind: .wg, existing: nil) { try store.save($0) }
        RegistrationURLProtocol.handler = { _ in XCTFail("unexpected registration request"); return (500, Data()) }
        let reused = try await registrar().ensureRegistered(kind: .wg, existing: account) { try store.save($0) }
        XCTAssertEqual(account, reused)
    }

    func testTransientPatch503RetriesAutomaticallyAndSucceeds() async throws {
        let store = MemoryAccounts()
        var patches = 0
        RegistrationURLProtocol.handler = { [self] request in
            if request.httpMethod == "POST" { return (200, try response(kind: .wg)) }
            patches += 1
            if patches == 1 { return (503, Data("{}".utf8)) }
            return (200, try response(kind: .wg, identity: false))
        }
        let account = try await registrar(maxRetries: 2).ensureRegistered(kind: .wg, existing: nil) { try store.save($0) }
        XCTAssertTrue(account.isRegistered)
        XCTAssertEqual(patches, 2)
    }

    func testWarpPlusRollbackRevokesGhostDeviceWhenLicenseBindFails() async throws {
        var methods: [String] = []
        RegistrationURLProtocol.handler = { [self] request in
            methods.append(request.httpMethod!)
            if request.httpMethod == "POST" { return (200, try response(kind: .awg)) }
            if request.httpMethod == "PUT" { return (403, Data("{}".utf8)) }
            if request.httpMethod == "DELETE" { return (204, Data()) }
            return (200, Data())
        }
        do {
            _ = try await registrar(maxRetries: 0).registerWarpPlus(licenseKey: "AAAAAAAA-BBBBBBBB-CCCCCCCC", kind: .awg)
            XCTFail("Expected license bind failure")
        } catch {}
        XCTAssertEqual(methods, ["POST", "PUT", "DELETE"])
    }

    func testRateLimit429ActivatesCooldownForSubsequentPost() async throws {
        WARPRegistration.resetRateLimitCooldownForTesting()
        let store = MemoryAccounts()
        var calls = 0
        RegistrationURLProtocol.handler = { _ in
            calls += 1
            return (429, Data("{}".utf8))
        }
        do {
            _ = try await registrar(maxRetries: 0).ensureRegistered(kind: .wg, existing: nil) { try store.save($0) }
            XCTFail("Expected 429 error")
        } catch {}
        do {
            _ = try await registrar(maxRetries: 0).ensureRegistered(kind: .wg, existing: nil) { try store.save($0) }
            XCTFail("Expected cooldown rejection without network call")
        } catch {}
        XCTAssertEqual(calls, 1)
        XCTAssertGreaterThan(WARPRegistration.remainingRateLimitSeconds(), 0)
        WARPRegistration.resetRateLimitCooldownForTesting()
        XCTAssertEqual(WARPRegistration.remainingRateLimitSeconds(), 0)
    }

    func testSyncDeviceStatusDetectsRevocationAndConfigUpdates() async throws {
        let store = MemoryAccounts()
        RegistrationURLProtocol.handler = { [self] request in
            if request.httpMethod == "POST" { return (200, try response(kind: .awg)) }
            return (200, try response(kind: .awg, identity: false))
        }
        let account = try await registrar(maxRetries: 0).ensureRegistered(kind: .awg, existing: nil) { try store.save($0) }

        RegistrationURLProtocol.handler = { _ in (401, Data("{}".utf8)) }
        let revoked = try await registrar(maxRetries: 0).syncDeviceStatus(account)
        XCTAssertEqual(revoked, .revoked(statusCode: 401))

        RegistrationURLProtocol.handler = { _ in
            let updated: [String: Any] = [
                "config": [
                    "peers": [["public_key": WARPConfiguration.peerKey]],
                    "interface": ["addresses": ["v4": "172.16.0.99", "v6": "2606:4700:110::9999"]]
                ]
            ]
            return (200, try JSONSerialization.data(withJSONObject: updated))
        }
        let synced = try await registrar(maxRetries: 0).syncDeviceStatus(account)
        if case .active(let updatedAccount, let changed) = synced {
            XCTAssertTrue(changed)
            XCTAssertEqual(updatedAccount.ipv4, "172.16.0.99")
        } else {
            XCTFail("Expected active synced result")
        }
    }

}

private actor ProgressRecorder {
    private(set) var values: [PreparationProgress] = []
    func append(_ value: PreparationProgress) { values.append(value) }
}
