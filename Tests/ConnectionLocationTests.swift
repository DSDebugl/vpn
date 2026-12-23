import Foundation
import XCTest
@testable import DSVPN

final class ConnectionLocationTests: XCTestCase {
    private func containsFlagEmoji(_ text: String) -> Bool {
        text.unicodeScalars.contains { (0x1F1E6...0x1F1FF).contains($0.value) }
    }

    func testWARPTraceProvidesCleanRegionAndActualAirportCode() throws {
        let value = try XCTUnwrap(ConnectionLocation(trace: Data("ip=203.0.113.1\nloc=JP\ncolo=NRT\nwarp=on\n".utf8)))
        XCTAssertEqual(value.country, "JP"); XCTAssertEqual(value.colo, "NRT")
        XCTAssertEqual(value.label, "地区: 日本 · 东京")
        XCTAssertFalse(containsFlagEmoji(value.label))
    }
    func testPlusAndWindowsLineEndingsAreAccepted() throws {
        let value = try XCTUnwrap(ConnectionLocation(trace: Data("loc=US\r\ncolo=lax\r\nwarp=plus\r\n".utf8)))
        XCTAssertEqual(value.label, "地区: 美国 · 洛杉矶")
        XCTAssertFalse(containsFlagEmoji(value.label))
    }
    func testDirectConnectionAndMissingMetadataAreNeverPresentedAsTunnelLocation() {
        for trace in ["loc=JP\ncolo=NRT\nwarp=off", "loc=JP\ncolo=NRT", "warp=on\nloc=JP", "warp=on\ncolo=NRT"] {
            XCTAssertNil(ConnectionLocation(trace: Data(trace.utf8)))
        }
    }
    func testMalformedCountryAndAirportCodeAreRejected() {
        for (country, colo) in [("ZZ", "NRT"), ("JPN", "NRT"), ("JP", "NR"), ("JP", "NRT1"), ("JP", "N R"), ("JP", "东京站")] {
            XCTAssertNil(ConnectionLocation(trace: Data("loc=\(country)\ncolo=\(colo)\nwarp=on".utf8)))
        }
    }
    func testDuplicateWarpFieldCannotHideDirectConnection() {
        XCTAssertNil(ConnectionLocation(trace: Data("loc=JP\ncolo=NRT\nwarp=on\nwarp=off\n".utf8)))
    }
    func testExitCountryIsIndependentOfDataCenterCountry() throws {
        let value = try XCTUnwrap(ConnectionLocation(trace: Data("loc=CN\ncolo=LAX\nwarp=on\n".utf8)))
        XCTAssertEqual(value.country, "CN"); XCTAssertEqual(value.effectiveCountryCode, "US"); XCTAssertEqual(value.label, "地区: 美国 · 洛杉矶")
        let singapore = try XCTUnwrap(ConnectionLocation(trace: Data("loc=CN\ncolo=SIN\nwarp=plus\n".utf8)))
        XCTAssertEqual(singapore.country, "CN"); XCTAssertEqual(singapore.effectiveCountryCode, "SG"); XCTAssertEqual(singapore.label, "地区: 新加坡")
    }
    func testUnknownAirportStillPreservesReportedExitCountry() throws {
        let value = try XCTUnwrap(ConnectionLocation(trace: Data("loc=CN\ncolo=ZZZ\nwarp=plus\n".utf8)))
        XCTAssertEqual(value.country, "CN")
        XCTAssertEqual(value.label, "地区: 中国大陆 · ZZZ")
        XCTAssertFalse(containsFlagEmoji(value.label))
    }
}
