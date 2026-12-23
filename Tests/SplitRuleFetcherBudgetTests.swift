import XCTest
@testable import DSVPN

final class SplitRuleFetcherBudgetTests: XCTestCase {
    func testTextRulesParseWithoutDroppingValidEntries() throws {
        let data = Data("IP-CIDR,10.0.0.0/8\nDOMAIN,example.com\nDOMAIN-SUFFIX,ads.example\n".utf8)
        let parsed = try SplitRuleFetcher.parseTextRules(data)
        XCTAssertEqual(parsed.ipv4CIDRs.count, 1)
        XCTAssertEqual(parsed.exactDomains, ["example.com"])
        XCTAssertEqual(parsed.domainSuffixes, ["ads.example"])
    }

    func testRejectsExcessiveLineCountAndLineLength() {
        XCTAssertThrowsError(try SplitRuleFetcher.parseTextRules(Data(String(repeating: "# x\n", count: 600_001).utf8)))
        XCTAssertThrowsError(try SplitRuleFetcher.parseTextRules(Data((String(repeating: "x", count: 16_385) + "\n").utf8)))
    }
}
