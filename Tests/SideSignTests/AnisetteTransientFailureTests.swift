import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import SideSign

@Suite("Remote Anisette temporary HTTP failures")
struct AnisetteTransientFailureTests {
    @Test(arguments: [429, 503])
    func temporaryFailurePreservesStatus(status: Int) throws {
        let response = try #require(HTTPURLResponse(url: URL(string: "https://example.invalid")!,
                                                   statusCode: status, httpVersion: nil, headerFields: nil))
        do {
            try RemoteAnisetteDataProvider.rejectTransientV3Failure(response)
            Issue.record("Expected transient HTTP error to terminate this endpoint attempt")
        } catch AnisetteError.badServerResponse(let actual, _) {
            #expect(actual == status)
        }
    }

    @Test(arguments: [200, 404, 405])
    func otherResponsesRetainExistingHandling(status: Int) throws {
        let response = try #require(HTTPURLResponse(url: URL(string: "https://example.invalid")!,
                                                   statusCode: status, httpVersion: nil, headerFields: nil))
        try RemoteAnisetteDataProvider.rejectTransientV3Failure(response)
    }
}
