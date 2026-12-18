import Foundation
import Testing
@testable import SideSign

struct VerificationResponseTests {
    private func verify(
        _ status: Int,
        _ body: String = "",
        requireToken: Bool = false
    ) throws -> DeveloperPortal.TwoFactorAuthValidationResult {
        try DeveloperPortal.shared.parseTwoFactorAuthVerifyResponse(
            data: Data(body.utf8), statusCode: status, requirePeToken: requireToken, httpResponse: nil
        )
    }

    @Test(arguments: [500, 502, 503, 504, 599])
    func serviceFailureEndsVerification(status: Int) {
        do {
            _ = try verify(status, "<html>fixture</html>")
            Issue.record("Unexpected verification result")
        } catch DeveloperPortalError.invalid2FAResponse(let reason) {
            #expect(reason == HTTPStatusCodes.localizedDescription(for: status))
        } catch {
            Issue.record("Wrong error type")
        }
    }

    @Test(arguments: [401, 403])
    func preserveClientErrorHandling(status: Int) throws {
        guard case .retry = try verify(status) else {
            Issue.record("Expected the existing retry decision for a client error")
            return
        }
    }

    @Test
    func preserveExistingValidationRules() throws {
        guard case .success = try verify(200) else {
            Issue.record("Expected success")
            return
        }
        guard case .retry = try verify(200, requireToken: true) else {
            Issue.record("Missing token accepted")
            return
        }
        guard case .retry = try verify(401, #"{"ec":-21669}"#) else {
            Issue.record("Expected incorrect code handling")
            return
        }
        do {
            _ = try verify(429)
            Issue.record("Expected rate limit")
        } catch DeveloperPortalError.tooManyAttempts {}
    }
}
