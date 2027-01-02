import Foundation
import Testing
@testable import SideSign

@Suite("GrandSlam App Identity Headers Tests")
struct GrandSlamHeadersTests {
    private func sampleAnisetteData() -> AnisetteData {
        AnisetteData(
            machineID: "test-mid",
            oneTimePassword: "test-otp",
            localUserID: "0",
            routingInfo: "17106176",
            deviceID: "00000000-0000-0000-0000-000000000000",
            serialNumber: "0",
            clientInfo: "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            userAgent: "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)",
            clientTime: "2026-12-26T00:00:00Z",
            locale: "en_US",
            timeZone: "UTC"
        )
    }

    @Test
    func defaultGrandSlamHeadersIncludeAppIdentity() {
        let headers = SideSignHeaders()
        #expect(headers.grandSlam.clientBundleID == "com.SideStore.SideStore")
        #expect(headers.grandSlam.clientAppName == "SideStore")
    }

    @Test
    func legacyGrandSlamJSONDecodesWithAppIdentityDefaults() throws {
        let legacyJSON = """
        {
          "service": "iCloud",
          "headerVersion": "1.0.1",
          "authApp": "com.apple.gs.xcode.auth",
          "userAgent": "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.dt.Xcode/26.0)"
        }
        """
        let decoded = try JSONDecoder().decode(SideSignHeaders.GrandSlam.self, from: Data(legacyJSON.utf8))
        #expect(decoded.service == "iCloud")
        #expect(decoded.clientBundleID == Constants.GrandSlam.clientBundleID)
        #expect(decoded.clientAppName == Constants.GrandSlam.clientAppName)
    }

    @Test
    func authenticationRequestIncludesDefaultAppIdentityHeaders() throws {
        let portal = DeveloperPortal()
        let request = try portal.makeAuthenticationRequest(
            parameters: ["o": "init", "u": "user@example.com"],
            anisetteData: sampleAnisetteData()
        )
        #expect(request.url == Constants.URLs.grandSlamAuth)
        #expect(request.value(forHTTPHeaderField: "X-Apple-I-Client-Bundle-Id") == "com.SideStore.SideStore")
        #expect(request.value(forHTTPHeaderField: "X-Apple-Client-App-Name") == "SideStore")
    }

    @Test
    func authenticationRequestRespectsCustomAndEmptyAppIdentityHeaders() throws {
        let customPortal = DeveloperPortal(
            customHeaders: SideSignHeaders(
                grandSlam: .init(clientBundleID: "com.example.App", clientAppName: "ExampleApp")
            )
        )
        let customRequest = try customPortal.makeAuthenticationRequest(
            parameters: ["o": "complete", "u": "user@example.com"],
            anisetteData: sampleAnisetteData()
        )
        #expect(customRequest.value(forHTTPHeaderField: "X-Apple-I-Client-Bundle-Id") == "com.example.App")
        #expect(customRequest.value(forHTTPHeaderField: "X-Apple-Client-App-Name") == "ExampleApp")

        let omittedPortal = DeveloperPortal(
            customHeaders: SideSignHeaders(
                grandSlam: .init(clientBundleID: "", clientAppName: "")
            )
        )
        let omittedRequest = try omittedPortal.makeAuthenticationRequest(
            parameters: ["o": "init", "u": "user@example.com"],
            anisetteData: sampleAnisetteData()
        )
        #expect(omittedRequest.value(forHTTPHeaderField: "X-Apple-I-Client-Bundle-Id") == nil)
        #expect(omittedRequest.value(forHTTPHeaderField: "X-Apple-Client-App-Name") == nil)
    }
}
