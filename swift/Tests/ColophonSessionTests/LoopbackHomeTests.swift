import Foundation
import Testing
@testable import ColophonSession

/// A debug build reaches a test home on this machine over plain `http` only through a loopback transport.
@Suite struct LoopbackHomeTests {
    private let id = String(repeating: "a", count: 64)

    @Test func anAddressOnThisMachineNeedsTheLoopbackSwitch() {
        let plain = DeviceLibraryFlow.parseAddress("\(id) http://127.0.0.1:8791")
        let allowed = DeviceLibraryFlow.parseAddress("\(id) http://127.0.0.1:8791", allowingLoopbackHTTP: true)
        let remote = DeviceLibraryFlow.parseAddress("\(id) http://home.example", allowingLoopbackHTTP: true)
        #expect(plain == nil)
        #expect(allowed?.home.absoluteString == "http://127.0.0.1:8791/v1/libraries/\(id)")
        #expect(remote == nil)
    }

    @Test func aHomeWithALoopbackTransportAcceptsAnHTTPHomeOnThisMachine() throws {
        let endpoint = try #require(URL(string: "http://127.0.0.1:8791/v1/libraries/\(id)"))
        let loopback = HomeConfiguration(endpoint: endpoint, transport: URLSessionHomeTransport(allowingLoopbackHTTP: true))
        let ordinary = HomeConfiguration(endpoint: endpoint, transport: URLSessionHomeTransport())
        #expect(loopback.isAllowed)
        #expect(!ordinary.isAllowed)
    }
}
