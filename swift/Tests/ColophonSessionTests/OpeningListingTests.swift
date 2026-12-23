import Foundation
import Testing
import ColophonSavedKit
@testable import ColophonSession

@MainActor struct OpeningListingTests {
    /// Opening uses the listing the launch just made instead of walking the folder again. A record written after that
    /// listing still arrives: the folder is looked at once more behind the first rows.
    @Test func aRecordWrittenAfterTheLaunchListingStillArrives() async throws {
        let device = Device()
        await device.session.create()
        _ = try await device.session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/1")), title: "Before"),
                                             observed: device.session.observedRevision)
        let listing = try device.medium.listing()
        await device.session.refresh()
        _ = try await device.session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/2")), title: "After"),
                                             observed: device.session.observedRevision)
        await device.session.lock()

        let opened = device.relaunch()
        opened.openingListing = listing
        await opened.restore()
        #expect(opened.hasItems)
        #expect(opened.openingListing == nil)
        let clock = ContinuousClock(), deadline = clock.now + .seconds(10)
        // A read the recheck lands in answers `staleRevision`: read again.
        while (try? await opened.view(namespace: "reading.saved"))?.range(of: Data("After".utf8)) == nil, clock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        let view = try await opened.view(namespace: "reading.saved")
        #expect(view.range(of: Data("Before".utf8)) != nil)
        #expect(view.range(of: Data("After".utf8)) != nil)
        await opened.lock()
    }
}
