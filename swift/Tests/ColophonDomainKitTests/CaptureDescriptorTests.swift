import Foundation
import Testing
import ColophonListeningKit

/// addNote allows a capture's originalText to be null (a voice-only thought, or one imported from 0.1): reading that
/// note must not fail, or one such note would fail the whole notes load.
struct CaptureDescriptorTests {
    @Test func aNullOriginalTextDecodes() throws {
        let json = Data(#"{"requestID":"r","originalText":null,"surroundingText":"around"}"#.utf8)
        let capture = try JSONDecoder().decode(CaptureDescriptor.self, from: json)
        #expect(capture.originalText == nil)
        #expect(capture.surroundingText == "around")
    }

    @Test func aMissingOriginalTextDecodesAndTextRoundTrips() throws {
        let missing = try JSONDecoder().decode(CaptureDescriptor.self, from: Data(#"{"requestID":"r"}"#.utf8))
        #expect(missing.originalText == nil)
        let written = CaptureDescriptor(requestID: "r", originalText: "said")
        let back = try JSONDecoder().decode(CaptureDescriptor.self, from: try JSONEncoder().encode(written))
        #expect(back.originalText == "said")
    }
}
