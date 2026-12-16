import Foundation
import Testing
@testable import MinimalWebAuthn

private let malformed: [[UInt8]] = [
    [UInt8](), [0x01, 0x02], [0x1a, 1], [0x61, 0xff], [0x82, 0x01],
    [0xa2, 0x01, 0x02, 0x01, 0x03], [0xa1, 0x80, 0x01], [0x9f, 0xff],
    [0x5b, 0x7f] + Array(repeating: 0xff, count: 7),
    [0x9b, 0x7f] + Array(repeating: 0xff, count: 7),
    [0xbb, 0x7f] + Array(repeating: 0xff, count: 7),
    [0x3b] + Array(repeating: 0xff, count: 8),
    Array(repeating: 0x81, count: 64) + [0],
    [0x99, 0x02, 0x00] + Array(repeating: 0, count: 512),
]

@Test(arguments: malformed)
func malformedCBOR(_ bytes: [UInt8]) {
    #expect(throws: MinimalCBORError.self) { try MinimalCBOR.decode(Data(bytes).span) }
}

@Test func truncation() throws {
    let valid = Data([0xa1, 0x61, 0x61, 0x82, 0x18, 0x80, 0x42, 0x01, 0x02])
    for length in 0..<valid.count {
        #expect(throws: MinimalCBORError.self) { try MinimalCBOR.decode(valid.prefix(length).span) }
    }
    #expect(try MinimalCBOR.decode(valid.span) == .map([.text("a"): .array([.unsigned(128), .bytes(7..<9)])]))
}

@Test func canonicalBase64URL() {
    #expect(Data(base64URLEncoded: "_w") == Data([255]))
    for invalid in ["/w", "_w==", "_x", "a", "abc\n", String(repeating: "A", count: 87383)] {
        #expect(Data(base64URLEncoded: invalid) == nil)
    }
}

@Test func nonzeroSliceBounds() throws {
    let payload = Data(repeating: 0xab, count: 256)
    let encoded = Data([0x59, 0x01, 0x00]) + payload
    let storage = Data(repeating: 0xff, count: 64) + encoded + Data([0xff])
    let slice = storage.dropFirst(64).dropLast()
    #expect(slice.startIndex != 0)
    guard case .bytes(let range) = try MinimalCBOR.decode(slice.span) else {
        Issue.record("Expected a CBOR byte string")
        return
    }
    #expect(range == 3..<259)
    #expect(slice.dropFirst(range.lowerBound).prefix(range.count) == payload)
    // The missing last byte is still present in the backing allocation.
    #expect(throws: MinimalCBORError.truncated) { try MinimalCBOR.decode(slice.dropLast().span) }
    #expect(throws: MinimalCBORError.trailingData) { try MinimalCBOR.decode(storage.dropFirst(64).span) }
}
