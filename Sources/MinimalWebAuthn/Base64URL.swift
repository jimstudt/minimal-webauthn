import Foundation

func randomBase64URLByteString(count: Int) -> String {
    var generator = SystemRandomNumberGenerator()
    let bytes = (0..<count).map { _ in UInt8.random(in: UInt8.min...UInt8.max, using: &generator) }
    return Data(bytes).base64URLEncodedString()
}

extension Data {
    init?(base64URLEncoded string: String) {
        guard string.utf8.count <= 87382 else { return nil }
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        let padding = (4 - base64.count % 4) % 4
        base64 += String(repeating: "=", count: padding)

        self.init(base64Encoded: base64)
        guard base64URLEncodedString() == string else { return nil }
    }

    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
