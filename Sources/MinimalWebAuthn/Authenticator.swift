// Adapted from Jim Studt's Femtoblogger webauthn.swift.
import Foundation

struct AuthenticatorData {
    let counter: UInt32
    let backupEligible: Bool
    let backedUp: Bool
    let publicKey: CredentialPublicKey?

    static func registration(_ object: Span<UInt8>, id: Data, rpHash: Data) throws -> Self {
        guard case .map(let map) = try MinimalCBOR.decode(object),
              map[.text("fmt")] == .text("none"),
              map[.text("attStmt")] == .map([:]),
              case .bytes(let range) = map[.text("authData")] else {
            throw WebAuthnError.invalidAttestation
        }
        return try Self(object.extracting(range), rpHash: rpHash, registering: id)
    }

    init(_ data: Span<UInt8>, rpHash: Data, registering id: Data? = nil) throws {
        guard data.count >= 37 else { throw WebAuthnError.invalidAuthenticator }
        guard Self.matches(data.extracting(0..<32), rpHash.span) else { throw WebAuthnError.wrongRelyingParty }
        let flags = data[32]
        guard flags & 0x05 == 0x05 else { throw WebAuthnError.userNotVerified }
        backupEligible = flags & 0x08 != 0
        backedUp = flags & 0x10 != 0
        guard !backedUp || backupEligible, (flags & 0x40 != 0) == (id != nil) else {
            throw WebAuthnError.invalidAuthenticator
        }
        counter = UInt32(data[33]) << 24 | UInt32(data[34]) << 16 | UInt32(data[35]) << 8 | UInt32(data[36])
        var offset = 37
        if let id {
            // Skip the AAGUID. The following unsigned length is big endian.
            guard data.count >= 55 else { throw WebAuthnError.invalidAuthenticator }
            let length = Int(data[53]) << 8 | Int(data[54])
            offset = 55 + length
            guard offset <= data.count, Self.matches(data.extracting(55..<offset), id.span) else {
                throw WebAuthnError.wrongCredential
            }
        }
        // COSE and extensions share a cursor and a single decoding budget.
        let payload = data.extracting(offset..<data.count)
        var decoder = MinimalCBORDecoder()
        publicKey = try id == nil ? nil : CredentialPublicKey(cose: decoder.decodeValue(payload), in: payload)
        if flags & 0x80 != 0 {
            guard case .map(let extensions) = try decoder.decodeValue(payload),
                  extensions.keys.allSatisfy({ if case .text = $0 { true } else { false } })
            else { throw WebAuthnError.invalidAuthenticator }
        }
        guard decoder.cursor == payload.count else { throw WebAuthnError.invalidAuthenticator }
    }

    private static func matches(_ lhs: Span<UInt8>, _ rhs: Span<UInt8>) -> Bool {
        guard lhs.count == rhs.count else { return false }
        for index in 0..<lhs.count where lhs[index] != rhs[index] { return false }
        return true
    }
}
