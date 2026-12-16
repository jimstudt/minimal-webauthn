// Adapted from Jim Studt's Femtoblogger webauthn.swift.
import Crypto
import Foundation

/// The supported profile uses no attestation and ES256 with uncompressed P-256 keys.
struct AuthenticatorData {
    let counter: UInt32
    let backupEligible: Bool
    let backedUp: Bool
    let publicKey: Data?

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
        publicKey = try id == nil ? nil : Self.parseCOSEPublicKey(decoder.decodeValue(payload), in: payload)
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

    private static func parseCOSEPublicKey(_ value: MinimalCBORValue, in payload: Span<UInt8>) throws -> Data {
        guard case .map(let key) = value, key.count == 5,
              key[.unsigned(1)] == .unsigned(2), key[.unsigned(3)] == .int(-7),
              key[.int(-1)] == .unsigned(1),
              case .bytes(let x) = key[.int(-2)], x.count == 32,
              case .bytes(let y) = key[.int(-3)], y.count == 32
        else { throw WebAuthnError.invalidPublicKey }

        var representation = Data(capacity: 65)
        representation.append(4)
        payload.extracting(x).withUnsafeBufferPointer { representation.append(contentsOf: $0) }
        payload.extracting(y).withUnsafeBufferPointer { representation.append(contentsOf: $0) }
        guard (try? P256.Signing.PublicKey(x963Representation: representation)) != nil else {
            throw WebAuthnError.invalidPublicKey
        }
        return representation
    }

    static func verifyES256(publicKey: Data, authenticatorData: Data, clientDataJSON: Data, signature: Data) throws {
        // ES256 signs SHA256(authenticatorData || SHA256(clientDataJSON)).
        // Feed both parts into the hash without copying the authenticator buffer.
        var hash = SHA256()
        hash.update(data: authenticatorData)
        hash.update(data: Data(SHA256.hash(data: clientDataJSON)))
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let der = try? P256.Signing.ECDSASignature(derRepresentation: signature),
              key.isValidSignature(der, for: hash.finalize())
        else { throw WebAuthnError.invalidSignature }
    }
}
