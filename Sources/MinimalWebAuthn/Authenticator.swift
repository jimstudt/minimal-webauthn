// Adapted from Jim Studt's Femtoblogger webauthn.swift.
import Crypto
import Foundation

/// The supported profile uses no attestation and ES256 with uncompressed P-256 keys.
struct AuthenticatorData {
    let counter: UInt32
    let backupEligible: Bool
    let backedUp: Bool
    let publicKey: Data?

    static func registration(_ object: Data, id: Data, rpHash: Data) throws -> Self {
        guard case .map(let map) = try MinimalCBOR.decode(object),
              map[.text("fmt")] == .text("none"),
              map[.text("attStmt")] == .map([:]),
              case .bytes(let data) = map[.text("authData")] else {
            throw WebAuthnError.invalidAttestation
        }
        return try Self(data, rpHash: rpHash, registering: id)
    }

    init(_ data: Data, rpHash: Data, registering id: Data? = nil) throws {
        let bytes = Array(data)
        guard bytes.count >= 37 else { throw WebAuthnError.invalidAuthenticator }
        guard bytes.prefix(32).elementsEqual(rpHash) else { throw WebAuthnError.wrongRelyingParty }
        let flags = bytes[32]
        guard flags & 0x05 == 0x05 else { throw WebAuthnError.userNotVerified }
        backupEligible = flags & 0x08 != 0
        backedUp = flags & 0x10 != 0
        guard !backedUp || backupEligible, (flags & 0x40 != 0) == (id != nil) else {
            throw WebAuthnError.invalidAuthenticator
        }
        counter = bytes[33..<37].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        var decoder = MinimalCBORDecoder(bytes: bytes, offset: 37)
        if let id {
            // Skip the AAGUID. The following unsigned length is big endian.
            guard bytes.count >= 55 else { throw WebAuthnError.invalidAuthenticator }
            let length = Int(bytes[53]) << 8 | Int(bytes[54])
            guard length == id.count, bytes.count >= 55 + length,
                  bytes[55..<(55 + length)].elementsEqual(id) else { throw WebAuthnError.wrongCredential }
            decoder.offset = 55 + length
            publicKey = try Self.parseCOSEPublicKey(decoder.decodeValue())
        } else {
            publicKey = nil
        }
        if flags & 0x80 != 0 {
            guard case .map(let extensions) = try decoder.decodeValue(),
                  extensions.keys.allSatisfy({ if case .text = $0 { true } else { false } })
            else { throw WebAuthnError.invalidAuthenticator }
        }
        guard decoder.isAtEnd else { throw WebAuthnError.invalidAuthenticator }
    }

    private static func parseCOSEPublicKey(_ value: MinimalCBORValue) throws -> Data {
        guard case .map(let key) = value, key.count == 5,
              key[.unsigned(1)] == .unsigned(2), key[.unsigned(3)] == .int(-7),
              key[.int(-1)] == .unsigned(1),
              case .bytes(let x) = key[.int(-2)], x.count == 32,
              case .bytes(let y) = key[.int(-3)], y.count == 32,
              let point = try? P256.Signing.PublicKey(x963Representation: Data([4]) + x + y)
        else { throw WebAuthnError.invalidPublicKey }
        return point.x963Representation
    }

    static func verifyES256(publicKey: Data, authenticatorData: Data, clientDataJSON: Data, signature: Data) throws {
        var signedData = authenticatorData
        signedData.append(contentsOf: SHA256.hash(data: clientDataJSON))
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let der = try? P256.Signing.ECDSASignature(derRepresentation: signature),
              key.isValidSignature(der, for: signedData)
        else { throw WebAuthnError.invalidSignature }
    }
}
