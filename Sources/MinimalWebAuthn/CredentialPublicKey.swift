import Crypto
import Foundation
import _CryptoExtras

/// A public key paired with the signature algorithm selected at registration.
///
/// Persist both fields as part of the ``Credential``. Verification always uses
/// the stored algorithm.
public struct CredentialPublicKey: Codable, Equatable, Sendable {
    /// COSE algorithm identifiers in registration preference order.
    public enum Algorithm: Int, Codable, CaseIterable, Sendable {
        /// ECDSA over P-256 with SHA-256, the preferred algorithm (COSE −7).
        case es256 = -7
        /// EdDSA using Ed25519 over the full signed message (COSE −8).
        case ed25519 = -8
        /// RSA PKCS#1 v1.5 with SHA-256 and a 2048–8192-bit modulus (COSE −257).
        case rs256 = -257
    }

    /// The COSE signature algorithm for this key.
    public let algorithm: Algorithm
    /// Uncompressed X9.63 for ES256, raw bytes for Ed25519, DER for RS256.
    public let representation: Data

    static let rsaByteCounts = 256...1024

    init(cose: MinimalCBORValue, in payload: Span<UInt8>) throws {
        guard case .map(let key) = cose,
              case .int(let identifier) = key[.unsigned(3)],
              let algorithm = Algorithm(rawValue: identifier)
        else { throw WebAuthnError.invalidPublicKey }

        // Each algorithm has a distinct key type and exact set of public parameters.
        switch algorithm {
        case .es256:
            guard key.count == 5, key[.unsigned(1)] == .unsigned(2),
                  key[.int(-1)] == .unsigned(1),
                  case .bytes(let x) = key[.int(-2)], x.count == 32,
                  case .bytes(let y) = key[.int(-3)], y.count == 32
            else { throw WebAuthnError.invalidPublicKey }

            var point = Data(capacity: 65)
            point.append(4)
            payload.extracting(x).withUnsafeBufferPointer { point.append(contentsOf: $0) }
            payload.extracting(y).withUnsafeBufferPointer { point.append(contentsOf: $0) }
            guard (try? P256.Signing.PublicKey(x963Representation: point)) != nil else {
                throw WebAuthnError.invalidPublicKey
            }
            self.init(algorithm: algorithm, representation: point)
        case .ed25519:
            guard key.count == 4, key[.unsigned(1)] == .unsigned(1),
                  key[.int(-1)] == .unsigned(6),
                  case .bytes(let x) = key[.int(-2)], x.count == 32
            else { throw WebAuthnError.invalidPublicKey }
            let raw = payload.extracting(x).withUnsafeBufferPointer { Data($0) }
            guard (try? Curve25519.Signing.PublicKey(rawRepresentation: raw)) != nil else {
                throw WebAuthnError.invalidPublicKey
            }
            self.init(algorithm: algorithm, representation: raw)
        case .rs256:
            guard key.count == 4, key[.unsigned(1)] == .unsigned(3),
                  case .bytes(let n) = key[.int(-1)], Self.rsaByteCounts.contains(n.count),
                  case .bytes(let e) = key[.int(-2)], (1...4).contains(e.count),
                  payload[n.lowerBound] != 0, payload[n.upperBound - 1] & 1 == 1,
                  n.count > Self.rsaByteCounts.lowerBound || payload[n.lowerBound] >= 0x80,
                  payload[e.lowerBound] != 0, payload[e.upperBound - 1] & 1 == 1,
                  e.count > 1 || payload[e.lowerBound] >= 3
            else { throw WebAuthnError.invalidPublicKey }
            let modulus = payload.extracting(n).withUnsafeBufferPointer { Data($0) }
            let exponent = payload.extracting(e).withUnsafeBufferPointer { Data($0) }
            guard let rsa = try? _RSA.Signing.PublicKey(n: modulus, e: exponent) else {
                throw WebAuthnError.invalidPublicKey
            }
            self.init(algorithm: algorithm, representation: rsa.derRepresentation)
        }
    }

    private init(algorithm: Algorithm, representation: Data) {
        self.algorithm = algorithm
        self.representation = representation
    }

    func verify(_ response: AuthenticationResponse) throws {
        let signature = response.signature
        let clientHash = Data(SHA256.hash(data: response.clientDataJSON))
        switch algorithm {
        case .es256:
            guard signature.count <= 72,
                  let key = try? P256.Signing.PublicKey(x963Representation: representation),
                  let der = try? P256.Signing.ECDSASignature(derRepresentation: signature),
                  key.isValidSignature(der, for: Self.digest(response.authenticatorData, clientHash))
            else { throw WebAuthnError.invalidSignature }
        case .ed25519:
            // WebAuthn uses pure Ed25519 over the complete message, not Ed25519ph.
            guard signature.count == 64,
                  let key = try? Curve25519.Signing.PublicKey(rawRepresentation: representation),
                  key.isValidSignature(signature, for: response.authenticatorData + clientHash)
            else { throw WebAuthnError.invalidSignature }
        case .rs256:
            // RS256 requires PKCS#1 v1.5 signature padding. Swift Crypto defaults to PSS.
            guard Self.rsaByteCounts.contains(signature.count),
                  let key = try? _RSA.Signing.PublicKey(derRepresentation: representation),
                  signature.count == (key.keySizeInBits + 7) / 8,
                  key.isValidSignature(.init(rawRepresentation: signature),
                                       for: Self.digest(response.authenticatorData, clientHash),
                                       padding: .insecurePKCS1v1_5)
            else { throw WebAuthnError.invalidSignature }
        }
    }

    private static func digest(_ data: Data, _ clientHash: Data) -> SHA256.Digest {
        var hash = SHA256()
        hash.update(data: data)
        hash.update(data: clientHash)
        return hash.finalize()
    }
}
