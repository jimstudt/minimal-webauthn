import Foundation

// WebAuthn JSON structures adapted from Femtoblogger passkey.swift.
/// Options to encode as JSON for `navigator.credentials.create()`.
///
/// In the browser, convert the JSON using `PublicKeyCredential.parseCreationOptionsFromJSON()`.
public struct RegistrationOptions: Encodable, Sendable {
    /// The server's single-use 32-byte challenge encoded as unpadded base64url.
    public let challenge: String
    let rp: RelyingParty
    let user: PublicKeyCredentialUserEntity
    let pubKeyCredParams: [PublicKeyCredentialParameters]
    let timeout: Int
    let attestation: String
    let authenticatorSelection: AuthenticatorSelectionCriteria
    let excludeCredentials: [PublicKeyCredentialDescriptor]
}

struct RelyingParty: Encodable, Sendable {
    let name: String
    let id: String?
}

struct PublicKeyCredentialUserEntity: Encodable, Sendable {
    let id: String
    let name: String
    let displayName: String
}

struct PublicKeyCredentialParameters: Encodable, Sendable {
    let type: String
    let alg: Int
}

struct AuthenticatorSelectionCriteria: Encodable, Sendable {
    let residentKey: String
    let userVerification: String
}

struct PublicKeyCredentialDescriptor: Encodable, Sendable {
    let type: String
    let id: String
    let transports: [String]?
}

/// Options to encode as JSON for `navigator.credentials.get()`.
///
/// In the browser, convert the JSON using `PublicKeyCredential.parseRequestOptionsFromJSON()`.
public struct AuthenticationOptions: Encodable, Sendable {
    /// The server's single-use 32-byte challenge encoded as unpadded base64url.
    public let challenge: String
    let timeout: Int
    let rpId: String?
    let allowCredentials: [PublicKeyCredentialDescriptor]
    let userVerification: String
}

struct RegistrationResponse: Decodable, Sendable {
    let id: String
    let rawId: String
    let type: String
    let response: AuthenticatorAttestationResponse
}

struct AuthenticatorAttestationResponse: Decodable, Sendable {
    let clientDataJSON: String
    let attestationObject: String
}

/// A parsed browser assertion awaiting signature verification.
///
/// Use ``credentialID`` to find the stored credential, then pass this same
/// response to ``WebAuthn`` for verification. Parsing alone never authorizes access.
public struct AuthenticationResponse: Sendable {
    /// The unverified binary credential ID supplied by the browser for lookup.
    public let credentialID: Data
    let clientDataJSON: Data
    let authenticatorData: Data
    let signature: Data
    let userHandle: String?

    /// Decodes the browser's assertion without consuming the pending challenge.
    ///
    /// - Parameter json: JSON returned by the browser's `PublicKeyCredential.toJSON()`,
    ///   at most 128 KiB.
    /// - Throws: ``WebAuthnError/invalidRequest`` if the response cannot be parsed.
    public init(json: Data) throws {
        guard json.count <= 131072,
              let input = try? JSONDecoder().decode(AssertionJSON.self, from: json),
              input.type == "public-key", input.id == input.rawId,
              let id = Data(base64URLEncoded: input.rawId), (1...1023).contains(id.count),
              let client = Data(base64URLEncoded: input.response.clientDataJSON),
              let data = Data(base64URLEncoded: input.response.authenticatorData),
              let signature = Data(base64URLEncoded: input.response.signature),
              (8...72).contains(signature.count) || CredentialPublicKey.rsaByteCounts.contains(signature.count)
        else { throw WebAuthnError.invalidRequest }
        self.credentialID = id
        self.clientDataJSON = client
        self.authenticatorData = data
        self.signature = signature
        self.userHandle = input.response.userHandle
    }
}

private struct AssertionJSON: Decodable {
    let id: String
    let rawId: String
    let type: String
    let response: AuthenticatorAssertionResponse
}

private struct AuthenticatorAssertionResponse: Decodable {
    let authenticatorData: String
    let clientDataJSON: String
    let signature: String
    let userHandle: String?
}

struct CollectedClientData: Decodable, Sendable {
    let type: String
    let challenge: String
    let origin: String
    let crossOrigin: Bool?
    let topOrigin: String?
}
