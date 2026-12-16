import Foundation

// WebAuthn JSON structures adapted from Femtoblogger passkey.swift.
public struct RegistrationOptions: Encodable, Sendable {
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

public struct AuthenticationOptions: Encodable, Sendable {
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

/// Parsed, unverified browser assertion. Only the lookup hint is public.
/// Keep this value through the storage lookup and pass it to finishAuthentication.
public struct AuthenticationResponse: Sendable {
    public let credentialID: Data
    let clientDataJSON: Data
    let authenticatorData: Data
    let signature: Data
    let userHandle: String?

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
