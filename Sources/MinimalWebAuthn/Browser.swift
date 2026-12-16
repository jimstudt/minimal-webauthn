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

struct AuthenticationResponse: Decodable, Sendable {
    let id: String
    let rawId: String
    let type: String
    let response: AuthenticatorAssertionResponse
}

struct AuthenticatorAssertionResponse: Decodable, Sendable {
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
