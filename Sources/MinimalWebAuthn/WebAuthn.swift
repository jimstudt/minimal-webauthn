import Crypto
import Foundation

public enum WebAuthnError: Error, Equatable, Sendable {
    case invalidConfiguration, invalidRequest, capacityReached, invalidChallenge
    case invalidClientData, wrongRelyingParty, wrongCredential, userNotVerified
    case invalidAttestation, invalidAuthenticator, invalidPublicKey, invalidSignature, counterRegression
}

/// Store this on the server. The authenticator retains the private key.
public struct Credential: Codable, Equatable, Sendable {
    public let rpID: String
    public let id: Data
    public let userHandle: Data
    public let publicKey: CredentialPublicKey

    /// X9.63 is specific to P-256.
    public var publicKeyX963: Data? {
        publicKey.algorithm == .es256 ? publicKey.representation : nil
    }

    public let backupEligible: Bool
    public private(set) var backedUp: Bool
    public private(set) var signCount: UInt32

    fileprivate mutating func update(_ auth: AuthenticatorData) throws {
        guard backupEligible == auth.backupEligible else { throw WebAuthnError.invalidAuthenticator }
        guard (signCount == 0 && auth.counter == 0) || auth.counter > signCount else {
            throw WebAuthnError.counterRegression
        }
        signCount = auth.counter
        backedUp = auth.backedUp
    }
}

extension Credential {
    private enum LegacyKey: CodingKey { case publicKeyX963 }

    public init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        rpID = try fields.decode(String.self, forKey: .rpID)
        id = try fields.decode(Data.self, forKey: .id)
        userHandle = try fields.decode(Data.self, forKey: .userHandle)
        backupEligible = try fields.decode(Bool.self, forKey: .backupEligible)
        backedUp = try fields.decode(Bool.self, forKey: .backedUp)
        signCount = try fields.decode(UInt32.self, forKey: .signCount)
        if fields.contains(.publicKey) {
            publicKey = try fields.decode(CredentialPublicKey.self, forKey: .publicKey)
        } else {
            let legacy = try decoder.container(keyedBy: LegacyKey.self)
            publicKey = try CredentialPublicKey(es256: legacy.decode(Data.self, forKey: .publicKeyX963))
        }
    }
}

/// Use one instance per configured origin. Bind both calls to a server-controlled
/// session identifier, including an anonymous session for passwordless login.
public actor WebAuthn {
    private enum Purpose {
        case register(Data, Set<Data>)
        case login(Data?, Set<Data>)
    }

    private struct Pending {
        let binding: SHA256.Digest
        let purpose: Purpose
        let expiry: ContinuousClock.Instant
    }

    private var pending: [String: Pending] = [:]
    private let origin: String
    private let rp: RelyingParty
    public nonisolated let rpID: String
    private let rpHash: Data
    private let capacity: Int
    private let now: @Sendable () -> ContinuousClock.Instant
    private static let timeoutMS = 300_000

    /// The RP ID is the exact hostname. Supply a canonical HTTPS origin without a
    /// path or trailing slash. Plain HTTP is accepted only for localhost.
    public init(origin: String, name: String, capacity: Int = 1024) throws {
        try self.init(origin: origin, name: name, capacity: capacity, now: { .now })
    }

    init(origin: String, name: String, capacity: Int, now: @escaping @Sendable () -> ContinuousClock.Instant) throws {
        guard capacity > 0, !name.isEmpty,
              let url = URLComponents(string: origin), let host = url.host,
              !host.isEmpty, host == host.lowercased(),
              host.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 46 }),
              let scheme = url.scheme, scheme == "https" || (scheme == "http" && host == "localhost"),
              origin == "\(scheme)://\(host)" + (url.port.map { ":\($0)" } ?? ""),
              url.port != (scheme == "http" ? 80 : 443), (1...65535).contains(url.port ?? 443)
        else { throw WebAuthnError.invalidConfiguration }
        self.origin = origin
        self.rpID = host
        self.rpHash = Data(SHA256.hash(data: Data(host.utf8)))
        self.rp = RelyingParty(name: name, id: host)
        self.capacity = capacity
        self.now = now
    }

    /// Expired entries are also reclaimed on every new challenge.
    public func purgeExpired() {
        let instant = now()
        pending = pending.filter { $0.value.expiry > instant }
    }

    private func issue(_ purpose: Purpose, session: Data) throws -> String {
        guard !session.isEmpty else { throw WebAuthnError.invalidRequest }
        purgeExpired()
        guard pending.count < capacity else { throw WebAuthnError.capacityReached }
        let challenge = randomBase64URLByteString(count: 32)
        pending[challenge] = Pending(binding: SHA256.hash(data: session), purpose: purpose,
                                     expiry: now().advanced(by: .milliseconds(Self.timeoutMS)))
        return challenge
    }

    private func consume(_ json: Data, type: String, session: Data) throws -> Purpose {
        guard json.count <= 8192, let client = try? JSONDecoder().decode(CollectedClientData.self, from: json),
              client.type == type, client.origin == origin, client.crossOrigin != true, client.topOrigin == nil
        else { throw WebAuthnError.invalidClientData }
        guard let entry = pending.removeValue(forKey: client.challenge), entry.expiry > now(),
              entry.binding == SHA256.hash(data: session) else { throw WebAuthnError.invalidChallenge }
        return entry.purpose
    }

    private func descriptors(_ ids: [Data]) throws -> [PublicKeyCredentialDescriptor] {
        guard ids.count <= 128, ids.allSatisfy({ (1...1023).contains($0.count) }) else {
            throw WebAuthnError.invalidRequest
        }
        return ids.map { .init(type: "public-key", id: $0.base64URLEncodedString(), transports: nil) }
    }

    /// The handle must be opaque and stable. Obtain it from the authenticated account.
    public func beginRegistration(session: Data, userHandle: Data, username: String, displayName: String,
                                  excluding ids: [Data] = []) throws -> RegistrationOptions {
        guard (1...64).contains(userHandle.count), !username.isEmpty, !displayName.isEmpty else {
            throw WebAuthnError.invalidRequest
        }
        let excluded = try descriptors(ids)
        let challenge = try issue(.register(userHandle, Set(ids)), session: session)
        return RegistrationOptions(
            challenge: challenge, rp: rp,
            user: .init(id: userHandle.base64URLEncodedString(), name: username, displayName: displayName),
            pubKeyCredParams: CredentialPublicKey.Algorithm.allCases.map {
                .init(type: "public-key", alg: $0.rawValue)
            },
            timeout: Self.timeoutMS, attestation: "none",
            authenticatorSelection: .init(residentKey: "required", userVerification: "required"),
            excludeCredentials: excluded)
    }

    /// Insert the result with a unique constraint on (RP ID, credential ID) across all accounts.
    public func finishRegistration(session: Data, response: Data) throws -> Credential {
        guard response.count <= 131072,
              let input = try? JSONDecoder().decode(RegistrationResponse.self, from: response),
              input.type == "public-key", input.id == input.rawId,
              let id = Data(base64URLEncoded: input.rawId), (1...1023).contains(id.count),
              let client = Data(base64URLEncoded: input.response.clientDataJSON),
              let object = Data(base64URLEncoded: input.response.attestationObject)
        else { throw WebAuthnError.invalidRequest }
        guard case .register(let handle, let excluded) = try consume(client, type: "webauthn.create", session: session)
        else { throw WebAuthnError.invalidChallenge }
        guard !excluded.contains(id) else { throw WebAuthnError.wrongCredential }
        let auth = try AuthenticatorData.registration(object.span, id: id, rpHash: rpHash)
        guard let key = auth.publicKey else { throw WebAuthnError.invalidPublicKey }
        return Credential(rpID: rpID, id: id, userHandle: handle, publicKey: key,
                          backupEligible: auth.backupEligible, backedUp: auth.backedUp, signCount: auth.counter)
    }

    /// Omit both account parameters for discoverable login. For username-first
    /// login supply both the account handle and its allowed credential IDs.
    public func beginAuthentication(session: Data, userHandle: Data? = nil,
                                    allowing ids: [Data] = []) throws -> AuthenticationOptions {
        guard (userHandle == nil) == ids.isEmpty, userHandle.map({ (1...64).contains($0.count) }) ?? true else {
            throw WebAuthnError.invalidRequest
        }
        let allowed = try descriptors(ids)
        let challenge = try issue(.login(userHandle, Set(ids)), session: session)
        return AuthenticationOptions(challenge: challenge, timeout: Self.timeoutMS, rpId: rpID,
                                     allowCredentials: allowed, userVerification: "required")
    }

    /// Prefer parsing once with AuthenticationResponse(json:) when looking up the record.
    @available(*, deprecated, message: "Use AuthenticationResponse(json:).credentialID and pass the parsed response to finishAuthentication.")
    public static func credentialID(in response: Data) throws -> Data {
        try AuthenticationResponse(json: response).credentialID
    }

    /// Convenience for callers that already have the trusted credential.
    public func finishAuthentication(session: Data, response: Data, credential: Credential) throws -> Credential {
        try finishAuthentication(session: session, response: AuthenticationResponse(json: response), credential: credential)
    }

    /// Pass a trusted stored record. Atomically persist the returned record
    /// against the same version before creating the user's session.
    public func finishAuthentication(session: Data, response: AuthenticationResponse, credential: Credential) throws -> Credential {
        guard case .login(let handle, let allowed) = try consume(response.clientDataJSON, type: "webauthn.get", session: session)
        else { throw WebAuthnError.invalidChallenge }
        guard credential.rpID == rpID, credential.id == response.credentialID,
              handle == nil || (handle == credential.userHandle && allowed.contains(response.credentialID)),
              response.userHandle == nil ? handle != nil : response.userHandle == credential.userHandle.base64URLEncodedString()
        else { throw WebAuthnError.wrongCredential }
        let auth = try AuthenticatorData(response.authenticatorData.span, rpHash: rpHash)
        try credential.publicKey.verify(response)
        var updated = credential
        try updated.update(auth)
        return updated
    }
}
