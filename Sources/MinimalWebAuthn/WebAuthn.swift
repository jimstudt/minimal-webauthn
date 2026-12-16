import Crypto
import Foundation

/// A configuration, challenge or verification failure.
///
/// Return a generic failure to the browser. If a finish call fails, start
/// again with fresh options. A failed verification can consume the challenge.
public enum WebAuthnError: Error, Equatable, Sendable {
    /// The origin, site name or challenge capacity is invalid.
    case invalidConfiguration
    /// The request is malformed, exceeds a limit or has inconsistent arguments.
    case invalidRequest
    /// All pending challenge slots are occupied. Retry after a challenge expires or completes.
    case capacityReached
    /// The challenge is unknown, expired, consumed or bound to a different session or operation.
    case invalidChallenge
    /// The browser's client data is malformed or fails the operation or origin checks.
    case invalidClientData
    /// The authenticator's relying party hash differs from the configured hostname's hash.
    case wrongRelyingParty
    /// The credential, account handle or allowed credential list does not match the request.
    case wrongCredential
    /// The authenticator did not confirm both user presence and user verification.
    case userNotVerified
    /// The registration response lacks the expected `none` attestation structure.
    case invalidAttestation
    /// Authenticator data is incomplete or contains inconsistent flags or fields.
    case invalidAuthenticator
    /// The credential's public key is unsupported or malformed.
    case invalidPublicKey
    /// The assertion signature is invalid for the stored key and signed message.
    case invalidSignature
    /// The signature counter failed to advance when at least one count was nonzero.
    case counterRegression
}

/// A passkey record to persist with a user account.
///
/// Store the entire record after registration. Enforce uniqueness of the pair
/// (``rpID``, ``id``) across all accounts. After sign-in, replace the stored
/// record with the updated value returned by ``WebAuthn``.
public struct Credential: Codable, Equatable, Sendable {
    /// The relying party hostname that scoped this credential at registration.
    public let rpID: String
    /// The opaque binary credential identifier assigned by the authenticator.
    public let id: Data
    /// The stable, opaque account identifier supplied by your server at registration.
    public let userHandle: Data
    /// The public key and algorithm used to verify assertions.
    public let publicKey: CredentialPublicKey
    /// Whether the authenticator reported this credential as eligible for backup at registration.
    public let backupEligible: Bool
    /// Whether the authenticator reported a backup on the most recent successful operation.
    public private(set) var backedUp: Bool
    /// The last accepted signature counter. Authenticators without a counter can report zero.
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

/// Issues challenges and verifies passkey responses for one public origin.
///
/// Share this actor across requests. Each begin call creates a single-use
/// challenge that expires after five minutes. Send its finish request to
/// the same actor, bound to the same server-issued browser session.
///
/// See <doc:TrailLog> for registration and sign-in routes in Hummingbird.
///
/// ## Topics
///
/// ### Configuration
///
/// - ``init(origin:name:capacity:)``
/// - ``rpID``
/// - ``purgeExpired()``
///
/// ### Adding a passkey
///
/// - ``beginRegistration(session:userHandle:username:displayName:excluding:)``
/// - ``finishRegistration(session:response:)``
///
/// ### Signing in
///
/// - ``beginAuthentication(session:userHandle:allowing:)``
/// - ``finishAuthentication(session:response:credential:)-(_,AuthenticationResponse,_)``
/// - ``finishAuthentication(session:response:credential:)-(_,Data,_)``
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
    /// The exact hostname of the configured origin, without its scheme or port.
    public nonisolated let rpID: String
    private let rpHash: Data
    private let capacity: Int
    private let now: @Sendable () -> ContinuousClock.Instant
    private static let timeoutMS = 300_000

    /// Creates a relying party for a trusted, canonical origin.
    ///
    /// - Parameters:
    ///   - origin: The public HTTPS origin, for example `https://journal.example.org`.
    ///     Include nondefault ports and omit paths and trailing slashes.
    ///     HTTP is allowed only for localhost. Use configuration you control.
    ///   - name: The site name the authenticator displays to the user.
    ///   - capacity: The maximum number of pending registrations and sign-ins combined.
    /// - Throws: ``WebAuthnError/invalidConfiguration`` for invalid settings.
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

    /// Removes expired challenges from memory.
    ///
    /// Each begin call also performs this cleanup. Call this method during
    /// idle periods if you want to release expired entries sooner.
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

    /// Creates browser options for adding a discoverable passkey to an account.
    ///
    /// Require recent authentication and obtain all account details from the server.
    ///
    /// - Parameters:
    ///   - session: A nonempty, unpredictable identifier for the authenticated browser session.
    ///   - userHandle: The account's unique, permanent opaque identifier, 1–64 bytes.
    ///   - username: A nonempty name the user recognizes, such as their email address.
    ///   - displayName: The nonempty account name to display in the passkey picker.
    ///   - ids: Up to 128 existing credential IDs for this account to exclude.
    /// - Returns: Options to encode as JSON for `navigator.credentials.create()`.
    /// - Throws: ``WebAuthnError/invalidRequest`` for invalid input or
    ///   ``WebAuthnError/capacityReached`` when the pending challenge store is full.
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

    /// Verifies the browser's registration response and creates a credential record.
    ///
    /// Recheck the signed-in account and compare its handle with ``Credential/userHandle``.
    /// Insert the record under a unique constraint on the relying party and credential ID.
    ///
    /// - Parameters:
    ///   - session: The authenticated session ID used to begin registration.
    ///   - response: The browser credential's JSON representation, at most 128 KiB.
    /// - Returns: A credential ready for storage.
    /// - Throws: A decoding or verification error if the registration fails.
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

    /// Creates browser options for signing in with a passkey.
    ///
    /// Omit both account arguments to let the browser choose an account.
    /// For username-first sign-in, supply the account handle and its credential IDs together.
    ///
    /// - Parameters:
    ///   - session: A nonempty, unpredictable ID for the anonymous browser session.
    ///   - userHandle: The expected account's opaque handle, 1–64 bytes, if known.
    ///   - ids: Up to 128 allowed credential IDs. Supply a nonempty list with a handle.
    /// - Returns: Options to encode as JSON for `navigator.credentials.get()`.
    /// - Throws: ``WebAuthnError/invalidRequest`` for invalid input or
    ///   ``WebAuthnError/capacityReached`` when the pending challenge store is full.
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

    /// Parses and verifies an assertion when you already have the stored credential.
    ///
    /// If you need the credential ID for a database lookup, parse the body once
    /// using ``AuthenticationResponse/init(json:)`` and pass that value instead.
    ///
    /// - Parameters:
    ///   - session: The anonymous session ID used to begin sign-in.
    ///   - response: The browser assertion's JSON representation, at most 128 KiB.
    ///   - credential: The active credential loaded from trusted server storage.
    /// - Returns: The updated credential to persist before granting access.
    /// - Throws: A decoding or verification error if the sign-in fails.
    public func finishAuthentication(session: Data, response: Data, credential: Credential) throws -> Credential {
        try finishAuthentication(session: session, response: AuthenticationResponse(json: response), credential: credential)
    }

    /// Verifies a parsed assertion against the credential retrieved from storage.
    ///
    /// Use ``AuthenticationResponse/credentialID`` and ``rpID`` to look up the record.
    /// Check the account and credential are still active and unchanged when you
    /// save the result. Commit the update and issue a fresh session atomically.
    ///
    /// - Parameters:
    ///   - session: The anonymous session ID used to begin sign-in.
    ///   - response: The same parsed assertion used for the credential lookup.
    ///   - credential: The active credential loaded from trusted server storage.
    /// - Returns: The credential with its latest signature counter and backup state.
    /// - Throws: A decoding or verification error if the sign-in fails.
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
