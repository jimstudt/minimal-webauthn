import Crypto
import _CryptoExtras
import Foundation
import Testing
@testable import MinimalWebAuthn

private let session = Data(repeating: 42, count: 32)
private let handle = Data(repeating: 19, count: 32)
private let origin = "https://mail.example.org:8443"
private let host = "mail.example.org"
private let id = Data([0xff, 0xef, 0x40, 0x00])

private extension Data {
    var urlString: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

private func json(_ object: [String: Any]) throws -> Data {
    try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
}

private func header(_ rp: String, flags: UInt8, counter: UInt32) -> Data {
    var bytes = Data(SHA256.hash(data: Data(rp.utf8)))
    bytes.append(flags)
    withUnsafeBytes(of: counter.bigEndian) { bytes.append(contentsOf: $0) }
    return bytes
}

private func cborBytes(_ data: Data) -> Data {
    let n = data.count
    if n < 24 { return Data([0x40 + UInt8(n)]) + data }
    if n < 256 { return Data([0x58, UInt8(n)]) + data }
    return Data([0x59, UInt8(n >> 8), UInt8(truncatingIfNeeded: n)]) + data
}

private func edKey(_ raw: Data, curve: UInt8 = 6, type: UInt8 = 1) -> Data {
    Data([0xa4, 1, type, 3, 0x27, 0x20, curve, 0x21]) + cborBytes(raw)
}

private func rsaKey(_ n: Data, exponent: Data = Data([1, 0, 1])) -> Data {
    var key = Data([0xa4, 1, 3, 3, 0x39, 1, 0, 0x20])
    key += cborBytes(n)
    key.append(0x21)
    key += cborBytes(exponent)
    return key
}

private struct Device {
    let key = P256.Signing.PrivateKey()

    func registration(_ challenge: String, rp: String = host, flags: UInt8 = 0x4d,
                      alg: UInt8 = 0x26, rawID: Data = id, badPoint: Bool = false,
                      fmt: String = "none", extra: [UInt8] = [], cose: Data? = nil) throws -> Data {
        let client = try json(["type":"webauthn.create", "challenge":challenge, "origin":origin])
        var data = header(rp, flags: flags, counter: 0)
        data += Data(repeating: 0, count: 16)
        data += Data([0, UInt8(id.count)]) + id
        if let cose {
            data += cose
        } else {
            let point = badPoint ? Data(repeating: 0, count: 64) : key.publicKey.rawRepresentation
            data += Data([0xa5, 1, 2, 3, alg, 0x20, 1, 0x21, 0x58, 32])
            data += point.prefix(32)
            data += Data([0x22, 0x58, 32])
            data += point.suffix(32)
        }
        data += Data(extra)
        var object = Data([0xa3, 0x63]) + Data("fmt".utf8) + Data([0x64]) + Data(fmt.utf8)
        object += Data([0x67]) + Data("attStmt".utf8) + Data([0xa0, 0x68]) + Data("authData".utf8)
        object += cborBytes(data)
        return try json(["type":"public-key", "id":rawID.urlString, "rawId":rawID.urlString,
                         "response":["clientDataJSON":client.urlString, "attestationObject":object.urlString]])
    }

    func assertion(_ challenge: String, rp: String = host, flags: UInt8 = 0x1d,
                   counter: UInt32 = 1, user: Data? = handle, site: String = origin,
                   crossOrigin: Bool = false, type: String = "webauthn.get", extra: [UInt8] = [],
                   sign: ((Data) throws -> Data)? = nil) throws -> Data {
        let client = try json(["type":type, "challenge":challenge, "origin":site, "crossOrigin":crossOrigin])
        let data = header(rp, flags: flags, counter: counter) + Data(extra)
        let signed = data + Data(SHA256.hash(data: client))
        let signature = try sign?(signed) ?? key.signature(for: signed).derRepresentation
        var response = ["authenticatorData":data.urlString, "clientDataJSON":client.urlString, "signature":signature.urlString]
        response["userHandle"] = user?.urlString
        return try json(["type":"public-key", "id":id.urlString, "rawId":id.urlString, "response":response])
    }
}

private extension WebAuthn {
    func start(excluding: [Data] = []) throws -> RegistrationOptions {
        try beginRegistration(session: session, userHandle: handle, username: "alice@example.org",
                              displayName: "Alice", excluding: excluding)
    }

    func enroll(_ device: Device, cose: Data? = nil) throws -> Credential {
        let options = try start()
        return try finishRegistration(session: session, response: device.registration(options.challenge, cose: cose))
    }
}

@Test func registrationAndDiscoverableLogin() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let options = try await web.start()
    let encoded = try JSONEncoder().encode(options)
    let fields = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
    let algorithms = try #require(fields["pubKeyCredParams"] as? [[String: Any]])
    #expect(algorithms.compactMap { $0["alg"] as? Int } == [-7, -8, -257])
    #expect((fields["rp"] as? [String: String])?["id"] == host)
    #expect((fields["user"] as? [String: String])?["id"] == handle.urlString)
    #expect((fields["authenticatorSelection"] as? [String: String]) ==
            ["residentKey":"required", "userVerification":"required"])
    #expect(options.challenge.count == 43)
    let registration = try device.registration(options.challenge)
    let record = try await web.finishRegistration(session: session, response: registration)
    #expect(record.publicKeyX963 == device.key.publicKey.x963Representation)
    #expect(record.id == id && record.userHandle == handle)
    #expect(record.backupEligible && !record.backedUp)
    await #expect(throws: WebAuthnError.invalidChallenge) {
        try await web.finishRegistration(session: session, response: registration)
    }
    let restored = try JSONDecoder().decode(Credential.self, from: JSONEncoder().encode(record))
    #expect(restored == record)
    let login = try await web.beginAuthentication(session: session)
    let request = try JSONSerialization.jsonObject(with: JSONEncoder().encode(login)) as? [String: Any]
    #expect(request?["userVerification"] as? String == "required")
    #expect(request?["rpId"] as? String == host)
    let response = try AuthenticationResponse(json: device.assertion(login.challenge, counter: 0x01020304))
    #expect(response.credentialID == id)
    let updated = try await web.finishAuthentication(session: session, response: response, credential: restored)
    #expect(updated.backedUp && updated.signCount == 0x01020304)
    await #expect(throws: WebAuthnError.invalidChallenge) {
        try await web.finishAuthentication(session: session, response: response, credential: restored)
    }
    for count: UInt32 in [0, 1, updated.signCount] {
        let next = try await web.beginAuthentication(session: session)
        let stale = try device.assertion(next.challenge, counter: count)
        await #expect(throws: WebAuthnError.counterRegression) {
            try await web.finishAuthentication(session: session, response: stale, credential: updated)
        }
    }
}

@Test func invalidRegistrations() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    func reject(_ error: WebAuthnError, _ make: (String) throws -> Data) async throws {
        let options = try await web.start()
        let response = try make(options.challenge)
        await #expect(throws: error) { try await web.finishRegistration(session: session, response: response) }
    }
    try await reject(.wrongRelyingParty) { try device.registration($0, rp: "example.org") }
    try await reject(.userNotVerified) { try device.registration($0, flags: 0x41) }
    try await reject(.userNotVerified) { try device.registration($0, flags: 0x44) }
    try await reject(.invalidAuthenticator) { try device.registration($0, flags: 0x55) }
    try await reject(.invalidAuthenticator) { try device.registration($0, flags: 0x05) }
    try await reject(.invalidAuthenticator) { try device.registration($0, extra: [0]) }
    try await reject(.wrongCredential) { try device.registration($0, rawID: Data([0])) }
    try await reject(.invalidPublicKey) { try device.registration($0, alg: 0x27) }
    try await reject(.invalidPublicKey) { try device.registration($0, badPoint: true) }
    try await reject(.invalidAttestation) { try device.registration($0, fmt: "junk") }
    let again = try await web.start(excluding: [id])
    let response = try device.registration(again.challenge)
    await #expect(throws: WebAuthnError.wrongCredential) {
        try await web.finishRegistration(session: session, response: response)
    }
}

@Test func invalidAssertions() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let record = try await web.enroll(device)
    func reject(_ error: WebAuthnError, _ make: (String) throws -> Data) async throws {
        let options = try await web.beginAuthentication(session: session)
        let response = try make(options.challenge)
        await #expect(throws: error) {
            try await web.finishAuthentication(session: session, response: response, credential: record)
        }
    }
    try await reject(.invalidSignature) { try Device().assertion($0) }
    try await reject(.invalidClientData) { try device.assertion($0, site: "https://mail.example.org") }
    try await reject(.invalidClientData) { try device.assertion($0, crossOrigin: true) }
    try await reject(.invalidClientData) { try device.assertion($0, type: "webauthn.create") }
    try await reject(.wrongRelyingParty) { try device.assertion($0, rp: "example.org") }
    try await reject(.userNotVerified) { try device.assertion($0, flags: 9) }
    try await reject(.userNotVerified) { try device.assertion($0, flags: 12) }
    try await reject(.invalidAuthenticator) { try device.assertion($0, flags: 5) }
    try await reject(.invalidAuthenticator) { try device.assertion($0, flags: 0x4d) }
    try await reject(.invalidAuthenticator) { try device.assertion($0, extra: [0]) }
    try await reject(.wrongCredential) { try device.assertion($0, user: nil) }
    try await reject(.wrongCredential) { try device.assertion($0, user: Data([1])) }
}

@Test func usernameFirstAndExtensions() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let reg = try await web.start()
    let ext: [UInt8] = [0xa1, 0x61, 0x78, 0xf5]
    let record = try await web.finishRegistration(session: session, response: device.registration(reg.challenge, flags: 0xcd, extra: ext))
    for (user, allowed) in [(handle, id), (Data([2]), id), (handle, Data([3]))] {
        let login = try await web.beginAuthentication(session: session, userHandle: user, allowing: [allowed])
        let response = try device.assertion(login.challenge, flags: 0x8d, counter: 0, user: nil, extra: ext)
        if user == handle && allowed == id {
            #expect(try await web.finishAuthentication(session: session, response: response, credential: record) == record)
        } else {
            await #expect(throws: WebAuthnError.wrongCredential) {
                try await web.finishAuthentication(session: session, response: response, credential: record)
            }
        }
    }
}

private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var instant = ContinuousClock.now
    var now: ContinuousClock.Instant { lock.withLock { instant } }
    func advance() { lock.withLock { instant = instant.advanced(by: .seconds(300)) } }
}

@Test func expiryAndCapacity() async throws {
    let clock = TestClock()
    let web = try WebAuthn(origin: origin, name: "Mail", capacity: 1, now: { clock.now })
    let first = try await web.start()
    await #expect(throws: WebAuthnError.capacityReached) { try await web.start() }
    clock.advance()
    let device = Device()
    let response = try device.registration(first.challenge)
    await #expect(throws: WebAuthnError.invalidChallenge) {
        try await web.finishRegistration(session: session, response: response)
    }
    _ = try await web.beginAuthentication(session: session)
    clock.advance()
    let replacement = try await web.start()
    #expect(first.challenge != replacement.challenge)
}

@Test func sessionAndPurposeBinding() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let options = try await web.start()
    let response = try device.registration(options.challenge)
    for binding in [Data([1]), session] {
        await #expect(throws: WebAuthnError.invalidChallenge) {
            try await web.finishRegistration(session: binding, response: response)
        }
    }
    let login = try await web.beginAuthentication(session: session)
    let wrongPurpose = try device.registration(login.challenge)
    await #expect(throws: WebAuthnError.invalidChallenge) {
        try await web.finishRegistration(session: session, response: wrongPurpose)
    }
}

@Test func concurrentReplay() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let record = try await web.enroll(device)
    let challenge = try await web.beginAuthentication(session: session).challenge
    let response = try AuthenticationResponse(json: device.assertion(challenge))
    let successes = await withTaskGroup(of: Bool.self) { group in
        for _ in 0..<8 {
            group.addTask {
                (try? await web.finishAuthentication(session: session, response: response, credential: record)) != nil
            }
        }
        var total = 0
        for await success in group where success { total += 1 }
        return total
    }
    #expect(successes == 1)
}

@Test func configurationAndLimits() async throws {
    for invalid in ["http://mail.example.org", "https://host/path", "https://host:443",
                    "https://user@host", "https://host#fragment", "https://host?x", "null"] {
        #expect(throws: WebAuthnError.invalidConfiguration) { try WebAuthn(origin: invalid, name: "Mail") }
    }
    let web = try WebAuthn(origin: "http://localhost:4375", name: "Test")
    #expect(web.rpID == "localhost")
    await #expect(throws: WebAuthnError.invalidRequest) { try await web.beginAuthentication(session: Data()) }
    await #expect(throws: WebAuthnError.invalidRequest) {
        try await web.beginRegistration(session: session, userHandle: Data(count: 65), username: "a", displayName: "b")
    }
    await #expect(throws: WebAuthnError.invalidRequest) {
        try await web.beginAuthentication(session: session, userHandle: handle)
    }
    #expect(throws: WebAuthnError.invalidRequest) { try AuthenticationResponse(json: Data(count: 131073)) }
}

@Test func slicedAuthenticatorData() throws {
    let hash = Data(SHA256.hash(data: Data(host.utf8)))
    let data = header(host, flags: 0x85, counter: 0x12345678) + Data([0xa1, 0x61, 0x78, 0xf5])
    let storage = Data(repeating: 0xff, count: 17) + data + Data([0xff])
    let slice = storage.dropFirst(17).dropLast()
    #expect(slice.startIndex != 0)
    #expect(try AuthenticatorData(slice.span, rpHash: hash).counter == 0x12345678)
    for length in 0..<data.count {
        #expect(throws: (any Error).self) { try AuthenticatorData(slice.prefix(length).span, rpHash: hash) }
    }
}

@Test func parsedResponseIsOnlyALookupHint() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let record = try await web.enroll(device)
    let challenge = try await web.beginAuthentication(session: session).challenge
    var body = try Device().assertion(challenge)
    let response = try AuthenticationResponse(json: body)
    #expect(response.credentialID == record.id)
    body = try device.assertion(challenge)
    await #expect(throws: WebAuthnError.invalidSignature) {
        try await web.finishAuthentication(session: session, response: response, credential: record)
    }
    await #expect(throws: WebAuthnError.invalidChallenge) {
        try await web.finishAuthentication(session: session, response: body, credential: record)
    }
}

@Test func malformedParsedResponse() throws {
    let valid = try Device().assertion("challenge")
    var fields = try #require(JSONSerialization.jsonObject(with: valid) as? [String: Any])
    var nested = try #require(fields["response"] as? [String: String])
    for key in ["authenticatorData", "clientDataJSON", "signature"] {
        var bad = nested
        bad[key] = "!"
        fields["response"] = bad
        let body = try json(fields)
        #expect(throws: WebAuthnError.invalidRequest) { try AuthenticationResponse(json: body) }
    }
    nested["signature"] = Data(count: 73).urlString
    fields["response"] = nested
    let body = try json(fields)
    #expect(throws: WebAuthnError.invalidRequest) { try AuthenticationResponse(json: body) }
}

@Test func registrationSpanBounds() throws {
    let hash = Data(SHA256.hash(data: Data(host.utf8)))
    var bytes = Array(header(host, flags: 0x45, counter: 0))
    bytes += Array(repeating: 0, count: 16)
    bytes += [0xff, 0xff]
    for length in 37..<55 {
        #expect(throws: WebAuthnError.invalidAuthenticator) {
            try AuthenticatorData(bytes.span.extracting(0..<length), rpHash: hash, registering: id)
        }
    }
    #expect(throws: WebAuthnError.wrongCredential) {
        try AuthenticatorData(bytes.span, rpHash: hash, registering: id)
    }
    bytes[53] = 0
    bytes[54] = UInt8(id.count)
    bytes += id
    #expect(throws: MinimalCBORError.truncated) {
        try AuthenticatorData(bytes.span, rpHash: hash, registering: id)
    }
}

@Test func ed25519RegistrationAndLogin() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let key = Curve25519.Signing.PrivateKey()
    let enrolled = try await web.enroll(device, cose: edKey(key.publicKey.rawRepresentation))
    let restored = try JSONDecoder().decode(Credential.self, from: JSONEncoder().encode(enrolled))
    #expect(restored == enrolled)
    #expect(restored.publicKey.algorithm == .ed25519)
    #expect(restored.publicKey.representation == key.publicKey.rawRepresentation)
    #expect(restored.publicKeyX963 == nil)
    let challenge = try await web.beginAuthentication(session: session).challenge
    let body = try device.assertion(challenge) { try key.signature(for: $0) }
    let response = try AuthenticationResponse(json: body)
    let updated = try await web.finishAuthentication(session: session, response: response, credential: restored)
    #expect(updated.signCount == 1 && updated.backedUp)

    let wrong = Curve25519.Signing.PrivateKey()
    let invalid: [(Data) throws -> Data] = [
        { try wrong.signature(for: $0) },
        { try key.signature(for: Data(SHA256.hash(data: $0))) },
        { try key.signature(for: $0).dropLast() },
        { try device.key.signature(for: $0).derRepresentation }
    ]
    for sign in invalid {
        let login = try await web.beginAuthentication(session: session)
        let assertion = try device.assertion(login.challenge, sign: sign)
        await #expect(throws: WebAuthnError.invalidSignature) {
            try await web.finishAuthentication(session: session, response: assertion, credential: restored)
        }
    }
}

@Test func rsaRegistrationAndLogin() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
    let parts = try key.publicKey.getKeyPrimitives()
    let cose = rsaKey(parts.modulus, exponent: parts.publicExponent)
    let enrolled = try await web.enroll(device, cose: cose)
    let restored = try JSONDecoder().decode(Credential.self, from: JSONEncoder().encode(enrolled))
    #expect(restored == enrolled)
    #expect(restored.publicKey.algorithm == .rs256)
    #expect(restored.publicKey.representation == key.publicKey.derRepresentation)
    #expect(restored.publicKeyX963 == nil)
    let login = try await web.beginAuthentication(session: session, userHandle: handle, allowing: [id])
    let body = try device.assertion(login.challenge, user: nil) {
        try key.signature(for: $0, padding: .insecurePKCS1v1_5).rawRepresentation
    }
    let response = try AuthenticationResponse(json: body)
    let updated = try await web.finishAuthentication(session: session, response: response, credential: restored)
    #expect(updated.signCount == 1 && updated.backedUp)

    let invalid: [(Data) throws -> Data] = [
        { try key.signature(for: $0, padding: .PSS).rawRepresentation },
        { try key.signature(for: $0 + Data([1]), padding: .insecurePKCS1v1_5).rawRepresentation },
        { _ in Data(count: 384) },
        { try device.key.signature(for: $0).derRepresentation }
    ]
    for sign in invalid {
        let next = try await web.beginAuthentication(session: session)
        let assertion = try device.assertion(next.challenge, sign: sign)
        await #expect(throws: WebAuthnError.invalidSignature) {
            try await web.finishAuthentication(session: session, response: assertion, credential: restored)
        }
    }
}

@Test func rejectMalformedCOSEKeys() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    let raw = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
    let n = Data(repeating: 0xff, count: 256)
    let malformed = [
        edKey(raw, curve: 4), edKey(raw, type: 2), edKey(raw.dropLast()), edKey(raw + Data([0])),
        rsaKey(n.dropLast()), rsaKey(Data(repeating: 0x7f, count: 256)),
        rsaKey(Data(repeating: 0xfe, count: 256)), rsaKey(Data(repeating: 0xff, count: 1025)),
        rsaKey(n, exponent: Data()), rsaKey(n, exponent: Data([0, 3])),
        rsaKey(n, exponent: Data([1])), rsaKey(n, exponent: Data([4]))
    ]
    for cose in malformed {
        await #expect(throws: WebAuthnError.invalidPublicKey) {
            try await web.enroll(device, cose: cose)
        }
    }
}

@Test func legacyES256Record() async throws {
    let web = try WebAuthn(origin: origin, name: "Mail")
    let device = Device()
    var legacy: [String: Any] = [
        "rpID":host, "id":id.base64EncodedString(), "userHandle":handle.base64EncodedString(),
        "publicKeyX963":device.key.publicKey.x963Representation.base64EncodedString(),
        "backupEligible":true, "backedUp":false, "signCount":0
    ]
    let record = try JSONDecoder().decode(Credential.self, from: json(legacy))
    #expect(record.publicKey.algorithm == .es256)
    let login = try await web.beginAuthentication(session: session)
    let assertion = try device.assertion(login.challenge)
    let updated = try await web.finishAuthentication(session: session, response: assertion, credential: record)
    #expect(updated.signCount == 1)
    // An unsupported explicit algorithm must never trigger the legacy fallback.
    legacy["publicKey"] = ["algorithm": -999, "representation": "AA=="] as [String: Any]
    let encoded = try json(legacy)
    #expect(throws: DecodingError.self) { try JSONDecoder().decode(Credential.self, from: encoded) }
}
