# MinimalWebAuthn

[![DocC](https://img.shields.io/badge/DocC-Documentation-0A84FF)](https://jimstudt.github.io/minimal-webauthn/documentation/minimalwebauthn/)
[Integration guide](https://jimstudt.github.io/minimal-webauthn/documentation/minimalwebauthn/integration/) ·
[Hummingbird walkthrough](https://jimstudt.github.io/minimal-webauthn/documentation/minimalwebauthn/traillog/)

MinimalWebAuthn registers passkeys and verifies sign-ins on a Swift server.
Your application manages accounts, sessions and credential storage. The library
manages challenges and verifies the browser's WebAuthn responses.

## Installation

Use Swift 6.2 or later and macOS 26 or later when building on macOS.
Add `.package(url: "https://github.com/jimstudt/minimal-webauthn.git", from: "0.0.1")` to your
package dependencies and `.product(name: "MinimalWebAuthn", package: "minimal-webauthn")`
to your server target. Import `MinimalWebAuthn` where you handle passkeys.

## API at a glance

The declarations below omit implementations. Create one long-lived actor
per public origin. Call each begin/finish pair on the same instance with the
same server-issued session ID. Calls from outside the actor use `try await`.

```swift
public actor WebAuthn {
    public nonisolated let rpID: String   // e.g. mysite.example.org

    /// Configure the public origin, site name and maximum pending challenges.
    public init(origin: String, name: String, capacity: Int = 1024) throws {}

    /// Generate options for navigator.credentials.create() for a signed-in user.
    public func beginRegistration(
        session: Data, userHandle: Data, username: String, displayName: String,
        excluding ids: [Data] = []
    ) throws -> RegistrationOptions {}

    /// Verify the browser's registration response and return the credential to store.
    public func finishRegistration(
        session: Data, response: Data
    ) throws -> Credential {}

    /// Generate options for navigator.credentials.get(). Omit both optional
    /// arguments to let the browser choose an account.
    public func beginAuthentication(
        session: Data, userHandle: Data? = nil, allowing ids: [Data] = []
    ) throws -> AuthenticationOptions {}

    /// Verify the assertion with the stored key and return the updated credential.
    public func finishAuthentication(
        session: Data, response: AuthenticationResponse, credential: Credential
    ) throws -> Credential {}
}

public struct AuthenticationResponse: Sendable {
    /// Use this unverified ID with WebAuthn.rpID to find the stored credential.
    public let credentialID: Data

    /// Parse the browser's assertion once for lookup and verification.
    public init(json: Data) throws {}
}
```

Encode the options as JSON for the browser. During registration, store the
entire `Credential` and enforce uniqueness of `(rpID, id)` across accounts.
During sign-in, pass the same parsed response to `finishAuthentication`.
Save the returned credential and issue a new session atomically after checking
that the account and credential are still active and unchanged.

## Tests and documentation

Run `swift test` to exercise registration and sign-in with ES256, Ed25519
and RS256 keys. To build the API reference and guides locally, run
`swift package generate-documentation --target MinimalWebAuthn`.

## License

Adapted from Jim Studt's Femtoblogger. [MIT License](LICENSE) © 2026 Jim Studt.
