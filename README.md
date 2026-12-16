# MinimalWebAuthn

A Swift 6.2 server library for registering passkeys and verifying sign-ins.
On macOS the deployment target is 26. The binary parsers borrow input through
`Span<UInt8>` and use ranges to locate CBOR byte strings within that input.
The library builds on Jim Studt's Femtoblogger code in `passkey.swift` and
`webauthn.swift` (checkout cadd0ac). Its only direct dependency is Swift Crypto.

Run `swift test` in this directory. To try it from a sibling Swift package,
use `.package(path: "../minimal-webauthn")` and add
`.product(name: "MinimalWebAuthn", package: "minimal-webauthn")` to the target.

## Supported profile

- One canonical HTTPS origin per instance. The RP ID is the exact hostname.
  Use the public URL without a path, trailing slash or default port. For local
  development only, `http://localhost:4375` also works.
- Discoverable credentials and `none` attestation. Registration does not
  establish device provenance.
- Both registration and sign-in require user presence and verification.
  Cross-origin and top-origin assertions are rejected.
- Sign-in can use the browser's account chooser or an account-specific list.
- A zero counter is accepted while both counts are zero. Otherwise the new
  count must increase. This strict policy may reject out-of-order assertions.
  Backup eligibility is fixed at registration. Backup state can change.
- The limited CBOR decoder accepts definite lengths and a bounded set of
  types. Authenticator extension maps are parsed but have no policy effect.
  No extension is requested.

See the W3C [registration](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential)
and [authentication](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)
procedures. The tests simulate a browser and authenticator using generated
keys. Test with your intended browsers and devices before deployment.

## Credential algorithms

Registration requests advertise these algorithms in preference order.

| Algorithm | COSE ID | Stored public key | Assertion signature |
| --- | ---: | --- | --- |
| ES256 | -7 | Uncompressed P-256 X9.63 | DER ECDSA with SHA-256 |
| Ed25519 (EdDSA) | -8 | 32 raw bytes | 64-byte Ed25519 |
| RS256 | -257 | RSA DER | PKCS#1 v1.5 with SHA-256 |

The verifier uses only the enrolled key's algorithm. Ed25519 verifies the
complete WebAuthn signed message. RSA accepts 2048–8192-bit moduli and
odd public exponents of at least 3 that fit in 32 bits, encoded as unsigned big-endian
byte strings without leading zeroes. RSA verification uses Swift Crypto's
`_CryptoExtras` product.

Store the entire `Credential`. The `publicKey` field now contains both
`algorithm` (numeric COSE ID) and `representation`. Older ES256 records with
only `publicKeyX963` still decode. New writes use the new format. Callers
reading `publicKeyX963` directly should handle its new optional type. It
returns `nil` for the other algorithms.

## Server integration

Create one long-lived actor at startup using trusted configuration. Never
derive the expected origin from an incoming HTTP header.

```swift
import Foundation
import MinimalWebAuthn

let web = try WebAuthn(origin: "https://mail.example.org", name: "Mail")
```

Use separate JSON POST endpoints for each begin and finish call. Pass
the same server-controlled, unpredictable browser session ID as `Data` for
both halves. Use an anonymous session for login. Keep the identifier out
of the JSON. Apply CSRF protection, rate limits and a 128 KiB body limit
before collecting responses. Return generic errors to the browser.

### Add a passkey

Require recent authentication. Bind the registration to that account and
session. Use the account's permanent opaque 1–64 byte handle. Load existing
IDs for this account from storage. Send the encoded options to the browser.

```swift
let options = try await web.beginRegistration(
    session: sessionID, userHandle: account.handle,
    username: account.email, displayName: account.name,
    excluding: existingIDs)
let optionsJSON = try JSONEncoder().encode(options)
```

The client can use the browser's built-in JSON conversions.

```js
const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options)
const created = await navigator.credentials.create({ publicKey })
const body = JSON.stringify(created.toJSON())
```

At finish, recheck the session and account, then pass the request body
directly to the actor.

```swift
let record = try await web.finishRegistration(session: sessionID, response: body)
```

Verify the returned handle still belongs to that account. Insert the
`Codable` record with a uniqueness constraint on `(rpID, id)` across **all**
users. Reject duplicates, including concurrent registrations. The exclusion
list alone cannot enforce uniqueness. Keep labels and timestamps alongside
the record. The credential ID is opaque binary data.

### Sign in

```swift
let options = try await web.beginAuthentication(session: anonymousSessionID)
```

For username-first login, also provide `userHandle:` and `allowing:` with
the account's nonempty list of IDs. For discoverable login the browser
must return a matching user handle.

```js
const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options)
const assertion = await navigator.credentials.get({ publicKey })
const body = JSON.stringify(assertion.toJSON())
```

```swift
let response = try AuthenticationResponse(json: body)
let id = response.credentialID
// Fetch the active credential from trusted storage using web.rpID and id.
let updated = try await web.finishAuthentication(
    session: anonymousSessionID, response: response, credential: stored)
```

Parse the browser response once and reuse it across the database lookup.
Parsing does not consume the challenge or validate the signature. The lookup
ID is untrusted. Never accept the stored record from the client.
Before granting access, atomically check that the account and credential are
still active and unchanged, persist the updated record, and issue a fresh
authenticated session. Discard the anonymous session. Fail on conflicting
updates. In a database-backed service this can be a conditional update and
session insertion in one transaction.

### Challenge lifetime

Each challenge contains 32 random bytes. A pending challenge expires after
five minutes on a monotonic clock. The actor consumes a matching challenge
before checking the signature. Restart the flow after a failed attempt.
Expired entries are reclaimed on issue or by calling `await web.purgeExpired()`.
At capacity (default 1,024 pending operations), new requests fail without
evicting valid challenges. Each operation accepts up to 128 credential IDs.

Challenges live in process memory. Route both requests to the same instance.
A restart discards pending requests without changing registered credentials.

## License

[MIT License](LICENSE) © 2026 Jim Studt.
