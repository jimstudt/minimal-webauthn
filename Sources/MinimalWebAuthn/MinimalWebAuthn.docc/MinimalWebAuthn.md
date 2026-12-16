# ``MinimalWebAuthn``

Register passkeys and verify sign-ins on a Swift server.

## Overview

A passkey lets a user sign in with a device or password manager. Your server
stores the public key. The private key stays with the authenticator.

For an existing application, start with <doc:Integration>.

See <doc:TrailLog> to follow a user from account settings through
their next sign-in. The example pairs Hummingbird routes with browser code.

Create one ``WebAuthn`` actor for each configured origin and share it across
requests. Encode the options from each begin call as JSON. On registration,
store the returned ``Credential`` with the user's account. On sign-in, use
``AuthenticationResponse/credentialID`` to find the credential, verify the
assertion, and save the updated record before granting access.

### Operating limits

- **Challenges** are single-use, 32 random bytes and valid for five minutes.
  Route both requests to the same process. A restart clears pending challenges.
  Starting a new operation reclaims expired entries. You can also call
  `await webAuthn.purgeExpired()`. The default limit is 1,024 pending operations
  and each credential list can contain up to 128 IDs.
- **Authenticators** must support discoverable credentials, user presence
  and user verification. The library requests `none` attestation and rejects
  cross-origin ceremonies. It accepts bounded, definite-length CBOR and
  applies no policy to extension outputs.
- **Counters** may stay at zero. Otherwise they must increase, so out-of-order
  sign-ins can fail. Backup eligibility is fixed. Backup state can change.
- **Algorithms** are offered in the order below. Verification uses the
  algorithm stored with the credential.

| Algorithm | COSE ID | Public key | Signature |
| --- | ---: | --- | --- |
| ES256 | -7 | Uncompressed P-256 X9.63 | DER ECDSA with SHA-256 |
| Ed25519 | -8 | 32 raw bytes | Ed25519 over the full signed message |
| RS256 | -257 | RSA DER | PKCS#1 v1.5 with SHA-256 |

RSA accepts 2048–8192-bit moduli and odd exponents of at least 3 that fit
in 32 bits. Both are unsigned big-endian byte strings without leading zeroes.
Every stored credential must include both `publicKey.algorithm` and
`publicKey.representation`. Decoding fails if either field is missing or
the algorithm is unknown.

Run `swift test` for simulated registration and sign-in with generated keys.
Test your own browser and authenticator combinations before deployment.
See the W3C [registration](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential)
and [authentication](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)
procedures for protocol details.

## Topics

### Getting started

- <doc:Integration>
- <doc:TrailLog>
- ``WebAuthn``

### Communicating with the browser

- ``RegistrationOptions``
- ``AuthenticationOptions``
- ``AuthenticationResponse``

### Storing credentials

- ``Credential``
- ``CredentialPublicKey``

### Handling failures

- ``WebAuthnError``
