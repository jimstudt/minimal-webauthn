# Adding passkeys to a Hummingbird server

Give TrailLog users a way to add a passkey and sign in with it the next time they visit.

## Overview

TrailLog is a fictional hiking journal built with Hummingbird 2. Alice already
has an account and wants to sign in on her phone without typing a password.
We'll add two buttons to TrailLog's website.

- **Add a passkey** lets a signed-in hiker save a passkey from account settings.
- **Sign in** lets a returning hiker choose a passkey without typing an email address.

Each button makes two requests. The first asks the server for a fresh challenge.
The browser hands it to the authenticator, then sends the result to the second
endpoint. TrailLog keeps its existing accounts, database and session cookies.

### Set up the server

Use Swift 6.2 or later. On macOS, the deployment target is 26.
Add `.package(url: "https://github.com/jimstudt/minimal-webauthn.git", from: "0.0.1")` to your package dependencies
and `.product(name: "MinimalWebAuthn", package: "minimal-webauthn")` to your
Hummingbird target. The library depends on Swift Crypto.

The Swift examples fit together in one file, `Passkeys.swift`. At startup,
TrailLog calls `try installPasskeys(on: router, accounts: accounts)` once.
The route closures share one ``WebAuthn`` actor so the second request can find
the challenge issued by the first.

```swift
import Foundation
import Hummingbird
import MinimalWebAuthn

struct Passkeys: Sendable {
    let webAuthn: WebAuthn
    let accounts: any Accounts
}

func installPasskeys(on router: Router<BasicRequestContext>, accounts: any Accounts) throws {
    let webAuthn = try WebAuthn(origin: "https://journal.example.org", name: "TrailLog")
    let passkeys = Passkeys(webAuthn: webAuthn, accounts: accounts)
    passkeys.addRegistrationRoutes(to: router)
    passkeys.addSignInRoutes(to: router)
}
```

Use the public origin from trusted configuration. For TrailLog, the relying
party ID is `journal.example.org`. Include a nondefault port in the origin,
but omit paths and trailing slashes. For local development, an origin such as
`http://localhost:4375` works too.

TrailLog's middleware rate-limits these routes, checks the CSRF token on
each POST and returns a generic error on failure. Both pages have a session
cookie and a `<meta name="csrf-token">` with a server-rendered token in its
`content` attribute. The shared helpers appear below.

### Add a passkey

Alice has just signed in and opens **Account settings**. TrailLog gets her
identity from the session on **both** requests. Her user handle is a permanent
random value generated when she opened the account. She can change her email
address without changing that handle.

```swift
extension Passkeys {
    func addRegistrationRoutes(to router: Router<BasicRequestContext>) {
        router.post("/passkeys/add/options") { request, _ in
            let account = try await accounts.recentlySignedIn(request)
            let options: RegistrationOptions = try await webAuthn.beginRegistration(
                session: account.sessionID,
                userHandle: account.handle,
                username: account.email,
                displayName: account.name,
                excluding: account.credentialIDs
            )
            return try json(options)
        }

        router.post("/passkeys/add/finish") { request, _ in
            let account = try await accounts.recentlySignedIn(request)
            let body = try await readBody(request)
            let credential: Credential = try await webAuthn.finishRegistration(
                session: account.sessionID, response: body
            )
            guard credential.userHandle == account.handle else {
                throw HTTPError(.forbidden)
            }
            try await accounts.insert(credential, for: account)
            return Response(status: .noContent)
        }
    }
}
```

On the settings page, Alice presses **Add a passkey**. Her browser asks where
to save it. Once the server has stored the credential, TrailLog refreshes the
page to show the new passkey.

```html
<button type="button" id="add-passkey">Add a passkey</button>
```

```js
document.querySelector("#add-passkey").addEventListener("click", async () => {
    try {
        const options = await post("/passkeys/add/options")
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options)
        const credential = await navigator.credentials.create({ publicKey })
        await post("/passkeys/add/finish", credential.toJSON())
        location.reload()
    } catch {
        alert("Couldn't add a passkey. Try again from account settings.")
    }
})
```

**What to save.** Store the entire ``Credential`` record. Enforce uniqueness
of `(rpID, id)` across all accounts in the database. The `excluding` list
helps the browser avoid duplicates, but two requests can race. Reject a
duplicate insert even if it belongs to the same user.

### Sign in

On her next visit, Alice opens the sign-in page. TrailLog has already set
an **anonymous session** cookie. It uses that session's unpredictable ID
to bind the challenge to her browser. Omitting the username and credential
list lets the browser offer all discoverable passkeys for TrailLog.

```swift
extension Passkeys {
    func addSignInRoutes(to router: Router<BasicRequestContext>) {
        router.post("/passkeys/sign-in/options") { request, _ in
            let session = try await accounts.anonymousSession(request)
            let options: AuthenticationOptions = try await webAuthn.beginAuthentication(
                session: session
            )
            return try json(options)
        }

        router.post("/passkeys/sign-in/finish") { request, _ in
            let session = try await accounts.anonymousSession(request)
            let body = try await readBody(request)
            let assertion = try MinimalWebAuthn.AuthenticationResponse(json: body)

            // The ID only tells us which stored public key to try.
            guard let stored = try await accounts.find(
                rpID: webAuthn.rpID, id: assertion.credentialID
            ) else {
                throw HTTPError(.unauthorized)
            }

            let updated: Credential = try await webAuthn.finishAuthentication(
                session: session, response: assertion, credential: stored.credential
            )
            let cookie = try await accounts.signIn(
                replacing: session, previous: stored, updated: updated
            )
            var response = Response(status: .noContent)
            response.setCookie(cookie)
            return response
        }
    }
}
```

On the sign-in page, the browser prompts Alice to choose a passkey and
verify her identity. The finish response sets a fresh session cookie before
the browser loads her journal.

```html
<button type="button" id="sign-in">Sign in with a passkey</button>
```

```js
document.querySelector("#sign-in").addEventListener("click", async () => {
    try {
        const options = await post("/passkeys/sign-in/options")
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options)
        const assertion = await navigator.credentials.get({ publicKey })
        await post("/passkeys/sign-in/finish", assertion.toJSON())
        location.assign("/journal")
    } catch {
        alert("Couldn't sign in. Try again or use another sign-in method.")
    }
})
```

**What to update.** Parsing an ``AuthenticationResponse`` gives TrailLog an untrusted lookup
ID. Only successful verification authorizes the next step. In one transaction,
`signIn` checks that the account, credential and anonymous session are still
active, checks the stored revision, saves the updated counter and backup state,
retires the anonymous session and creates a new authenticated session. If any
check fails, roll back and restart sign-in.

For a username-first flow, supply both `userHandle:` and `allowing:` to
`beginAuthentication`. Look up the handle and nonempty list of credential IDs
on the server. The remaining steps stay the same.

### Shared helpers

TrailLog loads this JavaScript on both pages before installing the page's
button handler. The examples use browsers with the WebAuthn JSON helpers.
Each options endpoint returns JSON. Each finish endpoint returns HTTP 204.

```js
async function post(path, payload = {}) {
    const csrf = document.querySelector('meta[name="csrf-token"]').content
    const response = await fetch(path, {
        method: "POST",
        credentials: "same-origin",
        redirect: "error",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(payload)
    })
    if (!response.ok) throw new Error("Passkey request failed")
    if (response.status !== 204) return response.json()
}
```

These HTTP helpers cap the size of a browser response and keep challenges
out of HTTP caches.

```swift
private func readBody(_ request: Request) async throws -> Data {
    let buffer = try await request.body.collect(upTo: 128 * 1024)
    return Data(buffer.readableBytesView)
}

private func json(_ value: some Encodable) throws -> Response {
    let data = try JSONEncoder().encode(value)
    return Response(
        status: .ok,
        headers: [.contentType: "application/json", .cacheControl: "no-store"],
        body: .init(byteBuffer: ByteBuffer(bytes: data))
    )
}
```

#### Where your application fits

The following types describe TrailLog's existing account service. Implement
this protocol using your own session and database code. Both session lookups
validate the cookie and return the same server-issued ID for both requests.
Keep that ID out of the JSON. The sign-in cookie is Secure, HttpOnly,
host-only and SameSite=Lax.

```swift
struct Account: Sendable {
    let sessionID: Data
    let handle: Data          // Unique, opaque, stable, 1–64 bytes
    let email: String
    let name: String
    let credentialIDs: [Data] // Existing IDs for this relying party
}

struct StoredPasskey: Sendable {
    let credential: Credential
    let revision: Int
}

protocol Accounts: Sendable {
    func recentlySignedIn(_ request: Request) async throws -> Account
    func anonymousSession(_ request: Request) async throws -> Data
    func insert(_ credential: Credential, for account: Account) async throws
    func find(rpID: String, id: Data) async throws -> StoredPasskey?
    func signIn(replacing session: Data, previous: StoredPasskey,
                updated: Credential) async throws -> Cookie
}
```
