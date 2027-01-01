# Changelog

All notable changes to `particle-academy/fancy-passkeys` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Pre-1.0.** Breaking changes land in MINOR releases until 1.0.0. The version
> number is not yet a compatibility promise, so read this file before upgrading
> a minor.

## [Unreleased]

## 0.1.1 — 2027-01-01

### Security
- Registrations with different response and verified credential IDs are refused
  before saving. **Consumer action:** none beyond upgrading.
- Cross-origin iframe ceremonies are now refused, matching main with the older
  relying-party settings. **Consumer action:** run enrollment and sign-in in a
  top-level page; this line has no embedding-origin allowlist.
- Affected CBOR decoder versions could exhaust a sign-in process. They are now
  excluded without raising the PHP or Laravel floor. **Consumer action:** update
  this package and resolve a decoder version outside the excluded ranges. For an
  old lock that selects an excluded decoder, run
  `composer update particle-academy/fancy-passkeys -W`.
- Simultaneous requests could redeem the same cached challenge. Redemption now
  uses the cache's atomic operation and refuses unsupported stores.
  **Consumer action:** use a supported shared cache (file/database/redis/etc.) and
  restart old workers before serving new ceremonies.
- A registration could finish under a different signed-in account. HTTP handlers
  now pass the current account; core calls bind it only when the app supplies it.
  **Consumer action:** pass the current handle to `within(new CeremonyContext(userHandle: ...), ...)`. Calls without
  it retain the old unbound behavior for compatibility.

### Compatibility
- The old registration policy permits non-discoverable credentials, so login
  options continue listing that account's credential descriptors. The newer
  main-line privacy behavior is intentionally not ported because it could lock
  out existing keys. No session-binding column or method-signature break is added.



## 0.1.0 — 2026-08-01

**First published release.** Passkey (WebAuthn) login for Laravel — a thin wrapper over `web-auth/webauthn-lib` with **no cryptography of our own**. Augments Fortify rather than replacing it.

### Added

- Initial implementation. **Not published** — nothing is tagged and Packagist
  has no release for this yet.
- `PasskeyServer` — a framework-free server for both WebAuthn ceremonies:
  `startRegistration()` / `finishRegistration()` / `startAuthentication()` /
  `finishAuthentication()`. Wraps `web-auth/webauthn-lib` ^5.3; implements no
  cryptography of its own.
- `ChallengeStore` and `CredentialStore` interfaces, plus in-memory
  implementations for tests.
- `PasskeyException` carrying a closed `PasskeyErrorCode` set, identical to the
  Node twin's, so both backends return the same error body.
- `Support\WireFormat` — normalises `web-auth`'s serializer output into the
  shared wire shape the Node twin emits (`requireResidentKey`,
  `extensions.credProps`, an empty `hints` list). This is the one place PHP is
  made to agree with Node, and `tests/WireParityTest.php` holds it to fixtures
  generated from the real `@simplewebauthn/server`.
- `Support\CounterCheck` — the signature-counter rule as a named, tested
  function, so `log-only` can report what `reject` would have rejected even
  though the non-default policies suppress the library's own check.
- Laravel bridge: service provider, config, two migrations, `PasskeyCredential`
  model, `HasPasskeys` trait, `EloquentCredentialStore`, `CacheChallengeStore`,
  four routes, a `PasskeyManager` (incl. `satisfiesTwoFactor()`), and a
  `Passkeys` facade.
- `PasskeyRegistered`, `PasskeyAuthenticated` and `PasskeyCloneDetected` events.
- Fortify compatibility — login authenticates on `config('fortify.guard')` and
  fires `Illuminate\Auth\Events\Login`, so anything already listening on
  Fortify's login behaves identically. Fortify's own routes are untouched.

### Security

- Challenges are 32 CSPRNG bytes, single-use, and **consumed before
  verification** — `ChallengeStore::pull()` deletes as it reads, so a replayed
  response fails at "no such challenge" no matter how valid its signature is.
- Challenges are bound to their ceremony type; a registration challenge cannot
  be redeemed at the authentication endpoint.
- Origins are an exact-match allow-list with subdomain matching off by default.
  The request's own `Origin` header is never used to derive the expected value,
  and the RP ID is never taken from the request. A RP ID that is not a suffix
  of the configured origins throws at construction, not on the first login.
- The migration puts a **unique index** on `credential_id`. An application-level
  check races; the index does not.
- Signature-counter regression is rejected by default and stamps `cloned_at`,
  because the counter is a one-shot clone detector and a login that merely
  fails discards the signal.
- User handles are 32 random bytes minted per user, never the primary key —
  a user handle is stored by every authenticator the user enrolls.
- **Three codes are true internally and redacted on the wire.**
  `unknown_credential`, `user_handle_mismatch`, and `counter_regressed` all
  reach the client as `verification_failed`, with the same message and the same
  401. Matching messages alone were not enough: `code` is the field a client
  branches on, so a distinct code is just as good a credential-existence oracle
  as a distinct message. `PasskeyException::$errorCode` keeps the precise value
  — clone detection still stamps `cloned_at` and still fires
  `PasskeyCloneDetected` — and only `toArray()` redacts.
- The upstream library message — which names the failed check — is kept only as
  the exception's `previous`, for logs, and never crosses the wire.
- `POST /passkeys/login/options` answers 200 with an empty `allowCredentials`
  for an unknown email rather than 404. The README is explicit that the timing
  difference is not closed.
- All four routes are POST, CSRF-protected (the package does not exempt itself),
  and answer `Cache-Control: no-store`.
