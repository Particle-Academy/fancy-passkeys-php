# Fancy Passkeys (PHP)

[![Fancified](art/fancified.svg)](https://particle.academy)

**Passkey (WebAuthn) login for PHP.** A framework-free core plus a Laravel
bridge that augments Fortify instead of replacing it.

This package implements **no WebAuthn cryptography**. CBOR decoding, COSE key
parsing, ASN.1, attestation chains, RP-ID hashing and `clientDataJSON`
canonicalisation all live in [`web-auth/webauthn-lib`][webauthn-lib] ^5.3, which
is the de-facto standard PHP implementation and the one the Symfony bundle is
built on. What this package owns is precisely what that library deliberately
leaves to the caller — and what almost every hand-rolled integration gets wrong:

1. **Issuing, storing, expiring and single-using the challenge.**
2. **Persisting the credential**, and enforcing credential-ID uniqueness.
3. **Persisting the counter** after every successful assertion.
4. **Normalising errors** into a closed, wire-safe set.

It has a Node twin, [`@particle-academy/fancy-passkeys`][js-twin], which emits
an equal payload for the same inputs — deep-equal once parsed, since key order
is not part of the contract — so one React surface works against either backend.
`tests/WireParityTest.php` holds both sides to fixtures generated from the real
`@simplewebauthn/server`.

[webauthn-lib]: https://github.com/web-auth/webauthn-framework
[js-twin]: https://www.npmjs.com/package/@particle-academy/fancy-passkeys

---

<!-- fancy-agents-note:start -->
> **For agents.** This package is listed on the Fancy MCP catalog server at
> `https://ui.particle.academy/mcp` (streamable HTTP, no API key; MCP id `fancy-ui`),
> with install commands and docs, alongside the rest of the kit. How an agent
> installs and uses this package is in [AGENTS.md](https://github.com/Particle-Academy/fancy-passkeys-php/blob/main/AGENTS.md).
<!-- fancy-agents-note:end -->

## Install

```bash
composer require particle-academy/fancy-passkeys
```

Requires PHP 8.4+. Laravel (13.x; older is refused) and Fortify are **suggests**, not
requirements — the core runs without them.

---

## Laravel quickstart

### 1. Publish and migrate

```bash
php artisan vendor:publish --tag=passkeys-config
php artisan vendor:publish --tag=passkeys-migrations   # optional; they auto-load
php artisan migrate
```

Two migrations land: `passkey_credentials` (one row per passkey, with a
**unique index on `credential_id`**), and a nullable unique
`passkey_user_handle` column on your users table.

### 2. Configure the relying party

```dotenv
PASSKEYS_RP_ID=example.com
PASSKEYS_RP_NAME="Example App"
PASSKEYS_ORIGINS=https://example.com,https://www.example.com
```

The RP ID must be the host of every configured origin, or a registrable suffix
of it. If it is not, `RelyingParty` throws an `InvalidArgumentException` when it
is constructed. In Laravel that is **the first passkey request** (the first time
anything resolves the passkey server), not app boot: that request answers 500
and the exception, with the reason, lands in your log, and no ceremony options
are ever issued. It is not at boot on purpose. The default configuration is
derived from `APP_URL`, so an app on `http://myapp.test` that has not yet set
`PASSKEYS_*` would otherwise fail every page and every `artisan` command,
including the `package:discover` that `composer require` runs.

To fail fast in a deploy step instead, resolve it there:

```bash
php artisan tinker --execute="app(FancyPasskeys\RelyingParty::class);"
```

For local development: `PASSKEYS_RP_ID=localhost` and
`PASSKEYS_ORIGINS=http://localhost:5173`. `http://` is accepted only on
`localhost` and `*.localhost` hosts (e.g. `http://myapp.localhost:8000` with
`PASSKEYS_RP_ID=myapp.localhost`). IP-address hosts such as `127.0.0.1` are
refused, because browsers refuse them as an RP ID.

### 3. Add the trait

```php
use FancyPasskeys\Laravel\Concerns\HasPasskeys;

class User extends Authenticatable
{
    use HasPasskeys;
}
```

That adds a `passkeys()` relation and `passkeyUserHandle()`, which mints 32
random bytes on first use and persists them.

### 4. The four routes

They are registered automatically in their own group (prefix `passkeys`,
middleware `web`), and **no Fortify route is touched, modified, or
re-registered**.

```
POST /passkeys/register/options    auth required
  → 200 { "state": "<opaque>", "publicKey": PublicKeyCredentialCreationOptionsJSON }

POST /passkeys/register            auth required
  body { "state": "<opaque>", "name"?: string, "response": RegistrationResponseJSON }
  → 201 { "credential": PasskeySummaryJSON }

POST /passkeys/login/options       guest
  body { "email"?: string }        // omitted ⇒ discoverable / usernameless
  → 200 { "state": "<opaque>", "publicKey": PublicKeyCredentialRequestOptionsJSON }

POST /passkeys/login               guest
  body { "state": "<opaque>", "response": AuthenticationResponseJSON }
  → 200 { "user": {...}, "credential": PasskeySummaryJSON }
```

Errors, from every endpoint:

```json
{ "error": { "code": "challenge_expired", "message": "That sign-in request expired. Please try again." } }
```

One exception: a request whose own fields are missing or of the wrong type
(`state` not text, `response` not an object, `email` not text) never reaches the
ceremony. It gets Laravel's usual **422** validation answer, `{ "message", "errors" }`.
What is wrong inside `response` is a 400 `invalid_response`.

All four are POST, all four are CSRF-protected (the package does **not** exempt
itself), and all four answer `Cache-Control: no-store`.

### 5. The browser half

The ceremony wrappers live in
[`@particle-academy/fancy-passkeys-ui/client`][ui] — a React-free subpath — so a
non-React frontend never installs React to use them. Roughly:

```ts
const { state, publicKey } = await post('/passkeys/login/options', {});
const response = await startAuthentication({ optionsJSON: publicKey });
await post('/passkeys/login', { state, response });
```

[ui]: https://www.npmjs.com/package/@particle-academy/fancy-passkeys-ui

### Fitting an existing Fortify app

**Passkeys are a parallel path to the same session, never a fork of the auth
stack.** Password login, registration, reset and 2FA keep working untouched.

- **Guard.** Login authenticates on `config('passkeys.guard')`, which defaults
  to `config('fortify.guard')`, which defaults to `web`.
- **Login event.** `StatefulGuard::login()` dispatches
  `Illuminate\Auth\Events\Login` itself — the same way Fortify produces it — so
  anything already listening (analytics, gamification, audit) cannot tell a
  passkey session from a password one. The package deliberately does **not**
  dispatch `Login` a second time; it would double-count every listener. It adds
  `FancyPasskeys\Laravel\Events\PasskeyAuthenticated` on top.
- **Session.** Regenerated after login, as Fortify's
  `PrepareAuthenticatedSession` does.
- **Rate limiting.** If Fortify's `login` limiter is registered, the passkey
  login path reuses it, so an app's existing throttle covers both. Otherwise the
  package registers its own `passkeys` limiter. An unthrottled passkey endpoint
  beside a throttled password endpoint is a bypass, not a feature.
- **Two-factor.** Passkey login does **not** skip a configured 2FA challenge.
  `Passkeys::satisfiesTwoFactor($credential)` reports whether the ceremony was
  strong enough to stand in for one (UV required *and* performed) and stops
  there. Deciding to act on that is the app's call, not ours.

Events you can listen to:

| Event | When |
|---|---|
| `PasskeyRegistered` | A credential was enrolled |
| `PasskeyAuthenticated` | A passkey login succeeded |
| `PasskeyCloneDetected` | A signature counter regressed |

---

## Framework-free usage

No Laravel, no container, no config files:

```php
use FancyPasskeys\{CeremonyContext, PasskeyServer, PasskeyPolicy, PasskeyUser, RelyingParty};

$server = new PasskeyServer(
    new RelyingParty('example.com', 'Example App', ['https://example.com']),
    PasskeyPolicy::default(),
    $challengeStore,   // your ChallengeStore
    $credentialStore,  // your CredentialStore
);

// Registration
['state' => $state, 'publicKey' => $options] = $server->startRegistration(
    new PasskeyUser($userHandle, 'ada@example.com', 'Ada Lovelace')
);
// $signedIn: the handle of the account signed in NOW. Another account is refused.
['credential' => $credential] = $server->within(
    new CeremonyContext(userHandle: $signedIn),
    fn () => $server->finishRegistration($state, $responseJson, 'MacBook Touch ID'),
);

// Authentication (discoverable: pass no handle)
['state' => $state, 'publicKey' => $options] = $server->startAuthentication();
['userHandle' => $handle] = $server->finishAuthentication($state, $responseJson);
```

`$now` and `$randomBytes` are injectable constructor arguments, so the failure
paths — which are the paths that matter — can be tested deterministically.

Nothing in `src/` imports `Illuminate\*`. Everything Laravel lives under
`src/Laravel/`.

### The store contracts

Two interfaces, and the interesting half is `pull()`.

```php
interface ChallengeStore
{
    public function put(string $handle, ChallengeRecord $record): void;
    public function pull(string $handle): ?ChallengeRecord;   // reads AND deletes
}
```

`pull()` must delete as it reads, and must treat an expired record as absent.
This is the entire anti-replay mechanism: the finish handlers pull **before**
they verify, so a replayed response fails at "no such challenge" no matter how
valid its signature is. **Two requests at the same moment must not both get it:**
use one atomic operation (a `DELETE ... RETURNING`, Redis `GETDEL`, a lock), not a
read followed by a delete.

```php
interface CredentialStore
{
    public function findById(string $id): ?StoredCredential;
    public function findByUserHandle(string $userHandle): array;
    public function save(StoredCredential $credential): void;              // throws on a duplicate ID
    public function updateAfterAuthentication(string $id, int $signCount, string $lastUsedAt): void;
    public function flagCloned(string $id, string $clonedAt): void;
    public function delete(string $id): void;
}
```

`web-auth/webauthn-lib` v5 removed `PublicKeyCredentialSourceRepository`
entirely — lookup is the caller's job now, which is why this interface exists.

Ship-ready implementations: `Support\InMemoryChallengeStore` /
`Support\InMemoryCredentialStore` (one process; tests and scripts), and
`Laravel\CacheChallengeStore` / `Laravel\EloquentCredentialStore`.

`CacheChallengeStore` redeems each challenge exactly once on Laravel's redis,
database, memcached, dynamodb, file, failover, array and apc drivers, and on any
other store that provides locks. The storage, session and octane drivers have no
atomic operation, so it refuses them, with the reason, on the first passkey
request. Point `PASSKEYS_CACHE_STORE` at another store if your default is one of
those.

### Origins resolved at run time

`$origins` may be a `Closure` instead of a list. It is called on **every**
verification, and every list it returns is validated with exactly the rules a
static list gets at construction: https, or http only on `localhost` and
`*.localhost`; no IP-address hosts; the RP ID must be the host or a registrable
suffix of it. A value the constructor would refuse is refused at verification
too, every time, as an `InvalidArgumentException` (a configuration error, never
a `PasskeyException` a client sees), and no validator is built.

```php
$rp = new RelyingParty('localhost', 'My Desktop App',
    fn (): array => ["http://localhost:{$localServer->port()}"]);

// Or swap the allow-list on a live instance. A fixed list is validated now,
// and a refused one leaves the previous configuration in place.
$rp->setOrigins(['http://localhost:51234']);
$rp->setOrigins($settings->origins(...));
```

A `Closure` rather than any `callable` on purpose: a two-string origin list can
also be a callable array. Wrap a method with first-class callable syntax. In
Laravel, call `setOrigins()` on the `RelyingParty` singleton from a service
provider's `boot()` (config files cannot hold closures once cached). The
resolver must never read the request being verified.

### Desktop apps: one user, one credential per device

A desktop app usually has exactly one account. The shape that works:

- **One user handle**: 32 random bytes minted once, on first run, kept in the
  app's settings. Never a username, a machine id or anything from the OS
  account.
- **One credential per enrolled device**: this laptop's platform authenticator,
  a phone over hybrid, a security key. Each is its own credential under the one
  handle; `excludeCredentials` stops the same authenticator enrolling twice, and
  losing a device means revoking one credential, not resetting the account.
- **RP ID `localhost`** (or a `*.localhost` name) with the local server's origin
  from a resolver, because the port is often chosen at launch. Never an IP
  literal: browsers refuse `127.0.0.1` as an RP ID, so it is refused here.
- **Sign in with the discoverable flow** (`startAuthentication()` with no
  handle): with one account there is nothing to type.
- **Persist the credential store** in the app's own database or settings file;
  `InMemoryChallengeStore` is fine for a single local process.

### Login certificates

**Optional, and off unless you turn them on.** When a ceremony succeeds, the
server can build a *login certificate*: a canonical record of the ceremony plus
whatever claims your app supplies, and a token that is the SHA-256 of that
record. Log the token with the request, store the certificate in an audit
table, and check either against the other later.

```php
use FancyPasskeys\{IssuedLoginCertificate, LoginCertificate, LoginCertificates};

$server = new PasskeyServer($rp, PasskeyPolicy::default(), $challenges, $credentials,
    certificates: new LoginCertificates(
        claims: fn (array $subject): array => ['app' => 'desktop'],          // host-wide defaults
        deliver: function (IssuedLoginCertificate $issued) use ($audit): void {
            $audit->insert(['token' => $issued->token, 'certificate' => $issued->canonical]);
        },
    ),
);

$result = $server->finishAuthentication($state, $response, [
    'ip' => $request->ip(), 'requestId' => $request->header('X-Request-Id'),
]);
$result['certificate']?->token;    // "fplc_v1_2a5e10b3..."

LoginCertificate::verify($storedCanonicalJson, $token);   // true | false, never throws
```

In Laravel, set `PASSKEYS_CERTIFICATES=true` and listen for
`FancyPasskeys\Laravel\Events\PasskeyCertificateIssued`. Claims default to the
request's `ip`, `userAgent` and `X-Request-Id`; name an invokable class in
`passkeys.certificates.claims` to choose your own. The package stores nothing.

The v1 certificate, its canonical bytes and its token are identical in PHP and
Node: the canonical form is change-council's canonical JSON (keys sorted at
every depth, lists in order, no whitespace, slashes and non-ASCII unescaped),
and `tests/fixtures/login-certificate/vectors.json` is shared with the Node
twin. The token is `fplc_v1_` + 64 lowercase hex characters of SHA-256 over
those bytes. Each certificate carries a 16-byte random nonce, so identical
sign-ins never share a token and a token cannot be reversed by guessing an IP
and a time.

**Read a stored certificate back as JSON objects**, not an associative array:
`json_decode($json, false)`, or pass the JSON string to `verify()`. An
associative decode turns a nested empty object into a list, which has
different bytes. (A top-level empty `claims` is handled, since it is always an
object by schema.)

**What a token is not.** It is a hash, not a signature: anyone holding a
certificate can compute its token. A match proves the record and token belong
together, not who wrote them, and a token is never proof of a session.

**No secrets in a certificate.** Do not put passwords, tokens, cookies, API
keys, session ids or any credential in the claims. As a backstop, keys that look
sensitive are stripped at any depth and reported in `$issued->stripped`. The
match ignores case and punctuation: any key containing `password`, `passwd`,
`secret`, `token`, `apikey`, `authorization`, `cookie`, `privatekey`,
`sessionid` or `recoverycode`, and any key that is exactly `otp`, `totp`, `pin`,
`pwd`, `cvv`, `ssn`, `session` or `auth`. That catches the obvious names; it
does not make a credential safe under any other name.

**Claim values** must have one canonical form in both runtimes, so issuing
throws `InvalidArgumentException` for floats (send them as strings), integers
beyond 2^53-1, keys that are not printable ASCII or are all digits, objects
other than `stdClass`, and invalid UTF-8.

---

## Security defaults

Every row is a decision with a rationale and a test — not an option you are
expected to discover.

| Decision | Default | Why |
|---|---|---|
| **Challenge size** | 32 CSPRNG bytes | Never a timestamp, counter, or hash of user data. |
| **Challenge lifetime** | 300 s | Longer than the 60 s browser timeout so a slow but legitimate ceremony is not punished; short enough that a leaked options blob is worthless. |
| **Challenge use** | **Single**, consumed by `pull()` | Read-and-delete in one operation, *before* verification. Read-then-verify-then-delete makes a captured valid response replayable forever, and nothing reports it. |
| **Whose registration it is** | The account signed in at the end must be the one that started | Otherwise a passkey is stored on somebody else's account. |
| **Cross-origin frames** | Refused (`origin_not_allowed`) | Browsers only report one when your page runs in an iframe on another origin. See "Running inside an iframe". |
| **Challenge key** | An opaque random `state` handle | Keying the store by the challenge itself lets anyone who observed one options payload probe for it. |
| **Ceremony binding** | Enforced | A registration challenge cannot be redeemed at the login endpoint. |
| **Origins** | Exact-match allow-list | No wildcards, no regex, no "ends with". The request's own `Origin` header is never used to derive the expected value — that is checking the attacker's claim against itself. |
| **Subdomains** | **Off** | `*.example.com` is opt-in and reviewed. |
| **RP ID** | Explicit config, validated at construction | Never taken from the request. An attacker-supplied RP ID mints credentials for a domain you do not control. |
| **Credential-ID uniqueness** | **Unique index**, plus an app check | The app check races; the index does not. Rejected across **all** users — re-pointing an existing credential ID at a new account is account takeover. |
| **`excludeCredentials`** | Every credential the user holds | The authenticator refuses the duplicate before the network round-trip. |
| **User handle** | 32 random bytes, minted lazily | **Never the primary key, never the email.** Every authenticator the user enrols stores a copy, so a sequential internal ID leaks to every device. |
| **User verification** | `preferred` | Set `required` when passkeys are the sole factor. The returned UV flag is enforced by the library. |
| **Resident key** | `preferred` | `required` consumes a scarce storage slot on hardware keys. |
| **Attestation** | `none` | See "Not in scope". |
| **Counter policy** | `reject` | See below. |
| **Transport** | POST, CSRF-protected, `Cache-Control: no-store` | The package does not exempt itself from CSRF. |
| **Storage encoding** | base64url **text**, not binary blobs | Mirroring across two runtimes and three databases with binary columns is where encoding bugs live. |

### The signature counter, specifically

The counter is a monotonic per-credential value that some authenticators
increment on each assertion. Its only purpose is **clone detection**: two
devices holding the same private key eventually produce a counter that goes
backwards.

- **Both counters zero → accepted.** Most synced passkey providers (iCloud
  Keychain, Google Password Manager) do not implement counters and always send
  0. A strict `new > stored` rule rejects the majority of real passkeys in the
  world. This is `web-auth`'s own behaviour and we do not tighten it.
- **Otherwise the new counter must be strictly greater.** Equal counts as a
  regression.
- **On regression the default policy is `reject`:** the login fails **and** the
  credential is stamped with `cloned_at` and a `PasskeyCloneDetected` event.
  Failing the login without recording it loses the signal forever — the next
  attempt from the real device advances the counter and the evidence is gone.
- **The new counter is persisted on every successful assertion, including when
  it is 0.** Not persisting it is the most common silent defeat of the whole
  mechanism: the stored value never advances, so every comparison is against 0
  and the check can never fire.
- `counter_policy` accepts `reject` (default), `log-only` (login succeeds, the
  credential is still flagged), and `ignore` — **`ignore` disables clone
  detection**, in those words, because an option named "ignore" reads as
  harmless.

### Errors and what they do and do not reveal

**Three codes are true internally and redacted on the wire.** Each one answers a
question about a credential this server holds, for a caller who has not
authenticated:

| Internal code | What it would reveal | On the wire |
|---|---|---|
| `unknown_credential` | "no such credential here" | `verification_failed` |
| `user_handle_mismatch` | "it exists, but not for this account" | `verification_failed` |
| `counter_regressed` | "it exists and we think it was cloned" | `verification_failed` |

All four share one status (401) and one message, so there is nothing left to
compare. Matching messages alone would not have been enough: `code` is the field
a client branches on, and a distinct code is just as good an oracle as a
distinct message.

`PasskeyException::$errorCode` keeps the **precise** value, so your logs,
listeners and metrics still see the real answer — a clone detection still stamps
`cloned_at` and still fires `PasskeyCloneDetected`. Only `toArray()` redacts.
Tell the user about a suspected clone through a channel that has actually
identified them; a login error is readable by a stranger.

The upstream library message — which names the failed check — is kept as the
exception's `previous` for your logs and never crosses the wire.

One honest caveat:
- Only `counter_regressed` and `user_handle_mismatch` are mapped from specific
  library exceptions. Wrong origin, wrong RP ID hash, missing user presence,
  missing user verification and a bad signature all collapse to
  `verification_failed` on this backend. The Node twin can distinguish some of
  these; this one deliberately does not.

### User enumeration

The discoverable flow, the default, takes no username, so there is nothing to
enumerate. Prefer it. When `POST /passkeys/login/options` does get an email:

- **Every email gets the same answer.** `allowCredentials` is empty and the browser
  offers the passkeys it has. Apart from the random `state` and `challenge` (and
  Laravel's own cookies), the response is identical for an unknown email and for
  an account with no, one or many passkeys.
- **Only that account can finish.** A sign-in started for one email never signs
  in as somebody else, whether or not the email has an account.
- **The same one query runs for every email**, and none for its passkeys.

Without Laravel, pass the typed name whether or not you know it:

```php
$server->within(
    new CeremonyContext(username: $email),
    fn () => $server->startAuthentication($user?->passkeyHandle),   // null when unknown
);
```

A handle without a `username` lists that account's passkeys, so keep that for an
account the caller is already signed in to.

**Older security keys.** A key that cannot store passkeys only answers when the
server lists its credential. If your users have such keys, set
`PASSKEYS_LIST_CREDENTIALS_FOR_USERNAME=true` (or `listCredentialsForUsername: true`
on `PasskeyServer`). **Anybody can then type an email and see whether it has
passkeys**, how many, and of what kind. Leave it off unless you need it.

**Timing is not covered.** A database can take longer to find an account than to
find none. Keep the endpoint rate-limited.

### Running inside an iframe

A ceremony in a cross-origin iframe is refused unless you list the sites that may
embed you: `PASSKEYS_TOP_ORIGINS=https://partner.example` (or `topOrigins` on
`RelyingParty`). A page on another subdomain counts as another origin. Some
browsers do not say which site framed the page; with a list set, those are
accepted. Send a `Content-Security-Policy: frame-ancestors` header as well.

### Binding a ceremony to the browser session (optional)

`PASSKEYS_BIND_TO_SESSION=true` makes a ceremony finish only in the browser
session it started in; anything else is `challenge_not_found`. Off by default. The
passkey routes need a session (the `web` middleware has one), and a
`ChallengeStore` of your own must keep `ChallengeRecord::$session`. Without
Laravel, pass `session` in the `CeremonyContext` of all four calls.

---

## Wire contract

Both backends emit these payloads, byte for byte, for the same inputs. That is
the whole reason the pair exists: one React surface, either backend.

The options payloads are the W3C `…JSON` shapes — base64url `challenge`,
`user.id` and descriptor `id` fields — i.e. exactly what
`@simplewebauthn/browser` accepts without transformation.
`FancyPasskeys\Support\WireFormat` normalises `web-auth`'s serializer output to
match: it adds `authenticatorSelection.requireResidentKey`,
`extensions.credProps`, and an empty `hints` list, which are the three places
the two libraries differ.

`PasskeySummaryJSON` — the only credential shape that crosses the wire. Note
what is absent: the public key and the sign counter.

```json
{ "id": "base64url", "name": "MacBook Touch ID", "createdAt": "ISO-8601",
  "lastUsedAt": "ISO-8601|null", "transports": ["internal", "hybrid"],
  "backedUp": true, "aaguid": "uuid", "clonedAt": null }
```

`PasskeyErrorCode` (shared, closed set):
`challenge_expired` · `challenge_not_found` · `challenge_type_mismatch` ·
`origin_not_allowed` · `rp_id_mismatch` · `unknown_credential` ·
`credential_already_registered` · `counter_regressed` ·
`user_verification_required` · `user_handle_mismatch` · `verification_failed` ·
`invalid_response` · `not_supported`

`tests/WireParityTest.php` asserts this package's output against fixtures in
`tests/fixtures/wire/`, generated from the real `@simplewebauthn/server`; the
Node repo asserts against the same files. Change a wire shape here and you
change it there, in the same session, or the pair quietly stops being a pair.

---

## Not in scope for v1

Each of these is a real feature. Shipping a gesture at one is worse than not
shipping it.

- **Attestation trust decisions / FIDO MDS.** `attestation: 'none'` is the
  default and the only fully-supported mode. `direct` can be requested and the
  statement **is parsed and stored** — but **no trust decision is made from
  it**, now or anywhere in this package. Meaningful attestation verification
  needs the FIDO Metadata Service, certificate-chain validation and a revocation
  story; half-doing it produces a system that *looks* like it verifies device
  provenance and does not.
- **Enterprise attestation**, and any authenticator allow/deny list by AAGUID.
- **Passkey-only signup.** Creating an account from a registration ceremony with
  no prior user needs a provisioning policy, email verification and an
  anti-abuse story that belong to the app. Enrollment here happens on an
  already-authenticated user.
- **Account recovery.** If an app makes passkeys the sole factor and a user
  loses every device, recovery is application policy. Fortify's recovery codes
  remain the suggested path; we do not invent a second one.
- **Conditional create** (silent enrollment during a password login). The
  browser API exists; the UX and consent question is not settled, so it is not
  wired.
- **Multi-tenant / per-request RP IDs.** One RP ID per app instance.
- **Non-Laravel framework bridges.** The core is framework-free and usable
  directly; only Laravel gets a first-class bridge.
- **Cross-device linking specifics.** The browser handles hybrid transport; we
  expose the `transports` hints and nothing more.

---

## License

MIT.
