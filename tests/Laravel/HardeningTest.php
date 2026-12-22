<?php

declare(strict_types=1);

use FancyPasskeys\Laravel\EloquentCredentialStore;
use FancyPasskeys\Laravel\Events\PasskeyRegistered;
use FancyPasskeys\Laravel\Models\PasskeyCredential;
use FancyPasskeys\Laravel\PasskeyManager;
use FancyPasskeys\PasskeyServer;
use FancyPasskeys\Support\Base64Url;
use FancyPasskeys\Tests\Laravel\TestUser;
use FancyPasskeys\Tests\Support\SoftwareAuthenticator;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;

/*
 * Whole ceremonies through the real routes and the real web-auth/webauthn-lib.
 * Each of these is about what a caller can observe or change.
 */

function hardeningUser(string $name): TestUser
{
    return TestUser::create(['name' => $name, 'email' => $name . '@example.com', 'password' => 'irrelevant']);
}

function hardeningDevice(string $id, ?TestUser $owner = null, int $count = 20): SoftwareAuthenticator
{
    $device = new SoftwareAuthenticator($id, 'localhost', 'http://localhost', $count);

    if ($owner !== null) {
        PasskeyCredential::create([
            'user_id' => $owner->getKey(),
            'credential_id' => $device->credentialId(),
            'public_key' => Base64Url::encode($device->coseKey()),
            'user_handle' => $owner->passkeyUserHandle(),
            'sign_count' => $count,
            'transports' => ['internal'],
            'aaguid' => '00000000-0000-0000-0000-000000000000',
            'attestation_format' => 'none',
            'uv_initialized' => true,
        ]);
    }

    return $device;
}

/** What a client sees of an answer. */
function seen(TestResponse $response): array
{
    return [$response->status(), $response->json()];
}

/** @return array{state: string, publicKey: array<string, mixed>} */
function loginOptions(?string $email = null): array
{
    return test()->postJson('/passkeys/login/options', $email === null ? [] : ['email' => $email])->assertOk()->json();
}

function login(string $state, mixed $response): TestResponse
{
    return test()->postJson('/passkeys/login', ['state' => $state, 'response' => $response]);
}

const REFUSED = [401, ['error' => ['code' => 'verification_failed', 'message' => 'That passkey could not be verified.']]];

beforeEach(function () {
    config()->set('passkeys.routes.limiter', null);
    $this->withoutMiddleware(Illuminate\Routing\Middleware\ThrottleRequests::class);

    // Ada has a passkey. Grace has an account without one. Nobody else exists.
    $this->ada = hardeningUser('ada');
    $this->grace = hardeningUser('grace');
    $this->device = hardeningDevice('ada-device-credential', $this->ada);
});

it('changes no stored state for a forged assertion, whatever count it reports', function () {
    $before = DB::table('passkey_credentials')->get()->toArray();
    $options = loginOptions();

    $answer = login($options['state'], $this->device->assert(
        $options['publicKey']['challenge'],
        $this->ada->passkeyUserHandle(),
        count: 1,
        forged: true,
    ));

    expect(seen($answer))->toBe(REFUSED);
    expect(DB::table('passkey_credentials')->get()->toArray())->toEqual($before);
});

it('answers a failed sign-in the same for a known and an unknown credential', function (array $with, ?Closure $mutate = null) {
    config()->set('passkeys.policy.user_verification', 'required');
    $stranger = hardeningDevice('never-enrolled-device');
    $answers = [];

    foreach ([$this->device, $stranger] as $device) {
        $options = loginOptions();
        $response = $device->assert($options['publicKey']['challenge'], ...['userHandle' => $this->ada->passkeyUserHandle(), ...$with]);
        $answers[] = seen(login($options['state'], $mutate === null ? $response : $mutate($response)));
    }

    expect($answers[0])->toBe($answers[1]);
    expect($answers[0][0])->toBeGreaterThanOrEqual(400)->toBeLessThan(500);
    $this->assertGuest();
})->with([
    'a forged signature' => [['forged' => true]],
    'a low sign count' => [['count' => 1]],
    'another RP ID' => [['rpId' => 'other.example']],
    'no user verification when it is required' => [['userVerified' => false]],
    'another origin' => [['clientData' => ['origin' => 'https://other.example']]],
    'another ceremony type' => [['clientData' => ['type' => 'webauthn.create']]],
    'another challenge' => [['clientData' => ['challenge' => 'AAAA']]],
    'another user handle' => [['userHandle' => 'YW5vdGhlci1oYW5kbGU']],
    'no user handle' => [['userHandle' => null]],
    'a cross-origin frame' => [['clientData' => ['crossOrigin' => true]]],
    'a cross-origin frame that names its top origin' => [['clientData' => ['crossOrigin' => true, 'topOrigin' => 'https://other.example']]],
    'a different rawId' => [[], static fn (array $r): array => ['rawId' => 'AAAA'] + $r],
    'another credential type' => [[], static fn (array $r): array => ['type' => 'password'] + $r],
    'short authenticator data' => [[], static fn (array $r): array => ['response' => ['authenticatorData' => 'AAAA'] + $r['response']] + $r],
]);

describe('sign-in by email', function () {
    // Every account kind a stranger might try to tell apart, by email: the length
    // of each credential ID in bytes, and its transports.
    $accounts = [
        'none' => [],
        'one-small' => [[16, ['internal']]],
        'one-key' => [[64, ['usb']]],
        'many' => [[20, ['hybrid', 'internal']], [32, []], [64, ['usb', 'nfc']], [128, ['ble']]],
    ];
    $emails = ['none@example.com', 'one-small@example.com', 'one-key@example.com', 'many@example.com', 'grace@example.com', 'nobody@example.com'];

    beforeEach(function () use ($accounts) {
        $this->people = $this->devices = [];

        foreach ($accounts as $name => $keys) {
            $this->people[$name] = $user = hardeningUser($name);
            $user->passkeyUserHandle();
            $this->devices[$name] = [];

            foreach ($keys as $index => [$bytes, $transports]) {
                $device = hardeningDevice(substr(str_pad($index . $name, $bytes, 'x'), 0, $bytes), $user);
                PasskeyCredential::where('credential_id', $device->credentialId())->firstOrFail()->update(['transports' => $transports]);
                $this->devices[$name][] = $device;
            }
        }
    });

    /** The whole answer as text, with only the two random values and the cookies taken out. */
    $answerTo = function (array $body): string {
        $answer = test()->postJson('/passkeys/login/options', $body);
        ['state' => $state, 'publicKey' => ['challenge' => $challenge]] = $answer->json();
        expect([$state, $challenge])->each->toMatch('/^[A-Za-z0-9_-]{43}$/');

        $headers = $answer->headers->all();
        unset($headers['set-cookie'], $headers['date']);

        return $answer->status() . json_encode($headers) . str_replace([$state, $challenge], ['<state>', '<challenge>'], $answer->getContent());
    };

    it('answers every email with the same bytes, in every process', function () use ($emails, $answerTo) {
        $expected = '{"state":"<state>","publicKey":{"challenge":"<challenge>","timeout":60000,"rpId":"localhost","allowCredentials":[],"userVerification":"preferred"}}';
        $first = $answerTo([]);
        expect($first)->toStartWith('200{')->toEndWith($expected);

        foreach (['base64:' . base64_encode(random_bytes(32)), config('app.key')] as $key) {
            config()->set('app.key', $key);
            $this->app->forgetInstance(PasskeyManager::class);
            $this->app->forgetInstance(PasskeyServer::class);

            foreach ($emails as $email) {
                expect($answerTo(['email' => $email]))->toBe($first, $email);
            }
        }
    });

    it('runs the same query for every email, and none for passkeys', function () use ($emails) {
        foreach ($emails as $email) {
            DB::flushQueryLog();
            DB::enableQueryLog();
            loginOptions($email);
            $queries[] = array_column(DB::getQueryLog(), 'query');
        }

        expect($queries[0])->toHaveCount(1);
        expect($queries[0][0])->not->toContain('passkey_credentials');
        expect(array_unique($queries, SORT_REGULAR))->toHaveCount(1);
    });

    it('refuses another person\'s valid passkey the same way for every email', function (bool $listing) use ($emails) {
        config()->set('passkeys.list_credentials_for_username', $listing);
        $mallory = hardeningUser('mallory');
        $device = hardeningDevice('mallory-device-credential', $mallory);

        foreach ($emails as $email) {
            $options = loginOptions($email);
            $answer = login($options['state'], $device->assert($options['publicKey']['challenge'], $mallory->passkeyUserHandle()));
            expect(seen($answer))->toBe(REFUSED, $email);
        }

        $this->assertGuest();
    })->with(['nothing listed' => false, 'passkeys listed' => true]);

    it('signs the owner in with any of the account\'s passkeys, and still needs no email', function () {
        foreach ($this->devices as $name => $devices) {
            foreach ($devices as $device) {
                foreach ([$name . '@example.com', null] as $index => $email) {
                    $options = loginOptions($email);

                    login($options['state'], $device->assert($options['publicKey']['challenge'], $this->people[$name]->passkeyUserHandle(), count: 21 + $index))
                        ->assertOk()
                        ->assertJsonPath('user.email', $name . '@example.com');
                }
            }
        }
    });

    it('lists the account\'s passkeys only when the app asks for that', function () use ($accounts) {
        config()->set('passkeys.list_credentials_for_username', true);

        foreach ($accounts as $name => $keys) {
            $listed = [];

            foreach ($keys as $index => [, $transports]) {
                $listed[] = ['type' => 'public-key', 'id' => $this->devices[$name][$index]->credentialId()] + ($transports === [] ? [] : ['transports' => $transports]);
            }

            expect(loginOptions($name . '@example.com')['publicKey']['allowCredentials'])->toEqual($listed);
        }

        expect(loginOptions('nobody@example.com')['publicKey']['allowCredentials'])->toBe([]);

        // A key that needs the list does not report whose it is.
        $options = loginOptions('one-key@example.com');
        login($options['state'], $this->devices['one-key'][0]->assert($options['publicKey']['challenge'], null, count: 21))->assertOk();
    });

    it('leaves the list off in the published config', function () {
        expect((require __DIR__ . '/../../config/passkeys.php')['list_credentials_for_username'])->toBeFalse();
    });
});

describe('a registration', function () {
    it('is finished only by the account that started it', function () {
        Event::fake([PasskeyRegistered::class]);
        $device = hardeningDevice('new-device-credential', count: 0);
        $options = $this->actingAs($this->ada)->postJson('/passkeys/register/options')->assertOk()->json();

        $answer = $this->actingAs($this->grace)->postJson('/passkeys/register', [
            'state' => $options['state'],
            'response' => $device->register($options['publicKey']['challenge']),
        ]);

        expect(seen($answer))->toBe(REFUSED);
        expect((new EloquentCredentialStore())->findById($device->credentialId()))->toBeNull();
        Event::assertNotDispatched(PasskeyRegistered::class);
    });

    it('stores the passkey and fires the event for the account that started it', function () {
        Event::fake([PasskeyRegistered::class]);
        $device = hardeningDevice('new-device-credential', count: 0);
        $options = $this->actingAs($this->grace)->postJson('/passkeys/register/options')->assertOk()->json();

        $this->postJson('/passkeys/register', [
            'state' => $options['state'],
            'response' => $device->register($options['publicKey']['challenge']),
        ])->assertCreated();

        Event::assertDispatched(
            PasskeyRegistered::class,
            fn (PasskeyRegistered $event): bool => $event->user->is($this->grace)
                && $event->credential->userHandle === $this->grace->passkeyUserHandle(),
        );
    });

    it('still goes through a manager that overrides the ceremony with its old signature', function () {
        $manager = new readonly class ($this->app->make(PasskeyServer::class)) extends PasskeyManager {
            public function finishRegistration(string $state, array|string $response, ?string $name = null): array
            {
                return parent::finishRegistration($state, $response, 'renamed');
            }
        };
        $this->app->instance(PasskeyManager::class, $manager);

        foreach ([[$this->grace, 401], [$this->ada, 201]] as [$finisher, $status]) {
            $device = hardeningDevice('new-device-credential', count: 0);
            $options = $this->actingAs($this->ada)->postJson('/passkeys/register/options')->json();
            $answer = $this->actingAs($finisher)->postJson('/passkeys/register', [
                'state' => $options['state'],
                'response' => $device->register($options['publicKey']['challenge']),
            ]);
            $answer->assertStatus($status);
        }

        $answer->assertJsonPath('credential.name', 'renamed');
    });
});

it('answers a malformed body with a 4xx, never a 500', function () {
    $junk = [null, 7, 1.5, '', '!!', 'text with spaces', [], ['a' => 1], [[]], true, "\u{0}", str_repeat('A', 5000)];
    $id = $this->device->credentialId();
    $handle = $this->ada->passkeyUserHandle();

    foreach (['id', 'rawId', 'type', 'response', 'response.clientDataJSON', 'response.authenticatorData', 'response.signature', 'response.userHandle', 'clientExtensionResults'] as $path) {
        foreach ($junk as $value) {
            $options = loginOptions();
            $body = $this->device->assert($options['publicKey']['challenge'], $handle);
            data_set($body, $path, $value);
            $status = login($options['state'], $body)->status();
            // Some fields may be null or are not used, so the ceremony may still succeed.
            expect($status < 500)->toBeTrue($path . ' = ' . json_encode($value) . ' answered ' . $status);
        }
    }

    foreach (['id', 'rawId', 'type', 'response', 'response.clientDataJSON', 'response.attestationObject', 'response.transports', 'response.transports.0', 'clientExtensionResults'] as $path) {
        foreach ($junk as $index => $value) {
            $options = $this->actingAs($this->ada)->postJson('/passkeys/register/options')->json();
            $body = hardeningDevice('junk-credential-' . $path . $index, count: 0)->register($options['publicKey']['challenge']);
            data_set($body, $path, $value);
            $status = $this->postJson('/passkeys/register', ['state' => $options['state'], 'response' => $body])->status();
            expect($status < 500)->toBeTrue($path . ' = ' . json_encode($value) . ' answered ' . $status);
        }
    }

    foreach ($junk as $value) {
        expect($this->postJson('/passkeys/login', ['state' => $value, 'response' => ['id' => $id]])->status())->toBeLessThan(500);
        expect($this->postJson('/passkeys/login', ['state' => 'x', 'response' => $value])->status())->toBeLessThan(500);
        expect($this->postJson('/passkeys/login/options', ['email' => $value])->status())->toBeLessThan(500);
    }
});

it('answers Laravel\'s 422 when the outer body is malformed, and 400 from there on', function () {
    foreach ([['state' => 'x', 'response' => null], ['state' => 'x', 'response' => 'text'], ['response' => ['id' => 'AAAA']], ['state' => 7, 'response' => ['id' => 'AAAA']]] as $body) {
        foreach (['/passkeys/login', '/passkeys/register'] as $route) {
            $answer = $this->actingAs($this->ada)->postJson($route, $body);
            $answer->assertStatus(422);
            expect(array_keys($answer->json()))->toBe(['message', 'errors']);
        }
    }

    $this->postJson('/passkeys/login/options', ['email' => ['a']])->assertStatus(422);

    $options = loginOptions();
    expect(seen(login($options['state'], ['id' => 'AAAA'])))->toMatchArray([0 => 400])
        ->and(login(loginOptions()['state'], ['id' => 'AAAA'])->json('error.code'))->toBe('invalid_response');
});

describe('a cross-origin frame', function () {
    $top = 'https://partner.example';

    /** @return array{int, int} The statuses of a framed sign-in and a framed enrollment. */
    $framed = function (array $clientData): array {
        auth()->logout();
        $options = loginOptions();
        $signIn = login($options['state'], $this->device->assert(
            $options['publicKey']['challenge'],
            $this->ada->passkeyUserHandle(),
            $clientData,
        ));
        $options = $this->actingAs($this->ada)->postJson('/passkeys/register/options')->json();
        $device = hardeningDevice('framed-' . bin2hex(random_bytes(6)), count: 0);
        $enrollment = $this->postJson('/passkeys/register', [
            'state' => $options['state'],
            'response' => $device->register($options['publicKey']['challenge'], $clientData),
        ]);

        foreach ([$signIn, $enrollment] as $answer) {
            if ($answer->status() === 400) {
                $answer->assertJsonPath('error.code', 'origin_not_allowed');
            }
        }

        return [$signIn->status(), $enrollment->status()];
    };

    it('is refused by default', function () use ($framed, $top) {
        expect($framed->call($this, ['crossOrigin' => true]))->toBe([400, 400]);
        expect($framed->call($this, ['crossOrigin' => true, 'topOrigin' => $top]))->toBe([400, 400]);
        expect($framed->call($this, ['topOrigin' => $top]))->toBe([400, 400]);
        expect($framed->call($this, []))->toBe([200, 201]);
    });

    it('is accepted from a listed top origin, and from a browser that does not report one', function () use ($framed, $top) {
        config()->set('passkeys.rp.top_origins', [$top]);

        expect($framed->call($this, ['crossOrigin' => true]))->toBe([200, 201]);
        expect($framed->call($this, ['crossOrigin' => true, 'topOrigin' => $top]))->toBe([200, 201]);
        expect($framed->call($this, ['crossOrigin' => true, 'topOrigin' => 'https://other.example']))->toBe([400, 400]);
        expect($framed->call($this, []))->toBe([200, 201]);
    });
});

describe('binding a ceremony to the browser session (opt-in)', function () {
    // What a browser does: send its session cookie with every request.
    $from = fn (string $browser) => $this->withCredentials()
        ->withCookie(config('session.cookie'), str_pad($browser, 40, 'x'));

    /** @return array{int, int} The statuses of a sign-in and an enrollment that move from one browser to another. */
    $statuses = function (string $start, string $finish) use ($from): array {
        auth()->logout();
        $from->call($this, $start);
        $options = loginOptions();
        $from->call($this, $finish);
        $signIn = login($options['state'], $this->device->assert($options['publicKey']['challenge'], $this->ada->passkeyUserHandle()));

        $from->call($this, $start);
        $options = $this->actingAs($this->ada)->postJson('/passkeys/register/options')->assertOk()->json();
        $from->call($this, $finish);
        $enrollment = $this->postJson('/passkeys/register', [
            'state' => $options['state'],
            'response' => hardeningDevice('bound-' . bin2hex(random_bytes(6)), count: 0)->register($options['publicKey']['challenge']),
        ]);

        return [$signIn->status(), $enrollment->status()];
    };

    it('refuses a ceremony finished in another session, and accepts it in the same one', function () use ($statuses) {
        config()->set('passkeys.bind_to_session', true);

        expect($statuses->call($this, 'one', 'two'))->toBe([400, 400]);
        expect($statuses->call($this, 'one', 'one'))->toBe([200, 201]);
    });

    it('is off by default', function () use ($statuses) {
        expect($statuses->call($this, 'one', 'two'))->toBe([200, 201]);
    });
});
