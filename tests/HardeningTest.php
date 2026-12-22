<?php

declare(strict_types=1);

use FancyPasskeys\CeremonyContext;
use FancyPasskeys\ChallengeRecord;
use FancyPasskeys\Contracts\ChallengeStore;
use FancyPasskeys\PasskeyErrorCode;
use FancyPasskeys\PasskeyPolicy;
use FancyPasskeys\PasskeyServer;
use FancyPasskeys\PasskeyUser;
use FancyPasskeys\RelyingParty;
use FancyPasskeys\Support\Base64Url;
use FancyPasskeys\Support\InMemoryChallengeStore;
use FancyPasskeys\Support\InMemoryCredentialStore;
use FancyPasskeys\Tests\Support\SoftwareAuthenticator;

/*
 * The same rules for an app that uses PasskeyServer without Laravel.
 * tests/Laravel/HardeningTest.php runs them through the routes.
 */

function hardeningServer(?InMemoryCredentialStore $credentials = null, ?ChallengeStore $challenges = null, ?string $decoyKey = null): PasskeyServer
{
    return new PasskeyServer(
        testRelyingParty(),
        PasskeyPolicy::default(),
        $challenges ?? new InMemoryChallengeStore(),
        $credentials ?? new InMemoryCredentialStore(),
        decoyKey: $decoyKey,
    );
}

it('refuses a registration whose attested credential ID is not the one the response names', function () {
    $credentials = new InMemoryCredentialStore();
    $server = hardeningServer($credentials);
    $device = new SoftwareAuthenticator('attested-credential');
    $started = $server->startRegistration(new PasskeyUser(ALICE_HANDLE, 'alice', 'Alice'));

    $code = errorCodeOf(fn () => $server->finishRegistration(
        $started['state'],
        $device->register($started['publicKey']['challenge'], reportedId: Base64Url::encode('another-id')),
    ));

    expect($code)->toBe(PasskeyErrorCode::VerificationFailed);
    expect($credentials->findByUserHandle(ALICE_HANDLE))->toBe([]);
});

it('checks the signed-in account only inside within(), and forgets it afterwards', function () {
    $server = hardeningServer();
    $finish = function (string $id, ?string $signedIn) use ($server): string {
        $started = $server->startRegistration(new PasskeyUser(ALICE_HANDLE, 'alice', 'Alice'));
        $response = (new SoftwareAuthenticator($id))->register($started['publicKey']['challenge']);

        return $server->within(
            new CeremonyContext(userHandle: $signedIn),
            fn () => $server->finishRegistration($started['state'], $response),
        )['credential']->userHandle;
    };

    expect(errorCodeOf(fn () => $finish('one', BOB_HANDLE)))->toBe(PasskeyErrorCode::UserHandleMismatch);
    expect($finish('two', ALICE_HANDLE))->toBe(ALICE_HANDLE);
    expect($finish('three', null))->toBe(ALICE_HANDLE);

    // The refusal does not leave Bob behind for a call outside within().
    expect(errorCodeOf(fn () => $finish('four', BOB_HANDLE)))->toBe(PasskeyErrorCode::UserHandleMismatch);
    $started = $server->startRegistration(new PasskeyUser(ALICE_HANDLE, 'alice', 'Alice'));
    $response = (new SoftwareAuthenticator('five'))->register($started['publicKey']['challenge']);
    expect($server->finishRegistration($started['state'], $response)['credential']->userHandle)->toBe(ALICE_HANDLE);
});

it('needs a decoy key of 32 bytes for sign-in by username', function () {
    $start = fn (PasskeyServer $server) => $server->within(
        new CeremonyContext(username: 'nobody'),
        fn () => $server->startAuthentication(),
    );

    expect(fn () => $start(hardeningServer()))->toThrow(LogicException::class, 'decoyKey');
    expect(fn () => hardeningServer(decoyKey: 'short'))->toThrow(InvalidArgumentException::class);
    expect($start(hardeningServer(decoyKey: str_repeat('k', 32)))['publicKey']['allowCredentials'])->not->toBe([]);
});

it('fails closed when a store drops the session binding, and when the session is empty', function () {
    $store = new class () implements ChallengeStore {
        /** @var list<ChallengeRecord> */
        public array $records = [];

        public function put(string $handle, ChallengeRecord $record): void
        {
            $this->records[] = $record;
        }

        public function pull(string $handle): ?ChallengeRecord
        {
            $record = $this->records[0];

            return new ChallengeRecord($record->challenge, $record->type, $record->userHandle, $record->expiresAt);
        }
    };
    $server = hardeningServer(challenges: $store);
    $here = new CeremonyContext(session: 'session-one');
    $started = $server->within($here, fn () => $server->startAuthentication());

    expect(errorCodeOf(fn () => $server->within($here, fn () => $server->finishAuthentication($started['state'], []))))
        ->toBe(PasskeyErrorCode::ChallengeNotFound);
    // A digest, never the session itself.
    expect($store->records[0]->session)->toMatch('/^[A-Za-z0-9_-]{43}$/');
    expect(fn () => $server->within(new CeremonyContext(session: ''), fn () => $server->startAuthentication()))
        ->toThrow(InvalidArgumentException::class);
});

it('refuses a top origin that is not an exact https origin', function (mixed $topOrigin) {
    expect(fn () => new RelyingParty('example.com', 'Example App', ['https://example.com'], false, [$topOrigin]))
        ->toThrow(InvalidArgumentException::class, 'Top origin');
})->with(['partner.example', 'http://partner.example', 'https://partner.example/page', 'https://partner.example/', 'https://', '', 7]);

it('accepts an exact https top origin', function () {
    $list = ['https://partner.example', 'https://partner.example:8443'];

    expect((new RelyingParty('example.com', 'Example App', ['https://example.com'], false, $list))->topOrigins)->toBe($list);
});
