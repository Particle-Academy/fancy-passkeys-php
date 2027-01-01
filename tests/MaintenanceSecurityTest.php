<?php

declare(strict_types=1);

use Composer\Semver\Semver;
use FancyPasskeys\CeremonyType;
use FancyPasskeys\ChallengeRecord;
use FancyPasskeys\Laravel\CacheChallengeStore;
use FancyPasskeys\PasskeyErrorCode;
use FancyPasskeys\Support\Base64Url;
use FancyPasskeys\Tests\Support\Ceremony;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;

function maintenanceAccountContext(\FancyPasskeys\PasskeyServer $server, ?string $handle, Closure $callback): mixed
{
    // Exercise the same old call on the released package, which has no context wrapper.
    return method_exists($server, 'within')
        ? $server->within(new \FancyPasskeys\CeremonyContext(userHandle: $handle), $callback)
        : $callback();
}

it('excludes the affected decoder releases without imposing a new framework floor', function (): void {
    $manifest = json_decode(file_get_contents(__DIR__.'/../composer.json'), true, flags: JSON_THROW_ON_ERROR);
    $conflict = $manifest['conflict']['spomky-labs/cbor-php'] ?? null;
    expect($conflict)->toBeString();
    foreach (['3.4.0', '3.4.4', '3.5.0', '3.5.1'] as $version) {
        expect(Semver::satisfies($version, $conflict))->toBeTrue();
    }
    foreach (['3.3.0', '3.4.5', '3.5.2', '3.6.0'] as $version) {
        expect(Semver::satisfies($version, $conflict))->toBeFalse();
    }
    expect($manifest['require']['php'])->toBe('^8.2')
        ->and($manifest['conflict']['laravel/framework'] ?? null)->toBeNull();
});

it('allows just one cache redemption when a second request overlaps deletion', function (): void {
    $backend = new class extends ArrayStore
    {
        public ?Closure $duringForget = null;

        public function forget($key)
        {
            if ($this->duringForget !== null && ! str_ends_with($key, ':claim')) {
                $callback = $this->duringForget;
                $this->duringForget = null;
                $callback();
            }

            return parent::forget($key);
        }
    };
    $cache = new Repository($backend);
    $first = new CacheChallengeStore($cache);
    $second = new CacheChallengeStore($cache);
    $first->put('example-state', new ChallengeRecord('Y2hhbGxlbmdl', CeremonyType::Authentication, null, (int) (microtime(true) * 1000) + 60000));
    $other = null;
    $backend->duringForget = function () use ($second, &$other): void {
        $other = $second->pull('example-state');
    };
    expect($first->pull('example-state'))->not->toBeNull()
        ->and($other)->toBeNull()
        ->and($first->pull('example-state'))->toBeNull();
});

it('refuses a cross-origin authentication frame before it can change a credential', function (array $extra): void {
    $credential = makeStoredCredential('Y3JlZC1hbGljZQ', ALICE_HANDLE);
    $server = makePasskeyServer([$credential]);
    $options = $server->startAuthentication(ALICE_HANDLE);
    $response = Ceremony::authenticationResponse($options['publicKey']['challenge'], Base64Url::decode($credential->id), ALICE_HANDLE, overrides: $extra);
    expect(errorCodeOf(fn () => $server->finishAuthentication($options['state'], $response)))->toBe(PasskeyErrorCode::OriginNotAllowed);
})->with([
    'cross origin flag' => [['crossOrigin' => true]],
    'named top origin' => [['crossOrigin' => true, 'topOrigin' => 'https://embed.example.com']],
    'contradictory top origin' => [['crossOrigin' => false, 'topOrigin' => 'https://embed.example.com']],
]);

it('refuses a cross-origin registration frame before storing it', function (): void {
    $server = makePasskeyServer();
    $options = $server->startRegistration(new \FancyPasskeys\PasskeyUser(ALICE_HANDLE, 'example', 'Example'));
    $response = Ceremony::registrationResponse($options['publicKey']['challenge'], 'example-id', overrides: ['crossOrigin' => true]);
    expect(errorCodeOf(fn () => $server->finishRegistration($options['state'], $response)))->toBe(PasskeyErrorCode::OriginNotAllowed);
});

it('refuses a registration finished in a different signed-in account', function (): void {
    $server = makePasskeyServer();
    $options = $server->startRegistration(new \FancyPasskeys\PasskeyUser(ALICE_HANDLE, 'example', 'Example'));
    $response = Ceremony::registrationResponse($options['publicKey']['challenge'], 'example-id');
    expect(errorCodeOf(fn () => maintenanceAccountContext($server, BOB_HANDLE, fn () => $server->finishRegistration($options['state'], $response))))
        ->toBe(PasskeyErrorCode::UserHandleMismatch);
});

it('keeps the legacy core call when no current account is supplied', function (): void {
    $server = makePasskeyServer();
    $options = $server->startRegistration(new \FancyPasskeys\PasskeyUser(ALICE_HANDLE, 'example', 'Example'));
    $response = Ceremony::registrationResponse($options['publicKey']['challenge'], 'example-id');
    expect(errorCodeOf(fn () => $server->finishRegistration($options['state'], $response)))
        ->toBe(PasskeyErrorCode::VerificationFailed);
});

it('restores the previous account context after a refused call', function (): void {
    $server = makePasskeyServer();
    $start = fn () => $server->startRegistration(new \FancyPasskeys\PasskeyUser(ALICE_HANDLE, 'example', 'Example'));
    $first = $start();
    $response = Ceremony::registrationResponse($first['publicKey']['challenge'], 'example-id');
    expect(errorCodeOf(fn () => maintenanceAccountContext($server, BOB_HANDLE, fn () => $server->finishRegistration($first['state'], $response))))
        ->toBe(PasskeyErrorCode::UserHandleMismatch);
    $second = $start();
    $response = Ceremony::registrationResponse($second['publicKey']['challenge'], 'example-id');
    expect(errorCodeOf(fn () => $server->finishRegistration($second['state'], $response)))->toBe(PasskeyErrorCode::VerificationFailed);
});

it('preserves the legacy registration discovery setting and listed core flow', function (): void {
    $credential = makeStoredCredential('Y3JlZC1hbGljZQ', ALICE_HANDLE);
    $server = makePasskeyServer([$credential]);
    $options = $server->startRegistration(new \FancyPasskeys\PasskeyUser(ALICE_HANDLE, 'example', 'Example'));
    expect($options['publicKey']['authenticatorSelection']['residentKey'])->toBe('preferred')
        ->and($server->startAuthentication(ALICE_HANDLE)['publicKey']['allowCredentials'])->toHaveCount(1);
});
