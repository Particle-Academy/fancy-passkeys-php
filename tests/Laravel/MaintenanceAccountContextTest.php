<?php

declare(strict_types=1);

use FancyPasskeys\Laravel\PasskeyManager;
use FancyPasskeys\PasskeyServer;
use FancyPasskeys\StoredCredential;
use FancyPasskeys\Tests\Laravel\TestUser;

final readonly class MaintenanceRecordingManager extends PasskeyManager
{
    public function __construct(PasskeyServer $server, private object $probe, private StoredCredential $credential)
    {
        parent::__construct($server);
    }

    public function finishRegistration(string $state, array|string $response, ?string $name = null): array
    {
        $server = $this->server();
        $context = property_exists($server, 'context') ? (new ReflectionProperty($server, 'context'))->getValue($server) : null;
        $this->probe->handle = $context?->userHandle;

        return ['credential' => $this->credential, 'summary' => $this->credential->toSummary()];
    }
}

it('passes the current signed-in account through a host manager override', function (): void {
    $user = TestUser::create(['name' => 'Example', 'email' => 'example@example.com', 'password' => 'irrelevant']);
    $handle = $user->passkeyUserHandle();
    $probe = (object) ['handle' => null];
    $manager = new MaintenanceRecordingManager(makePasskeyServer(), $probe, makeStoredCredential('ZXhhbXBsZQ', $handle));
    app()->instance(PasskeyManager::class, $manager);
    config()->set('passkeys.routes.limiter', null);
    $this->actingAs($user)->postJson('/passkeys/register', ['state' => 'example', 'response' => ['id' => 'ZXhhbXBsZQ']])->assertCreated();
    expect($probe->handle)->toBe($handle);
});
