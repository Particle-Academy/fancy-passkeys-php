<?php

declare(strict_types=1);

use FancyPasskeys\Contracts\CredentialStore;
use FancyPasskeys\PasskeyErrorCode;
use FancyPasskeys\PasskeyException;
use FancyPasskeys\PasskeyUser;
use FancyPasskeys\StoredCredential;
use FancyPasskeys\Support\Base64Url;
use FancyPasskeys\Support\InMemoryCredentialStore;
use FancyPasskeys\Tests\Support\SoftwareAuthenticator;

function overwritingCredentialStore(StoredCredential $existing): CredentialStore
{
    // Deliberately permissive: the server must refuse before calling save().
    return new class($existing) implements CredentialStore
    {
        private InMemoryCredentialStore $inner;

        public int $writes = 0;

        public function __construct(StoredCredential $existing)
        {
            $this->inner = new InMemoryCredentialStore([$existing]);
        }

        public function findById(string $id): ?StoredCredential
        {
            return $this->inner->findById($id);
        }

        public function findByUserHandle(string $userHandle): array
        {
            return $this->inner->findByUserHandle($userHandle);
        }

        public function save(StoredCredential $credential): void
        {
            $this->writes++;
            $this->inner->delete($credential->id);
            $this->inner->save($credential);
        }

        public function updateAfterAuthentication(string $id, int $signCount, string $lastUsedAt): void
        {
            $this->inner->updateAfterAuthentication($id, $signCount, $lastUsedAt);
        }

        public function flagCloned(string $id, string $clonedAt): void
        {
            $this->inner->flagCloned($id, $clonedAt);
        }

        public function delete(string $id): void
        {
            $this->inner->delete($id);
        }
    };
}

it('keeps another account unchanged when the verified registration ID differs from the response ID', function (): void {
    $device = new SoftwareAuthenticator('existing-credential');
    $existing = makeStoredCredential($device->credentialId(), BOB_HANDLE, 12);
    $store = overwritingCredentialStore($existing);
    $server = makePasskeyServer(credentialStore: $store);
    $start = $server->startRegistration(new PasskeyUser(ALICE_HANDLE, 'example', 'Example'));
    $response = $device->register($start['publicKey']['challenge'], reportedId: Base64Url::encode('unused-credential'));
    $code = null;
    try {
        $server->finishRegistration($start['state'], $response);
    } catch (PasskeyException $exception) {
        $code = $exception->errorCode;
    }

    expect($store->findById($existing->id))->toBe($existing)
        ->and($store->writes)->toBe(0)
        ->and($store->findByUserHandle(ALICE_HANDLE))->toBe([])
        ->and($code)->toBe(PasskeyErrorCode::VerificationFailed);
});

it('still saves a verified matching registration ID without changing another account', function (): void {
    $existing = makeStoredCredential(Base64Url::encode('existing-credential'), BOB_HANDLE, 12);
    $store = overwritingCredentialStore($existing);
    $server = makePasskeyServer(credentialStore: $store);
    $device = new SoftwareAuthenticator('new-credential');
    $start = $server->startRegistration(new PasskeyUser(ALICE_HANDLE, 'example', 'Example'));
    $result = $server->finishRegistration($start['state'], $device->register($start['publicKey']['challenge']));

    expect($result['credential']->id)->toBe($device->credentialId())
        ->and($result['credential']->userHandle)->toBe(ALICE_HANDLE)
        ->and($store->findById($existing->id))->toBe($existing)
        ->and($store->writes)->toBe(1);
});
