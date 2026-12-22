<?php

declare(strict_types=1);

namespace FancyPasskeys\Laravel;

use FancyPasskeys\CeremonyType;
use FancyPasskeys\ChallengeRecord;
use FancyPasskeys\Contracts\ChallengeStore;
use Closure;
use Illuminate\Cache\ApcStore;
use Illuminate\Cache\DatabaseStore;
use Illuminate\Cache\FileStore;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Repository;
use InvalidArgumentException;
use Throwable;

/**
 * Challenges in the cache, keyed by the opaque `state` handle.
 *
 * A challenge is redeemed once, also when several requests try at the same
 * moment: `pull()` first claims it with an operation the cache driver makes
 * atomic. The cache's own pull is a read and then a delete, which two requests
 * can both get through.
 *
 * Works on the array, file, database, redis, memcached, dynamodb, failover and
 * apc drivers, and on any other store that provides locks. A store with no atomic
 * operation is refused when this is made.
 *
 * Do not point this at the `array` driver in production: it is per-process, so
 * the worker that finishes the ceremony is usually not the one that started it.
 */
final readonly class CacheChallengeStore implements ChallengeStore
{
    public function __construct(
        private Repository $cache,
        private string $prefix = 'passkeys:challenge:',
    ) {
        $store = $cache->getStore();

        if (! $store instanceof LockProvider && ! $store instanceof DatabaseStore && ! $store instanceof ApcStore) {
            throw new InvalidArgumentException(sprintf(
                'Passkey challenges need a cache store that can redeem each one exactly once, and %s has no atomic '
                . 'operation. Set PASSKEYS_CACHE_STORE to a redis, database, memcached, dynamodb or file store.',
                $store::class,
            ));
        }
    }

    public function put(string $handle, ChallengeRecord $record): void
    {
        $ttl = (int) ceil(($record->expiresAt - $this->nowMs()) / 1000);

        if ($ttl <= 0) {
            return;
        }

        $this->cache->put($this->prefix . $handle, [
            'challenge' => $record->challenge,
            'type' => $record->type->value,
            'userHandle' => $record->userHandle,
            'expiresAt' => $record->expiresAt,
            'session' => $record->session,
        ], $ttl);
    }

    public function pull(string $handle): ?ChallengeRecord
    {
        $key = $this->prefix . $handle;
        $payload = $this->cache->get($key);

        if (! is_array($payload)) {
            return null;
        }

        // The claim outlives the challenge, so a request that stalls right here
        // cannot let a second one in.
        $lifetime = (int) ceil(max(0, (int) ($payload['expiresAt'] ?? 0) - $this->nowMs()) / 1000) + 60;
        $release = $this->claim($key . ':claim', $lifetime);

        if ($release === null) {
            return null;
        }

        // Read again: whoever held the claim before us has deleted the challenge.
        $payload = $this->cache->get($key);

        if (! is_array($payload)) {
            $release();

            return null;
        }

        // Keep the claim when the challenge could not be deleted.
        if ($this->cache->forget($key)) {
            $release();
        }

        $type = CeremonyType::tryFrom((string) ($payload['type'] ?? ''));

        if ($type === null) {
            return null;
        }

        $record = new ChallengeRecord(
            (string) ($payload['challenge'] ?? ''),
            $type,
            isset($payload['userHandle']) ? (string) $payload['userHandle'] : null,
            (int) ($payload['expiresAt'] ?? 0),
            isset($payload['session']) ? (string) $payload['session'] : null,
        );

        return $record->isExpired($this->nowMs()) ? null : $record;
    }

    /**
     * Take `$key` for one request only. Returns how to give it back, or null when
     * another request has it.
     *
     * @return (Closure(): mixed)|null
     */
    private function claim(string $key, int $seconds): ?Closure
    {
        $store = $this->cache->getStore();

        if ($store instanceof DatabaseStore) {
            // An insert on the cache table's primary key. Its locks are atomic too,
            // but need a `cache_locks` table the app may not have.
            return $this->cache->add($key, 1, $seconds) ? fn (): bool => $this->cache->forget($key) : null;
        }

        if ($store instanceof ApcStore) {
            return apcu_add($store->getPrefix() . $key, 1, $seconds) ? fn (): bool => $this->cache->forget($key) : null;
        }

        /** @var LockProvider $store */
        $lock = $store->lock($key, $seconds);

        try {
            return $lock->get() ? $lock->release(...) : null;
        } catch (Throwable $e) {
            // On Windows, opening a claim file that its holder is just deleting
            // fails. The holder has redeemed the challenge by then. Any other
            // store that throws has a problem the app must see.
            return $store instanceof FileStore ? null : throw $e;
        }
    }

    private function nowMs(): int
    {
        return (int) (microtime(true) * 1000);
    }
}
