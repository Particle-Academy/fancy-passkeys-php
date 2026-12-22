<?php

declare(strict_types=1);

use FancyPasskeys\CeremonyType;
use FancyPasskeys\ChallengeRecord;
use FancyPasskeys\Laravel\CacheChallengeStore;
use FancyPasskeys\Tests\Support\SharedCache;
use Illuminate\Cache\ArrayLock;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Cache\SessionStore;
use Illuminate\Cache\StorageStore;
use Illuminate\Filesystem\Filesystem;

/*
 * A challenge is redeemed once, also when several requests try at the same
 * moment. One process cannot show that, so these start real ones.
 */

const CHALLENGES = 250;
const WORKERS = 4;

function challengeRecord(): ChallengeRecord
{
    return new ChallengeRecord('Y2hhbGxlbmdl', CeremonyType::Authentication, null, (int) (microtime(true) * 1000) + 300_000);
}

function withTemporaryDirectory(Closure $callback): void
{
    $path = str_replace('\\', '/', sys_get_temp_dir()) . '/fancy-passkeys-' . bin2hex(random_bytes(6));
    mkdir($path . '/files', 0777, true);

    try {
        $callback($path);
    } finally {
        gc_collect_cycles();
        (new Filesystem())->deleteDirectory($path);
    }
}

it('redeems each challenge exactly once across processes', function (string $driver) {
    withTemporaryDirectory(function (string $path) use ($driver): void {
        $store = new CacheChallengeStore(SharedCache::open($driver, $path));

        for ($index = 0; $index < CHALLENGES; $index++) {
            $store->put('challenge-' . $index, challengeRecord());
        }

        $start = (int) (microtime(true) * 1000) + 2500;
        $workers = [];

        for ($worker = 0; $worker < WORKERS; $worker++) {
            $process = proc_open(
                [PHP_BINARY, '-d', 'display_errors=stderr', __DIR__ . '/Support/redeem-worker.php', $driver, $path, (string) CHALLENGES, (string) $start],
                [1 => ['pipe', 'w'], 2 => ['file', $path . '/errors-' . $worker, 'w']],
                $pipes,
            );
            $workers[] = [$process, $pipes[1]];
        }

        $redeemed = [];

        foreach ($workers as $worker => [$process, $pipe]) {
            $output = stream_get_contents($pipe);
            fclose($pipe);
            expect(proc_close($process))->toBe(0, $output . file_get_contents($path . '/errors-' . $worker));
            $redeemed = [...$redeemed, ...json_decode($output, true, flags: JSON_THROW_ON_ERROR)];
        }

        sort($redeemed);
        expect($redeemed)->toBe(range(0, CHALLENGES - 1));

        // Nothing is left behind, neither the challenge nor the claim on it.
        unset($store);
        $left = $driver === 'file'
            ? count((new Filesystem())->allFiles($path . '/files'))
            : (int) (new PDO('sqlite:' . $path . '/cache.sqlite'))->query('SELECT COUNT(*) FROM cache')->fetchColumn();
        expect($left)->toBe(0);
    });
})->with(['file', 'database']);

it('returns what was stored, once', function (Closure $cache) {
    withTemporaryDirectory(function (string $path) use ($cache): void {
        $store = new CacheChallengeStore($cache($path));
        $record = new ChallengeRecord('Y2hhbGxlbmdl', CeremonyType::Registration, 'aGFuZGxl', challengeRecord()->expiresAt, 'digest');
        $store->put('state', $record);

        expect($store->pull('state'))->toEqual($record);
        expect($store->pull('state'))->toBeNull();
        expect($store->pull('never-issued'))->toBeNull();
    });
})->with([
    'array' => [static fn (): Repository => new Repository(new ArrayStore())],
    'file' => [static fn (string $path): Repository => SharedCache::open('file', $path)],
    'database' => [static fn (string $path): Repository => SharedCache::open('database', $path)],
]);

it('lets one of two requests have the challenge, wherever they overlap', function (string $driver, int $afterRead) {
    withTemporaryDirectory(function (string $path) use ($driver, $afterRead): void {
        // The other request runs right after this one has read the record for the
        // first time (before its claim) or for the second (while it holds it).
        $cache = new class (SharedCache::open($driver, $path)->getStore()) extends Repository {
            public ?CacheChallengeStore $other = null;

            public int $afterRead = 0;

            public ?ChallengeRecord $taken = null;

            public function get($key, $default = null): mixed
            {
                $value = parent::get($key, $default);
                if (! str_ends_with((string) $key, ':claim') && $this->other !== null && --$this->afterRead === 0) {
                    $this->taken = $this->other->pull('state');
                }

                return $value;
            }
        };
        $store = new CacheChallengeStore($cache);
        $store->put('state', challengeRecord());
        $cache->afterRead = $afterRead;
        $cache->other = new CacheChallengeStore(SharedCache::open($driver, $path));

        $mine = $store->pull('state');

        expect($cache->afterRead)->toBeLessThanOrEqual(0);
        expect($mine === null)->toBe($afterRead === 1);
        expect($cache->taken === null)->toBe($afterRead === 2);
        $cache->other = null;
    });
})->with(['file', 'database'])->with(['before the claim' => 1, 'during the claim' => 2]);

it('gives nothing when the claim file cannot be opened, as on Windows while its holder deletes it', function () {
    withTemporaryDirectory(function (string $path): void {
        $store = new class (new Filesystem(), $path . '/files') extends FileStore {
            public function add($key, $value, $seconds): never
            {
                throw new ErrorException('fopen(): Failed to open stream: Permission denied');
            }
        };
        $challenges = new CacheChallengeStore(new Repository($store));
        $challenges->put('state', challengeRecord());

        expect($challenges->pull('state'))->toBeNull();
    });
});

it('does not hide a lock store that is broken', function () {
    $store = new class () extends ArrayStore {
        public function lock($name, $seconds = 0, $owner = null): ArrayLock
        {
            return new class ($this, $name, $seconds, $owner) extends ArrayLock {
                public function acquire(): never
                {
                    throw new RuntimeException('connection refused');
                }
            };
        }
    };
    $challenges = new CacheChallengeStore(new Repository($store));
    $challenges->put('state', challengeRecord());

    expect(fn () => $challenges->pull('state'))->toThrow(RuntimeException::class, 'connection refused');
});

it('refuses a cache store that cannot redeem atomically, when it is made', function (string $class) {
    $cache = new Repository((new ReflectionClass($class))->newInstanceWithoutConstructor());

    expect(fn () => new CacheChallengeStore($cache))->toThrow(InvalidArgumentException::class, 'PASSKEYS_CACHE_STORE');
})->with([StorageStore::class, SessionStore::class]);
