<?php

declare(strict_types=1);

namespace FancyPasskeys\Tests\Support;

use Illuminate\Cache\DatabaseStore;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Filesystem\Filesystem;
use PDO;

/** Laravel's own file and database cache stores, on a path several processes share. */
final class SharedCache
{
    public static function open(string $driver, string $path): Repository
    {
        if ($driver === 'file') {
            return new Repository(new FileStore(new Filesystem(), $path . '/files'));
        }

        $pdo = new PDO('sqlite:' . $path . '/cache.sqlite', options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $pdo->exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 20000;');
        // The cache table alone: an app may not have Laravel's cache_locks table.
        $pdo->exec('CREATE TABLE IF NOT EXISTS cache (key VARCHAR(255) PRIMARY KEY, value TEXT, expiration INTEGER)');

        return new Repository(new DatabaseStore(new SQLiteConnection($pdo), 'cache'));
    }
}
