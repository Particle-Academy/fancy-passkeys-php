<?php

declare(strict_types=1);
use FancyPasskeys\Laravel\CacheChallengeStore;
use FancyPasskeys\Tests\Support\SharedCache;

/*
 * One of several processes that redeem the same challenges at the same moment.
 * Run by ChallengeRedemptionTest: php redeem-worker.php <driver> <path> <count> <start>
 *
 * `start` is a Unix time in milliseconds. Challenge N is redeemed at start + 4N,
 * so every process tries each one together. Prints the ones this process got.
 */

require __DIR__.'/../../vendor/autoload.php';

// As in a Laravel app, where a warning is an exception.
set_error_handler(static fn (int $level, string $message, string $file, int $line) => error_reporting() & $level
    ? throw new ErrorException($message, 0, $level, $file, $line)
    : false);

[, $driver, $path, $count, $start] = $argv;

$store = new CacheChallengeStore(SharedCache::open($driver, $path));
$redeemed = [];

for ($index = 0; $index < (int) $count; $index++) {
    while (microtime(true) * 1000 < (int) $start + 4 * $index) {
        // Busy on purpose: sleeping would let the processes drift apart.
    }
    if ($store->pull('challenge-'.$index) !== null) {
        $redeemed[] = $index;
    }
}

echo json_encode($redeemed);
