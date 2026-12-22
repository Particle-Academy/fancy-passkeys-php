<?php

declare(strict_types=1);

namespace FancyPasskeys\Support;

use InvalidArgumentException;
use SensitiveParameter;

/**
 * Made-up passkeys for sign-in by username.
 *
 * An unknown name, and an account without passkeys, are answered with entries
 * shaped like real ones that stay the same for that name, because real ones stay
 * the same too. They come from a keyed hash of the name: without the key nobody
 * can tell them from real ones, and with the same key every process gives the
 * same answer.
 */
final readonly class Decoys
{
    private const MIN_KEY_BYTES = 32;

    public function __construct(#[SensitiveParameter] private string $key)
    {
        if (strlen($key) < self::MIN_KEY_BYTES) {
            throw new InvalidArgumentException(
                sprintf('The decoy key must be at least %d secret random bytes.', self::MIN_KEY_BYTES)
            );
        }
    }

    /** The handle an unknown name is bound to. No account has it. */
    public function handle(string $username): string
    {
        return Base64Url::encode(substr($this->hash('handle', $username), 0, 32));
    }

    /** @return list<string> Raw credential IDs: one for most names, two for some. */
    public function credentialIds(string $username): array
    {
        $shape = $this->hash('shape', $username);
        $ids = [];

        for ($index = 0; $index < (ord($shape[0]) < 64 ? 2 : 1); $index++) {
            $ids[] = substr($this->hash('credential ' . $index, $username), 0, [16, 20, 32][ord($shape[1 + $index]) % 3]);
        }

        return $ids;
    }

    private function hash(string $purpose, string $username): string
    {
        $name = trim($username);
        $name = function_exists('mb_strtolower') ? mb_strtolower($name, 'UTF-8') : strtolower($name);

        return hash_hmac('sha512', $purpose . "\0" . $name, $this->key, true);
    }
}
