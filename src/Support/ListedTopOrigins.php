<?php

declare(strict_types=1);

namespace FancyPasskeys\Support;

use Webauthn\CeremonyStep\TopOriginValidator;
use Webauthn\Exception\AuthenticatorResponseVerificationException;

/** Tells web-auth which sites may frame a ceremony: the relying party's own list. */
final readonly class ListedTopOrigins implements TopOriginValidator
{
    /** @param list<string> $topOrigins */
    public function __construct(private array $topOrigins)
    {
    }

    public function validate(string $topOrigin): void
    {
        if (! in_array($topOrigin, $this->topOrigins, true)) {
            throw AuthenticatorResponseVerificationException::create('The top origin is not allowed.');
        }
    }
}
