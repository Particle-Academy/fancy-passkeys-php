<?php

declare(strict_types=1);

namespace FancyPasskeys;

/** Current host identity for calls inside PasskeyServer::within(). */
final readonly class CeremonyContext
{
    /** The handle of the account signed in now, when finishing registration. */
    public function __construct(public ?string $userHandle = null) {}
}
