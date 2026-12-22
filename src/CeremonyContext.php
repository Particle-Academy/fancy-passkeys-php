<?php

declare(strict_types=1);

namespace FancyPasskeys;

/**
 * What the app knows about the request a ceremony call belongs to.
 *
 * Give it with {@see PasskeyServer::within()}. The Laravel controllers do.
 */
final readonly class CeremonyContext
{
    /**
     * @param  string|null  $userHandle  Finishing a registration: the handle of the
     *                                   account signed in NOW. A registration that
     *                                   another account started is then refused.
     * @param  string|null  $username  Starting a sign-in: the email or username an
     *                                 anonymous caller typed, whether or not you know
     *                                 it. Every name then gets the same answer,
     *                                 and only that account can finish. The text
     *                                 itself is not used or stored.
     * @param  string|null  $session  Opt-in, for all four calls: text that identifies
     *                                the caller's browser session. A ceremony then
     *                                finishes only in the session it started in. Only
     *                                a digest is stored, in `ChallengeRecord::$session`.
     */
    public function __construct(
        public ?string $userHandle = null,
        public ?string $username = null,
        public ?string $session = null,
    ) {
    }
}
