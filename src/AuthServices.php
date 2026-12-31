<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;
use Orbel\Package\Services;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Otps\OtpCheck;
use Orbel\SignIn\Otps\OtpCodes;
use Orbel\SignIn\Otps\OtpLimits;
use Orbel\SignIn\Otps\Otps;
use Orbel\SignIn\Otps\OtpSender;

/**
 * What several actions share, built with what the core lends.
 *
 * @internal
 */
final readonly class AuthServices
{
    public UserProvider $users;

    public Otps $otps;

    public OtpCodes $codes;

    public OtpCheck $check;

    public OtpSender $sender;

    public function __construct(public Services $core, public AuthSettings $settings)
    {
        $this->users = $core->ownObjectOf(UserProvider::class, 'J64') ?? throw new LogicException(
            'The package auth needs the class of this project that implements UserProvider, in Infrastructure/. '
            . 'Run: orbel add auth (J64)',
        );
        $this->otps = new Otps($core->transaction);
        $this->codes = new OtpCodes($settings->keys);
        $this->check = new OtpCheck($this->otps, $this->codes);
        $limits = new OtpLimits($core->counter, $settings->otpsPerIp);
        $this->sender = new OtpSender($core->transaction, $this->otps, $limits, $core->outbox);
    }
}
