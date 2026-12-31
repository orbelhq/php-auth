<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;
use Orbel\Composition\Package\Services;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Otps\ContactChange;
use Orbel\SignIn\Otps\OtpAccounts;
use Orbel\SignIn\Otps\OtpCheck;
use Orbel\SignIn\Otps\OtpCodes;
use Orbel\SignIn\Otps\OtpLimits;
use Orbel\SignIn\Otps\OtpOutbox;
use Orbel\SignIn\Otps\Otps;
use Orbel\SignIn\Otps\OtpSender;
use Orbel\SignIn\Otps\OtpSignIn;
use Orbel\SignIn\Phones\Phones;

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

    public OtpOutbox $outbox;

    public OtpSender $sender;

    public function __construct(
        public Services $core,
        public AuthSettings $settings,
        public SignInMethods $methods,
    ) {
        $this->users = $core->project->ownObjectOf(UserProvider::class, 'J64') ?? throw new LogicException(
            'The package auth needs the class of this project that implements UserProvider, in Infrastructure/. '
            . 'Run: orbel add auth (J64)',
        );
        $this->otps = new Otps($core->transaction);
        $this->codes = new OtpCodes($settings->keys());
        $this->check = new OtpCheck($this->otps, $this->codes);
        $limits = new OtpLimits($core->counter, $settings->otpsPerIp());
        $this->outbox = new OtpOutbox($this->otps, $core->outbox);
        $this->sender = new OtpSender($core->transaction, $limits, $this->outbox);
    }

    /** @return ?Phones null when the project sends no code by SMS */
    public function phones(): ?Phones
    {
        return $this->methods->has('smsOtp') ? new Phones($this->core->transaction) : null;
    }

    public function userCreator(): UserCreator
    {
        return $this->core->project->ownObjectOf(UserCreator::class, 'J64') ?? throw new LogicException(
            'createsAccount() needs the class of this project that implements UserCreator, in Infrastructure/. '
            . 'Write it, or delete createsAccount() in SignInMethods.php (J64)',
        );
    }

    /** @param class-string $action the one that the session names as its method */
    public function otpSignIn(string $action, OtpAccounts $accounts): OtpSignIn
    {
        return new OtpSignIn(
            $this->core->transaction,
            $this->check,
            $this->otps,
            $this->users,
            $accounts,
            $this->core->project->sessionsFor($action),
        );
    }

    /** @param class-string $action the one that ends the sessions */
    public function contactChange(string $action): ContactChange
    {
        return new ContactChange(
            $this->core->transaction,
            $this->check,
            $this->otps,
            $this->core->project->sessionsFor($action),
            $this->outbox,
        );
    }
}
