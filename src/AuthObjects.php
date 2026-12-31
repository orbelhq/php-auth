<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;
use Orbel\Package\Services;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Emails\EmailChange;
use Orbel\SignIn\Emails\EmailReplacedNotification;
use Orbel\SignIn\Otps\OtpCheck;
use Orbel\SignIn\Otps\OtpCodes;
use Orbel\SignIn\Otps\OtpLimits;
use Orbel\SignIn\Otps\OtpNotification;
use Orbel\SignIn\Otps\Otps;
use Orbel\SignIn\Otps\OtpSender;
use Orbel\SignIn\Otps\SendOtp;
use Orbel\SignIn\Otps\SignInWithEmailOtp;

/**
 * Builds the actions with what the core lends.
 *
 * @internal
 */
final readonly class AuthObjects
{
    private Otps $otps;

    private OtpCodes $codes;

    private OtpCheck $check;

    private OtpSender $sender;

    private UserProvider $users;

    public function __construct(private Services $core, private AuthSettings $settings)
    {
        $this->otps = new Otps($core->transaction);
        $this->codes = new OtpCodes($settings->keys);
        $this->check = new OtpCheck($this->otps, $this->codes);
        $limits = new OtpLimits($core->counter, $settings->otpsPerIp);
        $this->sender = new OtpSender($core->transaction, $this->otps, $limits, $core->outbox);
        $this->users = $core->ownObjectOf(UserProvider::class, 'J64') ?? throw new LogicException(
            'The package auth needs the class of this project that implements UserProvider, in Infrastructure/. '
            . 'Run: orbel add auth (J64)',
        );
    }

    /** @return array<class-string, object> */
    public function all(): array
    {
        return [...$this->withACode(), ...$this->ofPasswords(), ...$this->ofEmails()];
    }

    /** @return array<class-string, object> */
    private function withACode(): array
    {
        return [
            SendOtp::class => new SendOtp($this->sender, $this->users),
            SignInWithEmailOtp::class => new SignInWithEmailOtp(
                $this->core->transaction,
                $this->check,
                $this->otps,
                $this->users,
                $this->core->sessionsFor(SignInWithEmailOtp::class),
            ),
            OtpNotification::class => new OtpNotification(
                $this->core->transaction,
                $this->codes,
                $this->users,
                $this->settings->service,
            ),
        ];
    }

    /** @return array<class-string, object> */
    private function ofPasswords(): array
    {
        return [
            ForgotPassword::class => new ForgotPassword($this->sender, $this->users),
            ResetPassword::class => new ResetPassword(
                $this->core->transaction,
                $this->check,
                $this->otps,
                $this->users,
                $this->core->sessionsFor(ResetPassword::class),
            ),
            ChangePassword::class => new ChangePassword(
                $this->core->transaction,
                $this->users,
                $this->core->sessionsFor(ChangePassword::class),
                $this->core->callers,
            ),
        ];
    }

    /** @return array<class-string, object> */
    private function ofEmails(): array
    {
        $change = new EmailChange(
            $this->core->transaction,
            $this->otps,
            $this->users,
            $this->core->sessionsFor(ConfirmEmail::class),
            $this->core->outbox,
        );

        return [
            ChangeEmail::class => new ChangeEmail($this->sender, $this->users),
            ConfirmEmail::class => new ConfirmEmail($this->check, $change),
            EmailReplacedNotification::class => new EmailReplacedNotification(
                $this->core->transaction,
                $this->settings->service,
            ),
        ];
    }
}
