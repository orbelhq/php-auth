<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\SignIn\Emails\EmailChange;
use Orbel\SignIn\Emails\EmailReplacedNotification;
use Orbel\SignIn\Otps\OtpNotification;

/**
 * The actions that a route of the project can name, and what they send. They need no line.
 *
 * @internal
 */
final readonly class AuthObjects
{
    public function __construct(private AuthServices $services) {}

    /** @return array<class-string, object> */
    public function all(): array
    {
        return [...$this->ofPasswords(), ...$this->ofEmails(), OtpNotification::class => $this->notification()];
    }

    /** @return array<class-string, object> */
    private function ofPasswords(): array
    {
        return [
            ForgotPassword::class => new ForgotPassword($this->services->sender, $this->services->users),
            ResetPassword::class => new ResetPassword(
                $this->services->core->transaction,
                $this->services->check,
                $this->services->otps,
                $this->services->users,
                $this->services->core->sessionsFor(ResetPassword::class),
            ),
            ChangePassword::class => new ChangePassword(
                $this->services->core->transaction,
                $this->services->users,
                $this->services->core->sessionsFor(ChangePassword::class),
                $this->services->core->callers,
            ),
        ];
    }

    /** @return array<class-string, object> */
    private function ofEmails(): array
    {
        $change = new EmailChange(
            $this->services->core->transaction,
            $this->services->otps,
            $this->services->users,
            $this->services->core->sessionsFor(ConfirmEmail::class),
            $this->services->core->outbox,
        );

        return [
            ChangeEmail::class => new ChangeEmail($this->services->sender, $this->services->users),
            ConfirmEmail::class => new ConfirmEmail($this->services->check, $change),
            EmailReplacedNotification::class => new EmailReplacedNotification(
                $this->services->core->transaction,
                $this->services->settings->service,
            ),
        ];
    }

    private function notification(): OtpNotification
    {
        return new OtpNotification(
            $this->services->core->transaction,
            $this->services->codes,
            $this->services->users,
            $this->services->settings->service,
        );
    }
}
