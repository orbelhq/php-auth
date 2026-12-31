<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use Orbel\Application\Caller;
use Orbel\Security\SignIn\SecondProofs;
use Orbel\Security\UserProvider;
use SensitiveParameter;

/**
 * For a user who gave the first proof, and has no application yet.
 *
 * @internal
 */
final readonly class AddAuthenticator
{
    public function __construct(
        private SecondProofs $secondProofs,
        private Authenticators $authenticators,
        private UserProvider $users,
        private string $service,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] AddAuthenticatorInput $input): NewAuthenticator
    {
        $this->authenticators->lock($this->userWhoEnrolls($caller, $input));

        // The team can end this sign in while this request waits.
        $userId = $this->userWhoEnrolls($caller, $input);
        $secret = Totp::newSecret();
        $uri = Totp::uri($secret, $this->service, $this->users->getEmail($userId) ?? $userId);

        return new NewAuthenticator(
            $this->authenticators->add($userId, $secret),
            Totp::text($secret),
            $uri,
            $this->authenticators->replaceRecoveryCodes($userId),
        );
    }

    private function userWhoEnrolls(Caller $caller, #[SensitiveParameter] AddAuthenticatorInput $input): string
    {
        return $this->secondProofs->userWhoEnrolls($input->mfaToken, $input->enrollmentCode, $caller->now);
    }
}
