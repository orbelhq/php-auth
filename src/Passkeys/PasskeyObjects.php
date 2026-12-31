<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\SignIn\AuthServices;

/** @internal */
final readonly class PasskeyObjects
{
    private Passkeys $passkeys;

    private PasskeyRequests $requests;

    private PasskeyCheck $check;

    public function __construct(private AuthServices $services)
    {
        $site = $services->settings->passkeySite();
        $format = new PasskeyFormat();
        $challenges = new PasskeyChallenges($services->core->transaction);
        $secondProofs = $services->core->secondProofs;
        $this->passkeys = new Passkeys(
            $services->core->transaction,
            $services->core->reads,
            isMfaAsked: $secondProofs !== null,
            isExempted: $secondProofs?->mfa->isAskedAfter(SignInWithPasskey::class) === false,
        );
        $this->requests = new PasskeyRequests($challenges, $format, $site);
        $this->check = new PasskeyCheck($challenges, $this->passkeys, new PasskeyVerifier($site, $format), $format);
    }

    /** @return array<class-string, object> */
    public function all(): array
    {
        return [
            CreatePasskeyRegistration::class => new CreatePasskeyRegistration(
                $this->requests,
                $this->passkeys,
                $this->services->users,
                $this->services->phones(),
            ),
            AddPasskey::class => new AddPasskey(
                $this->services->core->transaction,
                $this->check,
                $this->passkeys,
                $this->services->core->project->sessionsFor(AddPasskey::class),
            ),
            ListPasskeys::class => new ListPasskeys($this->passkeys),
            RemovePasskey::class => new RemovePasskey($this->passkeys),
            CreatePasskeyChallenge::class => new CreatePasskeyChallenge($this->requests),
            SignInWithPasskey::class => $this->signIn(),
        ];
    }

    private function signIn(): SignInWithPasskey
    {
        return new SignInWithPasskey(
            $this->services->core->transaction,
            $this->check,
            $this->passkeys,
            $this->services->users,
            $this->services->core->project->sessionsFor(SignInWithPasskey::class),
        );
    }
}
