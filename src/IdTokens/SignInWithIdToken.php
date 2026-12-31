<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use SensitiveParameter;

/** Google and Apple count for one proof: nobody knows how the person signed in there (J31). */
final readonly class SignInWithIdToken
{
    /** @internal */
    public function __construct(
        private IdTokenCheck $check,
        private SignInWithGoogle $google,
        private SignInWithApple $apple,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] SignInWithIdTokenInput $input): NewSession|NextStep
    {
        $identity = $this->check->check($caller, $input->idToken);

        return match ($identity->provider) {
            IdentityProvider::Google => $this->google->run($caller, $identity, $input),
            IdentityProvider::Apple => $this->apple->run($caller, $identity, $input),
        };
    }
}
