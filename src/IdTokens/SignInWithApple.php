<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use SensitiveParameter;

/** @internal */
final readonly class SignInWithApple
{
    public function __construct(private ProviderSignIn $signIn, private AppleTokens $tokens) {}

    public function run(
        Caller $caller,
        Identity $identity,
        #[SensitiveParameter]
        SignInWithIdTokenInput $input,
    ): NewSession|NextStep {
        $answer = $this->signIn->run($caller, $identity, $input->deviceName);
        $this->tokens->ask($identity, $input->authorizationCode);

        return $answer;
    }
}
