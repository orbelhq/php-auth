<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Closure;
use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\SignIn\AuthProblem;
use SensitiveParameter;

/**
 * Says whether a passkey is right. All its refusals are the same (J46).
 *
 * @internal
 */
final readonly class PasskeyCheck
{
    public function __construct(
        private PasskeyChallenges $challenges,
        private Passkeys $passkeys,
        private PasskeyVerifier $verifier,
        private PasskeyFormat $format,
    ) {}

    public function checkNew(Caller $caller, #[SensitiveParameter] AddPasskeyInput $input): NewCredential
    {
        return self::refusingAlike($caller, function () use ($caller, $input): NewCredential {
            $challenge = $this->challenges->take($input->id, $caller->id, $caller->now);
            $credential = $this->verifier->read($input->credential);
            $record = $this->verifier->checkNew($credential, $challenge, $caller->id);

            return new NewCredential(
                NewCredential::hashOf($record->publicKeyCredentialId),
                $this->format->write($record),
            );
        });
    }

    public function check(Caller $caller, #[SensitiveParameter] SignInWithPasskeyInput $input): PasskeyUse
    {
        return self::refusingAlike($caller, function () use ($caller, $input): PasskeyUse {
            $challenge = $this->challenges->take($input->id, PasskeyChallenges::ANYBODY, $caller->now);
            $credential = $this->verifier->read($input->credential);
            $passkey = $this->passkeys->find(NewCredential::hashOf($credential->rawId));
            $known = $this->format->readRecord($passkey->record);
            $record = $this->verifier->check($credential, $challenge, $known);

            return new PasskeyUse($passkey, $this->format->write($record));
        });
    }

    /**
     * @template T
     * @param Closure(): T $check
     * @return T
     */
    private static function refusingAlike(Caller $caller, Closure $check): mixed
    {
        try {
            return $check();
        } catch (PasskeyRefused $refused) {
            Log::warn('authn_login_fail', 'Somebody gave a wrong passkey', [
                'client.address' => $caller->address,
                'error.type' => ($refused->getPrevious() ?? $refused)::class,
            ]);

            throw AuthProblem::wrongPasskey();
        }
    }
}
