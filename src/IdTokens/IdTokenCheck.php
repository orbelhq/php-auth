<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;
use Orbel\Http\Message\Problem;
use Orbel\Observability\Log;
use Orbel\SignIn\AuthProblem;
use SensitiveParameter;

/**
 * All its refusals are the same.
 *
 * @internal
 */
final readonly class IdTokenCheck
{
    public function __construct(private IdTokenVerifier $verifier, private Nonces $nonces) {}

    /** Outside of a transaction: the keys can come from Google or Apple. `finish()` comes next. */
    public function check(Caller $caller, #[SensitiveParameter] string $token): Identity
    {
        try {
            return $this->verifier->check($token, $caller->now);
        } catch (IdTokenRefused $refused) {
            throw self::refusal($caller, $refused);
        }
    }

    /** Inside of the transaction that does what the token is for: it serves once. */
    public function finish(Caller $caller, Identity $identity): void
    {
        if (!$this->nonces->take($identity->nonce, $caller->now)) {
            throw self::refusal($caller, new IdTokenRefused('This nonce is unknown, too old, or served already.'));
        }
    }

    private static function refusal(Caller $caller, IdTokenRefused $refused): Problem
    {
        Log::warn('authn_login_fail', 'Somebody gave a wrong ID token', [
            'client.address' => $caller->address,
            'error.type' => ($refused->getPrevious() ?? $refused)::class,
        ]);

        return AuthProblem::wrongIdToken();
    }
}
