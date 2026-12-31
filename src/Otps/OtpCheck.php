<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\SignIn\AuthProblem;

/** @internal */
final readonly class OtpCheck
{
    public function __construct(private Otps $otps, private OtpCodes $codes) {}

    /** Outside of a transaction. `Otps::finish()` comes next, with what the code is for. */
    public function check(Caller $caller, ReceivedCode $received): OtpRequest
    {
        $request = $this->otps->countTry($received, $caller->now);

        if ($request === null || !$this->codes->isRight($received) || !$request->hasReceiver()) {
            Log::warn('authn_login_fail', 'Somebody gave a wrong code', ['client.address' => $caller->address]);

            throw AuthProblem::wrongCode();
        }

        return $request;
    }

    /** @return string the contact that the code proves, to nobody else than the caller who asked for it */
    public function checkOwn(Caller $caller, ReceivedCode $received): string
    {
        $request = $this->check($caller, $received);

        if ($request->userId !== $caller->id) {
            throw AuthProblem::wrongCode();
        }

        return $request->contact;
    }
}
