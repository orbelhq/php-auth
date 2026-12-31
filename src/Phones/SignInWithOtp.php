<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\Otps;
use Orbel\SignIn\Otps\SignInWithEmailOtp;
use Orbel\SignIn\Otps\SignInWithOtpInput;
use SensitiveParameter;

/**
 * For a project that sends its codes by email and by SMS: the request says where this one arrived.
 *
 * @internal
 */
final readonly class SignInWithOtp
{
    public function __construct(
        private Transaction $transaction,
        private SignInWithEmailOtp $byEmail,
        private SignInWithSmsOtp $bySms,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] SignInWithOtpInput $input): NewSession|NextStep
    {
        $find = fn(): ?OtpRequest => new Otps($this->transaction)->find($input->id);
        $isBySms = $this->transaction->run($find)?->purpose === OtpPurpose::SignInBySms;

        return $isBySms ? $this->bySms->run($caller, $input) : $this->byEmail->run($caller, $input);
    }
}
