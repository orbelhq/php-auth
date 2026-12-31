<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\Otps\OtpSent;
use Orbel\SignIn\Otps\SendEmailOtp;
use Orbel\SignIn\Otps\SendEmailOtpInput;

/**
 * For a project that sends its codes by email and by SMS.
 *
 * @internal
 */
final readonly class SendOtp
{
    public function __construct(private SendEmailOtp $byEmail, private SendSmsOtp $bySms) {}

    public function run(Caller $caller, SendOtpInput $input): OtpSent
    {
        return match (true) {
            $input->email === '' && $input->phone === '' => throw AuthProblem::contactRequired(),
            $input->phone === '' => $this->byEmail->run($caller, self::email($input->email)),
            $input->email === '' => $this->bySms->run($caller, self::phone($input->phone)),
            default => throw AuthProblem::twoContacts(),
        };
    }

    private static function email(string $email): SendEmailOtpInput
    {
        $input = new SendEmailOtpInput();
        $input->email = $email;

        return $input;
    }

    private static function phone(string $phone): SendSmsOtpInput
    {
        $input = new SendSmsOtpInput();
        $input->phone = $phone;

        return $input;
    }
}
