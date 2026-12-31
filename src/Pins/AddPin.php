<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Application\Caller;
use Orbel\Security\Sessions;
use Orbel\SignIn\AuthProblem;
use SensitiveParameter;

/** @internal */
final readonly class AddPin
{
    private const string DIGITS_IN_ORDER = '0123456789';

    public function __construct(private Pins $pins, private Sessions $sessions) {}

    public function run(Caller $caller, #[SensitiveParameter] AddPinInput $input): NewPin
    {
        if (self::isWeak($input->pin)) {
            throw AuthProblem::weakPin();
        }

        $this->sessions->refuseEarlierRequest($caller);

        return $this->pins->add($caller->id, $input->pin);
    }

    private static function isWeak(#[SensitiveParameter] string $digits): bool
    {
        return preg_match('/\A[0-9]{4,8}\z/', $digits) !== 1
            || count_chars($digits, 3) === $digits[0]
            || str_contains(self::DIGITS_IN_ORDER, $digits)
            || str_contains(strrev(self::DIGITS_IN_ORDER), $digits);
    }
}
