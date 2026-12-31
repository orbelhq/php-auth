<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use libphonenumber\NumberParseException;
use libphonenumber\PhoneNumber;
use libphonenumber\PhoneNumberFormat;
use libphonenumber\PhoneNumberType;
use libphonenumber\PhoneNumberUtil;
use libphonenumber\ValidationResult;
use LogicException;
use Orbel\SignIn\AuthProblem;

/**
 * Where the SMS leave to: some countries make each one expensive, and strangers earn from it (J28).
 *
 * @internal
 */
final readonly class Countries
{
    private const string WRITTEN_WHOLE = '/\A\+[0-9 .()-]+\z/';

    /** @param non-empty-list<string> $codes */
    private function __construct(private array $codes) {}

    /** @param list<string> $codes of ISO 3166, such as `CI` */
    public static function of(array $codes): self
    {
        if ($codes === []) {
            throw new LogicException(
                'SignInMethod::smsOtp() names no country. Write the countries served, '
                . "such as smsOtp('CI', 'FR') (J28).",
            );
        }

        $unknown = array_diff($codes, PhoneNumberUtil::getInstance()->getSupportedRegions());

        if ($unknown !== []) {
            throw new LogicException(
                "SignInMethod::smsOtp() names '" . implode("', '", $unknown) . "', which is not a country. "
                . "Write the two capitals of ISO 3166, such as 'CI' (J28).",
            );
        }

        return new self($codes);
    }

    /** @return string this phone, always written in the same way (E.164) */
    public function read(string $phone): string
    {
        $number = self::parsed($phone) ?? throw AuthProblem::invalidPhone();

        if (!$this->includes($number)) {
            throw AuthProblem::countryNotSupported();
        }

        if (!self::isMobile($number)) {
            throw AuthProblem::invalidPhone();
        }

        return PhoneNumberUtil::getInstance()->format($number, PhoneNumberFormat::E164);
    }

    /** The project can stop serving a country, and a country can change its numbers, after somebody gave a phone. */
    public function isServed(string $phone): bool
    {
        $number = self::parsed($phone);

        return $number !== null && $this->includes($number) && self::isMobile($number);
    }

    /** @return ?PhoneNumber null when no phone of its country has this length */
    private static function parsed(string $phone): ?PhoneNumber
    {
        $library = PhoneNumberUtil::getInstance();

        try {
            $number = preg_match(self::WRITTEN_WHOLE, $phone) === 1 ? $library->parse($phone) : null;
        } catch (NumberParseException) {
            $number = null;
        }

        return $number !== null && $library->isPossibleNumberWithReason($number) === ValidationResult::IS_POSSIBLE
            ? $number
            : null;
    }

    /** Several countries share a code, such as +1: the whole number says which one it is. */
    private function includes(PhoneNumber $number): bool
    {
        return in_array(PhoneNumberUtil::getInstance()->getRegionCodeForNumber($number), $this->codes, true);
    }

    /** Some countries, such as Canada, write a mobile and a landline alike. */
    private static function isMobile(PhoneNumber $number): bool
    {
        $mobiles = [PhoneNumberType::MOBILE, PhoneNumberType::FIXED_LINE_OR_MOBILE];

        return in_array(PhoneNumberUtil::getInstance()->getNumberType($number), $mobiles, true);
    }
}
