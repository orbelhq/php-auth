<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use LogicException;
use Orbel\Http\Message\Problem;
use Orbel\SignIn\Phones\Countries;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class CountriesTest extends TestCase
{
    #[TestWith(['+2250123456789', '+2250123456789'], 'Côte d’Ivoire')]
    #[TestWith(['+1 (416) 555-0123', '+14165550123'], 'Canada, with its signs')]
    public function testWritesAPhoneInOneWay(string $written, string $phone): void
    {
        self::assertSame($phone, Countries::of(['CI', 'CA'])->read($written));
    }

    #[TestWith(['+12015550123'], 'the United States, with the code of Canada')]
    #[TestWith(['+18762101234'], 'Jamaica, with the code of Canada')]
    #[TestWith(['+233231234567'], 'Ghana')]
    public function testRefusesACountryThatTheProjectDoesNotServe(string $phone): void
    {
        $countries = Countries::of(['CI', 'CA', 'FR']);

        self::assertSame('country_not_supported', self::refusalOf($countries, $phone)->errorCode);
        self::assertFalse($countries->isServed($phone));
    }

    /** A country can make each SMS to them expensive, or never deliver it. */
    #[TestWith(['+33891123456'], 'a premium number')]
    #[TestWith(['+33810123456'], 'a shared cost number')]
    #[TestWith(['+33142685300'], 'a landline')]
    #[TestWith(['+33912345678'], 'a number of the internet')]
    public function testRefusesAPhoneThatIsNotAMobile(string $phone): void
    {
        $countries = Countries::of(['FR']);

        self::assertSame('invalid_input', self::refusalOf($countries, $phone)->errorCode);
        self::assertFalse($countries->isServed($phone));
    }

    #[TestWith(['0123456789'], 'no country')]
    #[TestWith(['2250123456789'], 'no plus sign')]
    #[TestWith(['+22501'], 'too short')]
    #[TestWith(['+22501234567890123'], 'too long')]
    #[TestWith(['+999123456789'], 'a country that does not exist')]
    #[TestWith(['+225FLOWERS123'], 'letters')]
    #[TestWith([''], 'nothing')]
    public function testRefusesAPhoneThatIsNotWrittenWhole(string $phone): void
    {
        self::assertSame('invalid_input', self::refusalOf(Countries::of(['CI']), $phone)->errorCode);
    }

    public function testRefusesALineWithoutACountry(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('names no country');

        Countries::of([]);
    }

    #[TestWith(['XX'], 'a country that does not exist')]
    #[TestWith(['ci'], 'small letters')]
    public function testRefusesAWrongCountry(string $country): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage("'{$country}'");

        Countries::of(['FR', $country]);
    }

    private static function refusalOf(Countries $countries, string $phone): Problem
    {
        try {
            $countries->read($phone);
        } catch (Problem $refusal) {
            return $refusal;
        }

        self::fail("{$phone} was accepted.");
    }
}
