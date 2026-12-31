<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

/** Each one changes one thing that an honest browser, or an honest device, never changes. */
enum WrongCeremony: string
{
    case AnotherWebsite = 'https://example.org';
    case UndeclaredSubdomain = 'https://other.example.com';
    case WithoutEncryption = 'http://example.com';
    case AnotherDomain = 'example.org';
    case FrameOfAnotherWebsite = 'a frame of another website';
    case FrameWithoutItsWebsite = 'a frame that names no website';
    case NobodyThere = 'nobody there';
    case NobodyVerified = 'nobody verified';
    case AnotherRequest = 'another request';
    case AnotherType = 'payment.get';

    /** @return array<string, array{self}> */
    public static function all(): array
    {
        return array_map(static fn(self $one): array => [$one], array_column(self::cases(), null, 'name'));
    }

    public function change(Ceremony $ceremony): void
    {
        match ($this) {
            self::AnotherWebsite, self::UndeclaredSubdomain, self::WithoutEncryption
                => $ceremony->origin = $this->value,
            self::AnotherDomain => $ceremony->domain = $this->value,
            self::AnotherType => $ceremony->type = $this->value,
            self::FrameOfAnotherWebsite
                => $ceremony->more = ['crossOrigin' => true, 'topOrigin' => 'https://example.org'],
            self::FrameWithoutItsWebsite => $ceremony->more = ['crossOrigin' => true],
            self::NobodyThere => $ceremony->flags = Ceremony::VERIFIED,
            self::NobodyVerified => $ceremony->flags = Ceremony::PRESENT,
            self::AnotherRequest => $ceremony->challenge = str_repeat('A', 43),
        };
    }
}
