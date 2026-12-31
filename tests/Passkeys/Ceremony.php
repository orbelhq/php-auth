<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

/** What a browser and a device answer to a request. A test changes it as a real device never would. */
final class Ceremony
{
    public const int PRESENT = 0x01;

    public const int VERIFIED = 0x04;

    /** The devices of the same person share the passkey. */
    public const int SHARED = 0x18;

    public int $flags = self::PRESENT | self::VERIFIED;

    public int $counter = 0;

    public string $userHandle = '';

    /** The device signs its new passkey with the passkey itself. */
    public bool $isSelfAttested = false;

    /** @var array<string, bool|string> what the browser adds */
    public array $more = ['crossOrigin' => false];

    public string $origin;

    public function __construct(public string $type, public string $challenge, public string $domain)
    {
        $this->origin = "https://{$domain}";
    }

    public function client(): string
    {
        return json_encode(
            ['type' => $this->type, 'challenge' => $this->challenge, 'origin' => $this->origin] + $this->more,
            JSON_THROW_ON_ERROR,
        );
    }

    /** @param string $added the key of a new passkey, which its flag announces */
    public function authenticatorData(string $added = ''): string
    {
        $flags = $this->flags | ($added === '' ? 0 : 0x40);

        return hash('sha256', $this->domain, true) . pack('CN', $flags, $this->counter) . $added;
    }
}
