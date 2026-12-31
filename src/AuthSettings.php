<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Config\Settings;

/** @internal */
final readonly class AuthSettings
{
    public const array NAMES = ['AUTH_KEY', 'OTPS_PER_IP'];

    private const array USUAL = ['OTPS_PER_IP' => '30', 'SERVICE_NAME' => 'app'];

    private function __construct(public AuthKeys $keys, public int $otpsPerIp, public string $service) {}

    public static function read(Settings $given): self
    {
        $settings = $given->withUsual(self::USUAL);

        return new self(
            AuthKeys::of($settings->text('AUTH_KEY')),
            $settings->integer('OTPS_PER_IP', min: 1),
            $settings->text('SERVICE_NAME'),
        );
    }
}
