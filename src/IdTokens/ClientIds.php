<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use InvalidArgumentException;
use Orbel\Config\Settings;

/**
 * The applications of the project, as each company names them.
 *
 * @internal
 */
final readonly class ClientIds
{
    /** @param array<string, list<string>> $ids by provider */
    private function __construct(private array $ids) {}

    /** @param list<IdentityProvider> $providers the ones that a line names */
    public static function read(Settings $settings, array $providers): self
    {
        $ids = [];

        foreach ($providers as $provider) {
            $ids[$provider->value] = self::list($settings, $provider->clientIdsSetting());
        }

        return new self($ids);
    }

    public function has(IdentityProvider $provider, string $clientId): bool
    {
        return in_array($clientId, $this->ids[$provider->value] ?? [], true);
    }

    public function isUsed(IdentityProvider $provider): bool
    {
        return isset($this->ids[$provider->value]);
    }

    /** @return list<string> */
    private static function list(Settings $settings, string $name): array
    {
        $ids = array_map(trim(...), explode(',', $settings->text($name)));

        return in_array('', $ids, true)
            ? throw new InvalidArgumentException("{$name} is wrong. Write each application, then a comma (J49).")
            : $ids;
    }
}
