<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Security\DecryptionFailed;
use Orbel\Security\Encrypter;
use RuntimeException;
use SensitiveParameter;

/**
 * What the database keeps and must read again. Without `AUTH_KEY`, a stolen database gives none of them (J42).
 *
 * @internal
 */
final readonly class Secrets
{
    /** @param non-empty-list<Encrypter> $encrypters the first one encrypts, and they all decrypt */
    public function __construct(private array $encrypters) {}

    public function encrypt(#[SensitiveParameter] string $secret): string
    {
        return $this->encrypters[0]->encrypt($secret);
    }

    public function decrypt(string $encrypted): string
    {
        foreach ($this->encrypters as $encrypter) {
            $secret = self::openedBy($encrypter, $encrypted);

            if ($secret !== null) {
                return $secret;
            }
        }

        throw new RuntimeException(
            'AUTH_KEY does not open a secret of the database. Write the old key, a comma, then the new one. Once every '
            . 'server has restarted, write the new one first, and run the migrations again (J44).',
        );
    }

    /** @return string the same text when the first key already opens it */
    public function renew(string $encrypted): string
    {
        return self::openedBy($this->encrypters[0], $encrypted) === null
            ? $this->encrypt($this->decrypt($encrypted))
            : $encrypted;
    }

    private static function openedBy(Encrypter $encrypter, string $encrypted): ?string
    {
        try {
            return $encrypter->decrypt($encrypted);
        } catch (DecryptionFailed) {
            return null;
        }
    }
}
