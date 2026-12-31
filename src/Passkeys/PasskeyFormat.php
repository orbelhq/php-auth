<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use UnexpectedValueException;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialOptions;

/**
 * The JSON of the standard Web Authentication, which browsers and Android read and write.
 *
 * @internal
 */
final readonly class PasskeyFormat
{
    private WebauthnSerializerFactory $json;

    public function __construct()
    {
        $this->json = new WebauthnSerializerFactory(
            new AttestationStatementSupportManager([new NoneAttestationStatementSupport()]),
        );
    }

    public function write(PublicKeyCredentialOptions|CredentialRecord $value): string
    {
        return $this->json->create()->serialize($value, 'json', ['skip_null_values' => true]);
    }

    public function readCredential(string $text): PublicKeyCredential
    {
        return $this->read($text, PublicKeyCredential::class);
    }

    public function readRecord(string $text): CredentialRecord
    {
        return $this->read($text, CredentialRecord::class);
    }

    /**
     * @template T of object
     * @param class-string<T> $class
     * @return T
     */
    private function read(string $text, string $class): object
    {
        $value = $this->json->create()->deserialize($text, $class, 'json');

        return $value instanceof $class ? $value : throw new UnexpectedValueException("This is not a {$class}.");
    }
}
