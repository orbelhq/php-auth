<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use DateTimeImmutable;
use Webauthn\PublicKeyCredentialDescriptor;

/**
 * Asks a device to sign 32 random bytes (J47).
 *
 * @internal
 */
final readonly class PasskeyRequests
{
    private const int BYTES = 32;

    private PasskeyOptions $options;

    public function __construct(
        private PasskeyChallenges $challenges,
        private PasskeyFormat $format,
        PasskeySite $site,
    ) {
        $this->options = new PasskeyOptions($site->domain);
    }

    /** It names no passkey: the answer says nothing about who has an account. */
    public function toSignIn(DateTimeImmutable $now): PasskeyChallenge
    {
        $challenge = random_bytes(self::BYTES);

        return new PasskeyChallenge(
            $this->challenges->add($challenge, PasskeyChallenges::ANYBODY, $now),
            $this->format->write($this->options->toSignIn($challenge)),
            PasskeyChallenges::end($now),
        );
    }

    /** @param list<string> $records the passkeys that this user has already */
    public function toAdd(PasskeyOwner $owner, array $records, DateTimeImmutable $now): PasskeyChallenge
    {
        $challenge = random_bytes(self::BYTES);
        $user = PasskeyOptions::user($owner->userId, $owner->name);

        return new PasskeyChallenge(
            $this->challenges->add($challenge, $owner->userId, $now),
            $this->format->write($this->options->toAdd($challenge, $user, array_map($this->descriptor(...), $records))),
            PasskeyChallenges::end($now),
        );
    }

    private function descriptor(string $record): PublicKeyCredentialDescriptor
    {
        return $this->format->readRecord($record)->getPublicKeyCredentialDescriptor();
    }
}
