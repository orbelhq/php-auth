<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

/** @internal */
final readonly class OtpRequest
{
    /**
     * @param string $userId empty when nobody has this email, which the caller does not learn (J26)
     * @param string $contact another one than the user has, or the one of a user to create, or an empty text
     */
    public function __construct(
        public OtpPurpose $purpose,
        public string $userId,
        public string $contact = '',
    ) {}

    /** A request without a receiver sends nothing, and no code answers it. */
    public function hasReceiver(): bool
    {
        return $this->userId !== '' || $this->contact !== '';
    }

    /** Without a user, so that nothing cuts it: this message must leave (J32). */
    public static function toOldContact(OtpPurpose $purpose, string $contact): self
    {
        return new self($purpose, '', $contact);
    }
}
