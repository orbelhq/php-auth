<?php

declare(strict_types=1);

namespace Orbel\SignIn\Emails;

use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\Otps\OtpAccounts;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\UserCreator;
use Override;

/** @internal */
final readonly class EmailAccounts implements OtpAccounts
{
    /** @param ?UserCreator $creator null when the project creates no account with a code */
    public function __construct(private UserProvider $users, private ?UserCreator $creator) {}

    #[Override]
    public function requestFor(string $contact): OtpRequest
    {
        $userId = $this->users->findByEmail($contact) ?? '';
        $isNew = $userId === '' && $this->creator !== null;

        return new OtpRequest(OtpPurpose::SignIn, $userId, $isNew ? $contact : '');
    }

    #[Override]
    public function findOrCreate(string $contact): string
    {
        return $this->users->findByEmail($contact)
            ?? $this->creator?->create($contact)
            ?? throw AuthProblem::wrongCode();
    }
}
