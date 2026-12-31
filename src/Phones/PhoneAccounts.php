<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\Otps\OtpAccounts;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\UserCreator;
use Override;

/** @internal */
final readonly class PhoneAccounts implements OtpAccounts
{
    /** @param ?UserCreator $creator null when the project creates no account with a code */
    public function __construct(private Phones $phones, private ?UserCreator $creator) {}

    #[Override]
    public function requestFor(string $contact): OtpRequest
    {
        $userId = $this->phones->findUser($contact);
        $isNew = $userId === '' && $this->creator !== null;

        return new OtpRequest(OtpPurpose::SignInBySms, $userId, $isNew ? $contact : '');
    }

    #[Override]
    public function findOrCreate(string $contact): string
    {
        $userId = $this->phones->findUser($contact);

        return $userId === '' ? $this->create($contact) : $userId;
    }

    private function create(string $phone): string
    {
        $userId = $this->creator?->create(null) ?? throw AuthProblem::wrongCode();
        $this->phones->replace($userId, $phone);

        return $userId;
    }
}
