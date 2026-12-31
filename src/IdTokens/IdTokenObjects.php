<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\SignIn\AuthServices;
use Orbel\SignIn\Phones\Phones;

/** @internal */
final readonly class IdTokenObjects
{
    private ClientIds $clientIds;

    private AccountLinks $links;

    private Nonces $nonces;

    private IdTokenCheck $check;

    private AppleTokens $appleTokens;

    /** @param array<string, bool> $providers whether each one creates accounts */
    public function __construct(private AuthServices $services, private array $providers)
    {
        $core = $services->core;
        $this->clientIds = $services->settings->clientIds(
            array_map(IdentityProvider::from(...), array_keys($providers)),
        );
        $this->links = new AccountLinks($core->transaction, $core->outbox);
        $this->nonces = new Nonces($core->transaction);
        $this->check = new IdTokenCheck(new IdTokenVerifier($this->clientIds, new ProviderKeys()), $this->nonces);
        $key = $this->clientIds->isUsed(IdentityProvider::Apple) ? $services->settings->appleKey() : null;
        $this->appleTokens = new AppleTokens(
            $core->transaction,
            $services->settings->secrets,
            $key === null ? null : new AppleApi($key),
        );
    }

    /** @return array<class-string, object> */
    public function all(): array
    {
        return [
            CreateNonce::class => new CreateNonce($this->nonces),
            SignInWithIdToken::class => new SignInWithIdToken(
                $this->check,
                new SignInWithGoogle($this->signIn(IdentityProvider::Google, SignInWithGoogle::class)),
                new SignInWithApple(
                    $this->signIn(IdentityProvider::Apple, SignInWithApple::class),
                    $this->appleTokens,
                ),
            ),
            ...$this->ofLinks(),
            RevokeAppleToken::class => new RevokeAppleToken($this->appleTokens),
        ];
    }

    /** @return array<class-string, object> */
    private function ofLinks(): array
    {
        $core = $this->services->core;

        return [
            AddAccountLink::class => new AddAccountLink(
                $core->transaction,
                $this->check,
                $this->links,
                $core->project->sessionsFor(AddAccountLink::class),
            ),
            ListAccountLinks::class => new ListAccountLinks($core->reads),
            RemoveAccountLink::class => new RemoveAccountLink($core->transaction, $this->links, new OtherSignIns(
                $this->services->users,
                $this->clientIds,
                $this->services->methods->has('smsOtp') ? new Phones($core->transaction) : null,
                $this->services->methods->has('emailOtp'),
            )),
        ];
    }

    /** @param class-string $action the one that the session names as its method */
    private function signIn(IdentityProvider $provider, string $action): ProviderSignIn
    {
        $core = $this->services->core;
        $createsAccounts = $this->providers[$provider->value] ?? false;

        return new ProviderSignIn(
            $core->transaction,
            $this->check,
            new ProviderAccounts(
                $core->transaction,
                $this->links,
                $this->services->users,
                $createsAccounts ? $this->services->userCreator() : null,
            ),
            $this->services->users,
            $core->project->sessionsFor($action),
        );
    }
}
