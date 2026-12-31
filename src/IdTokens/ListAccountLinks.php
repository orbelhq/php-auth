<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;
use Orbel\Application\Page;
use Orbel\Domain\ListOf;
use Orbel\Persistence\Row;
use Orbel\Persistence\Source;
use Orbel\Persistence\Statement\Statement;

/** @internal */
final readonly class ListAccountLinks
{
    private const string FIND = 'SELECT id, provider, created_at FROM account_links '
        . 'WHERE user_id = ? ORDER BY created_at, id';

    public function __construct(private Source $reads) {}

    /** @return Page<AccountLinkView> */
    #[ListOf(AccountLinkView::class)]
    public function run(Caller $caller): Page
    {
        return new Page(array_map(static fn(Row $row): AccountLinkView => new AccountLinkView(
            new AccountLinkId($row->text('id')),
            $row->text('provider'),
            $row->time('created_at'),
        ), $this->reads->rows(Statement::of(self::FIND, [$caller->id]))), null);
    }
}
