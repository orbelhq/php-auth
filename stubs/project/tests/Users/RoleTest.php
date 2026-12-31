<?php

declare(strict_types=1);

namespace App\Tests\Users;

use App\Users\Domain\Role;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class RoleTest extends TestCase
{
    #[TestWith([Role::Admin, Role::Team, true], 'an admin is part of the team')]
    #[TestWith([Role::Team, Role::Team, true], 'the team')]
    #[TestWith([Role::Team, Role::Admin, false], 'the team has no right of an admin')]
    #[TestWith([Role::Member, Role::Team, false], 'a member is not part of the team')]
    public function testIncludes(Role $given, Role $asked, bool $isIncluded): void
    {
        self::assertSame($isIncluded, $given->includes($asked));
    }
}
