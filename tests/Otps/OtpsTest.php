<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Otps;

use DateTimeImmutable;
use Orbel\Http\Message\Problem;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Tests\AuthDatabase;
use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\TestCase;

final class OtpsTest extends TestCase
{
    public function testServesOnce(): void
    {
        $project = new AuthProject();
        [$first, $second] = [new AuthDatabase($project), new AuthDatabase($project)];
        $id = self::addTo($first);
        $first->transaction->run(static fn() => $first->otps()->finish($id));

        $this->expectException(Problem::class);

        $second->transaction->run(static fn() => $second->otps()->finish($id));
    }

    public function testEndsTheCodesOfOneUserOnly(): void
    {
        $project = new AuthProject();
        $database = new AuthDatabase($project);
        self::addTo($database, 'ada');
        self::addTo($database, 'tom');

        $database->transaction->run(static fn() => $database->otps()->revokeAll('ada'));

        self::assertSame(['tom'], $project->column('SELECT user_id FROM otps'));
    }

    /** @return string its identifier */
    private static function addTo(AuthDatabase $database, string $userId = 'ada'): string
    {
        $request = new OtpRequest(OtpPurpose::SignIn, $userId);

        return $database->transaction->run(
            static fn(): string => $database->otps()->add($request, new DateTimeImmutable())->id,
        );
    }
}
