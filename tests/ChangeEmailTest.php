<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use PHPUnit\Framework\TestCase;

final class ChangeEmailTest extends TestCase
{
    public function testRefusesAnEmailThatTheProjectDoesNotAccept(): void
    {
        $project = new AuthProject();

        $answer = $project->post('/v1/email/change', ['email' => 'not an email'], $project->signIn());

        self::assertSame([422, 'invalid_email', ''], [$answer->status, $answer->code, $project->messages()]);
    }

    public function testDoesNotSayThatSomebodyHasThisEmail(): void
    {
        $project = new AuthProject();
        $project->post('/v1/users', ['email' => 'tom@example.com']);

        $answer = $project->post('/v1/email/change', ['email' => 'tom@example.com'], $project->signIn());

        self::assertSame(202, $answer->status);
        self::assertStringStartsWith("to: tom@example.com\n", $project->messages());
    }
}
