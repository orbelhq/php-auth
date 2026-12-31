<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use FilesystemIterator;
use LogicException;
use Orbel\Config\Settings;
use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthPackage;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use SplFileInfo;

final class AuthPackageTest extends TestCase
{
    /** @param array<string, string> $fields */
    #[TestWith(['/v1/password/change', ['newPassword' => 'marble-lantern-77']], 'a new password')]
    #[TestWith(['/v1/email/change', ['email' => 'ada@example.org']], 'a new email')]
    #[TestWith(['/v1/email/confirm', ['id' => 'one', 'code' => '12345678']], 'the code of a new email')]
    public function testAsksARecentSignIn(string $address, array $fields): void
    {
        $project = new AuthProject();
        $token = $project->signIn();
        $project->clock->advance('10 minutes');

        $answer = $project->post($address, $fields, $token);

        self::assertSame([403, 'recent_login_required'], [$answer->status, $answer->code]);
    }

    /** The core corrects a name that is almost right with this list. */
    public function testNamesItsSettings(): void
    {
        self::assertSame(['AUTH_KEY', 'OTPS_PER_IP'], AuthPackage::settingNames());
    }

    public function testGivesNoActionToTheTeam(): void
    {
        $package = AuthPackage::declaredIn(null, new Settings(['AUTH_KEY' => AuthProject::KEY]));

        self::assertSame([], $package->teamActions());
    }

    public function testOpensNoAddressWithoutTheLineOfTheProject(): void
    {
        $users = [UserProvider::class => new ForgivingUsers()];
        $project = new AuthProject(folder: self::folderWithOneRoute(), objects: $users);

        self::assertSame(404, $project->post('/v1/otps', ['email' => AuthProject::EMAIL])->status);
        self::assertSame(202, $project->post('/v1/password/forgot', ['email' => AuthProject::EMAIL])->status);
    }

    public function testRefusesAProjectThatDoesNotSayWhereItsUsersAre(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('UserProvider');

        new AuthProject(folder: self::folderWithOneRoute());
    }

    /** @return string a project that only names `ForgotPassword`, and has no other class */
    private static function folderWithOneRoute(): string
    {
        $folder = sys_get_temp_dir() . '/auth_' . bin2hex(random_bytes(6));
        mkdir("{$folder}/src/Users/EntryPoints", recursive: true);
        mkdir("{$folder}/migrations");

        foreach (new FilesystemIterator(AuthProject::FOLDER . '/migrations') as $migration) {
            self::assertInstanceOf(SplFileInfo::class, $migration);
            copy($migration->getPathname(), "{$folder}/migrations/{$migration->getFilename()}");
        }

        file_put_contents("{$folder}/src/Users/EntryPoints/UserRoutes.php", <<<'PHP'
            <?php

            Orbel\Routing\Route::post('/v1/password/forgot', Orbel\SignIn\ForgotPassword::class, 202)->public();
            PHP);

        return $folder;
    }
}
