<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use FilesystemIterator;
use InvalidArgumentException;
use LogicException;
use Orbel\Composition\Discovery\ProjectFolder;
use Orbel\Composition\Package\DeclaredFile;
use Orbel\Composition\ProjectSummary;
use Orbel\CompositionRoot;
use Orbel\Config\CoreSettings;
use Orbel\Config\Settings;
use Orbel\Observability\Metrics\Steps;
use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthPackage;
use Orbel\SignIn\ResetMfa;
use Orbel\SignIn\Tests\IdTokens\UserIdToken;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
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
        self::assertSame(
            [
                'AUTH_KEY',
                'OTPS_PER_IP',
                'PASSKEY_DOMAIN',
                'PASSKEY_ANDROID_CERTIFICATES',
                'GOOGLE_CLIENT_IDS',
                'APPLE_CLIENT_IDS',
                'APPLE_TEAM_ID',
                'APPLE_KEY_ID',
                'APPLE_PRIVATE_KEY',
            ],
            AuthPackage::settingNames(),
        );
    }

    #[TestWith([AuthProject::FOLDER], 'the codes by email')]
    #[TestWith([AuthProject::FOLDER . '/google-and-devices'], 'every way to sign in')]
    public function testShowsItsRoutesWithoutAnySetting(string $folder): void
    {
        $summary = ProjectSummary::written(new ProjectFolder($folder));

        self::assertStringContainsString('"path":"/v1/otps","action":"Orbel', $summary);
    }

    #[RunInSeparateProcess]
    public function testGivesToATestOfTheProjectWhatEachLineNeeds(): void
    {
        $settings = AuthPackage::testSettings();
        $project = new AuthProject($settings, UserIdToken::folder('google-and-apple'));

        self::assertSame(202, $project->post('/v1/otps', ['email' => AuthProject::EMAIL])->status);
        self::assertNotSame($settings, AuthPackage::testSettings());
    }

    public function testRefusesToStartWithoutItsKey(): void
    {
        $settings = ['DATABASE_URL' => new AuthProject()->database, 'TRUSTED_PROXIES' => 'none'];
        $server = new CompositionRoot(new CoreSettings($settings), new ProjectFolder(AuthProject::FOLDER));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('AUTH_KEY is missing');

        $server->app(Steps::ofAStart());
    }

    public function testGivesNoActionToTheTeam(): void
    {
        $package = AuthPackage::declaredIn(null, new Settings([]));

        self::assertSame([], $package->teamActions());
    }

    public function testGivesTheTeamTheActionThatResetsTheMfa(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'lines');
        file_put_contents((string) $file, "<?php\n\nOrbel\\SignIn\\SignInMethod::mfa();\n");

        $package = AuthPackage::declaredIn(new DeclaredFile((string) $file), new Settings([]));

        self::assertSame([ResetMfa::class], $package->teamActions());
    }

    public function testRefusesARouteThatResetsAnMfaThatNobodyAsks(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SignInMethod::mfa()');

        new AuthProject(folder: self::folderWithOneRoute('ResetMfa::class)'));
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
    private static function folderWithOneRoute(string $end = 'ForgotPassword::class, 202)'): string
    {
        $folder = sys_get_temp_dir() . '/auth_' . bin2hex(random_bytes(6));
        mkdir("{$folder}/src/Users/EntryPoints", recursive: true);
        mkdir("{$folder}/migrations");

        foreach (new FilesystemIterator(AuthProject::FOLDER . '/migrations') as $migration) {
            self::assertInstanceOf(SplFileInfo::class, $migration);
            copy($migration->getPathname(), "{$folder}/migrations/{$migration->getFilename()}");
        }

        file_put_contents("{$folder}/src/Users/EntryPoints/UserRoutes.php", <<<PHP
            <?php

            Orbel\Routing\Route::post('/v1/password/forgot', Orbel\SignIn\\{$end}->public();
            PHP);

        return $folder;
    }
}
