<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Composer\Autoload\ClassLoader;
use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

/** A new project that received the users of `stubs/project`, as the command `orbel add auth` writes them. */
final readonly class DeliveredProject
{
    private const string PACKAGE = __DIR__ . '/..';

    private const string DELIVERED = self::PACKAGE . '/stubs/project';

    private const string PHPUNIT = <<<'XML'
        <phpunit bootstrap="start.php">
            <testsuites><testsuite name="project"><directory>tests</directory></testsuite></testsuites>
            <php><env name="LOG_LEVEL" value="info"/></php>
        </phpunit>
        XML;

    private const string START = <<<'PHP'
        <?php
        $loader = require '%s/autoload.php';
        $loader->addPsr4('App\\', __DIR__ . '/src/');
        $loader->addPsr4('App\\Tests\\', __DIR__ . '/tests/');
        PHP;

    private string $folder;

    public function __construct()
    {
        $this->folder = sys_get_temp_dir() . '/auth_' . bin2hex(random_bytes(6));
        $files = new RecursiveDirectoryIterator(self::DELIVERED, FilesystemIterator::SKIP_DOTS);

        foreach (new RecursiveIteratorIterator($files) as $file) {
            if ($file instanceof SplFileInfo) {
                $path = substr($file->getPathname(), strlen(self::DELIVERED) + 1);
                $this->write($path, (string) file_get_contents($file->getPathname()));
            }
        }

        $this->addTables();
        $this->write('phpunit.xml', self::PHPUNIT);
        $this->write('start.php', sprintf(self::START, self::vendor()));
    }

    /** The one of the package alone, or of the project that holds a copy of it. */
    private static function vendor(): string
    {
        return (string) array_key_first(ClassLoader::getRegisteredLoaders());
    }

    private function addTables(): void
    {
        $users = "{$this->folder}/migrations/create_users.sql";
        rename($users, "{$this->folder}/migrations/20261231_100000_create_users.sql");

        foreach ((array) glob(AuthProject::FOLDER . '/migrations/*.sql') as $table) {
            if (!str_ends_with((string) $table, '_create_users.sql')) {
                $this->write('migrations/' . basename((string) $table), (string) file_get_contents((string) $table));
            }
        }
    }

    public function write(string $file, string $content): void
    {
        $path = "{$this->folder}/{$file}";
        is_dir(dirname($path)) || mkdir(dirname($path), recursive: true);
        file_put_contents($path, $content);
    }

    /** @return string what PHPUnit shows for the tests of the project, with the logs */
    public function runTests(string $folder = 'tests'): string
    {
        $phpunit = self::vendor() . '/bin/phpunit';
        $shown = "{$this->folder}/shown.txt";
        $process = proc_open([PHP_BINARY, $phpunit, $folder], [1 => ['file', $shown, 'w']], $pipes, $this->folder);

        if ($process === false) {
            throw new RuntimeException('PHPUnit does not start.');
        }

        proc_close($process);

        return (string) file_get_contents($shown);
    }
}
