<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Composer\Autoload\ClassLoader;
use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/** The projects of `Witness/auth`, as the common tests receive them. PHP knows a class once: one for each process. */
final class WitnessFolder
{
    /** @param string $project such as `pins`, which only holds what differs from `auth` */
    public static function of(string $project): string
    {
        $folder = sys_get_temp_dir() . '/auth_' . bin2hex(random_bytes(6));
        self::copy(AuthProject::FOLDER . '/src', "{$folder}/src");
        self::copy(AuthProject::FOLDER . '/migrations', "{$folder}/migrations");
        self::change($folder, $project);

        foreach (ClassLoader::getRegisteredLoaders() as $loader) {
            $loader->setPsr4('Members\\', "{$folder}/src");
        }

        return $folder;
    }

    /** The same project, once it has these lines too. */
    public static function change(string $folder, string $project): void
    {
        self::copy(AuthProject::FOLDER . "/{$project}", $folder);
    }

    private static function copy(string $from, string $to): void
    {
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($from, FilesystemIterator::SKIP_DOTS));

        foreach ($files as $file) {
            if ($file instanceof SplFileInfo) {
                self::copyFile($file->getPathname(), $to . substr($file->getPathname(), strlen($from)));
            }
        }
    }

    private static function copyFile(string $from, string $to): void
    {
        if (!is_dir(dirname($to))) {
            mkdir(dirname($to), recursive: true);
        }

        copy($from, $to);
    }
}
