<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Observability\Log;
use Orbel\Observability\Logging\Logger;
use Orbel\Observability\Logging\Output;
use RuntimeException;

/** What the core and the package write in the logs. */
final readonly class LogFile
{
    private string $path;

    public function __construct()
    {
        $this->path = sys_get_temp_dir() . '/auth_' . bin2hex(random_bytes(6)) . '.log';
        $file = fopen($this->path, 'a');

        if ($file === false) {
            throw new RuntimeException("Nobody can write in {$this->path}.");
        }

        Log::start(new Logger(new Output($file)));
    }

    public function text(): string
    {
        return (string) file_get_contents($this->path);
    }

    public function count(string $event): int
    {
        return substr_count($this->text(), "\"event.name\":\"{$event}\"");
    }
}
