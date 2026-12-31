<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Closure;
use Orbel\Application\Json;
use Orbel\Composition\Discovery\ProjectFolder;
use Orbel\Composition\Substitutes;
use Orbel\CompositionRoot;
use Orbel\Config\CoreSettings;
use Orbel\Http\Client\Client;
use Orbel\Http\Client\HttpClient;
use Orbel\Http\Message\IncomingBody;
use Orbel\Http\Message\Request;
use Orbel\Observability\Metrics\Metric;
use Orbel\Observability\Metrics\Metrics;
use Orbel\Observability\Metrics\Steps;
use Orbel\Persistence\Engine\Engine;
use Orbel\Testing\DueJobs;
use Orbel\Testing\TestAnswer;
use Orbel\Testing\TestClock;
use Orbel\Testing\TestEngine;
use PDO;

/** The project of `Witness/auth` on an empty database, where Ada has a password. */
final readonly class AuthProject
{
    public const string FOLDER = __DIR__ . '/Witness/auth';

    public const string KEY = 'the-key-of-the-codes-of-32-chars';

    public const string EMAIL = 'ada@example.com';

    public const string PASSWORD = 'violet-harbour-42';

    private const array SETTINGS = [
        'TRUSTED_PROXIES' => 'none',
        'ENVIRONMENT' => 'local',
        'AUTH_KEY' => self::KEY,
        'SERVICE_NAME' => 'Dinners',
    ];

    public TestClock $clock;

    public LogFile $logs;

    private CompositionRoot $root;

    /** @var string its address, such as `sqlite:/tmp/auth.db` */
    public string $database;

    /**
     * @param array<string, string> $settings
     * @param array<class-string, object> $objects what replaces a class of the project
     * @param ?Client $calls what answers without `Http::fake()`
     */
    public function __construct(
        array $settings = [],
        string $folder = self::FOLDER,
        array $objects = [],
        ?Client $calls = null,
    ) {
        $this->clock = $clock = new TestClock();
        $this->logs = new LogFile();
        $file = sys_get_temp_dir() . '/auth_' . bin2hex(random_bytes(6)) . '.db';
        touch($file);
        $this->database = "sqlite:{$file}";
        $core = new CoreSettings($settings + ['DATABASE_URL' => $this->database] + self::SETTINGS);
        $this->root = new CompositionRoot(
            $core,
            new ProjectFolder($folder),
            new Substitutes(
                $clock,
                static fn(Engine $engine): Engine => new TestEngine($engine, $clock),
                static fn(HttpClient $client): Client => $calls ?? $client,
                null,
                [],
                $objects,
            ),
        );
        $this->root->commands->migrate($core)->run([], static function (): void {});
        $this->post('/v1/users', ['email' => self::EMAIL, 'password' => self::PASSWORD]);
    }

    /** @param array<string, mixed> $fields */
    public function post(string $address, array $fields = [], string $token = ''): TestAnswer
    {
        return $this->answer(new Request(
            'POST',
            $address,
            ['content-type' => 'application/json', 'authorization' => $token === '' ? '' : "Bearer {$token}"],
            self::body($fields),
            '203.0.113.7',
        ));
    }

    public function get(string $address, string $token): TestAnswer
    {
        $headers = ['authorization' => "Bearer {$token}"];

        return $this->answer(new Request('GET', $address, $headers, IncomingBody::of('')));
    }

    public function delete(string $address, string $token): TestAnswer
    {
        $headers = ['authorization' => "Bearer {$token}"];

        return $this->answer(new Request('DELETE', $address, $headers, IncomingBody::of('')));
    }

    /** @param array<string, mixed> $fields */
    public function postFrom(string $ip, string $address, array $fields): TestAnswer
    {
        $headers = ['content-type' => 'application/json'];

        return $this->answer(new Request('POST', $address, $headers, self::body($fields), $ip));
    }

    /** Another address each time, until this account is protected (J5). */
    public function attack(string $email = self::EMAIL): void
    {
        foreach (range(1, 100) as $try) {
            $this->postFrom("198.51.100.{$try}", '/v1/sessions', ['email' => $email, 'password' => "wrong {$try}"]);
        }
    }

    /** @param array<string, mixed> $fields */
    private static function body(array $fields): IncomingBody
    {
        return IncomingBody::of($fields === [] ? '' : Json::text($fields));
    }

    private function answer(Request $request): TestAnswer
    {
        try {
            return TestAnswer::of($this->root->app(Steps::ofAStart())->handle($request, Steps::ofARequest()));
        } finally {
            // The route gave its own limit to the whole program.
            set_time_limit(0);
        }
    }

    /** @return string all the messages that leave now, as a developer sees them */
    public function messages(): string
    {
        ob_start();

        try {
            new DueJobs()->run($this->root->workerSharing(...));
        } finally {
            $messages = (string) ob_get_clean();
        }

        return $messages;
    }

    /** @param string $address the one that sends the code */
    public function receiveCode(string $address, string $email = self::EMAIL, string $token = ''): EmailedCode
    {
        return $this->receiveCodeOf($this->post($address, ['email' => $email], $token));
    }

    public function receiveCodeOf(TestAnswer $asked): EmailedCode
    {
        preg_match('/\b\d{8}\b/', $this->messages(), $code);

        return new EmailedCode(Json::text($asked->body['id'] ?? ''), $code[0] ?? '');
    }

    /** @return string the token of the new session, empty when it is refused */
    public function signIn(string $password = self::PASSWORD, string $email = self::EMAIL): string
    {
        $answer = $this->post('/v1/sessions', ['email' => $email, 'password' => $password]);

        return Json::text($answer->body['token'] ?? '');
    }

    /**
     * @param Closure(): mixed $work
     * @return int how many statements it runs
     */
    public function statementsOf(Closure $work): int
    {
        $before = self::statements();
        $work();

        return self::statements() - $before;
    }

    private static function statements(): int
    {
        $name = Metric::StatementDuration->value . '_count';
        $counted = 0;

        foreach (Metrics::ofTheProgram()->samples() as $family) {
            foreach ($family->getSamples() as $sample) {
                $counted += $sample->getName() === $name ? (int) $sample->getValue() : 0;
            }
        }

        return $counted;
    }

    /** What only time or another version of the project does. */
    public function change(string $sql): void
    {
        new PDO($this->database)->exec($sql);
    }

    /** @return list<mixed> the first column of each row */
    public function column(string $sql): array
    {
        $rows = new PDO($this->database)->query($sql);

        return $rows === false ? [] : array_values($rows->fetchAll(PDO::FETCH_COLUMN));
    }
}
