<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use RuntimeException;

/**
 * Its message stays in the program: a caller only learns that the token is wrong.
 *
 * @internal
 */
final class IdTokenRefused extends RuntimeException {}
