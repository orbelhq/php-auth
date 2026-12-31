<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use RuntimeException;

/**
 * Why a passkey is refused. Only its class reaches the logs, and the caller learns nothing.
 *
 * @internal
 */
final class PasskeyRefused extends RuntimeException {}
