<?php

declare(strict_types=1);

use Members\Notifications\Infrastructure\AlphaSms;
use Orbel\Notifications\Channel;

Channel::sms(AlphaSms::class);
