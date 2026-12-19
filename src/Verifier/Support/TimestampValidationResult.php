<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier\Support;

use RizkyMiff\Gatekeeper\FailureReason;

final readonly class TimestampValidationResult
{
    public function __construct(
        public bool $valid,
        public ?int $timestamp = null,
        public ?FailureReason $reason = null,
        public string $message = '',
    ) {
    }
}
