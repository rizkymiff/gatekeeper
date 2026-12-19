<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Exception;

use RizkyMiff\Gatekeeper\VerificationResult;
use Throwable;

class VerificationFailedException extends GatekeeperException
{
    public function __construct(
        public readonly VerificationResult $result,
        ?string $message = null,
        int $code = 0,
        ?Throwable $previous = null,
    ) {
        $resolvedMessage = $message ?? ($result->message !== '' ? $result->message : 'Webhook verification failed.');
        parent::__construct($resolvedMessage, $code, $previous);
    }
}
