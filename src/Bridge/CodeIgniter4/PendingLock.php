<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\CodeIgniter4;

use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookGuard;

/**
 * Releases an acquired in-flight lock on request teardown if CodeIgniter 4
 * skips after() due to an uncaught controller exception.
 *
 * @internal
 */
final class PendingLock
{
    private bool $handled = false;

    public function __construct(
        public readonly WebhookGuard $guard,
        public readonly VerificationResult $result,
    ) {
    }

    public function disarm(): void
    {
        $this->handled = true;
    }

    public function __destruct()
    {
        if (!$this->handled) {
            $this->guard->release($this->result);
        }
    }
}
