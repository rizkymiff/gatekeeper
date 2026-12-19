<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier;

use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookRequest;

interface VerifierInterface
{
    public function verify(WebhookRequest $request): VerificationResult;
}
