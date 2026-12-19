<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Replay;

use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookRequest;

interface ReplayKeyResolverInterface
{
    public function resolve(WebhookRequest $request, VerificationResult $result): ?string;
}
