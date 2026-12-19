<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Symfony\Attribute;

use Attribute;

#[Attribute(Attribute::TARGET_CLASS | Attribute::TARGET_METHOD)]
final readonly class VerifyWebhook
{
    public function __construct(
        public string $guard = 'default',
    ) {
    }
}
