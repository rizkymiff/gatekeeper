<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Symfony;

use Symfony\Component\HttpKernel\Bundle\Bundle;

/**
 * Lightweight Symfony bundle for rizkymiff/gatekeeper.
 * Register named WebhookGuard instances in services.yaml and inject them into GuardRegistry.
 */
final class GatekeeperBundle extends Bundle
{
}
