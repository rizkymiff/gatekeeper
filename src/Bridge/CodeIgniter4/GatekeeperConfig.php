<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\CodeIgniter4;

use Closure;
use CodeIgniter\HTTP\ResponseInterface;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\WebhookGuard;

/**
 * Configuration holder for CodeIgniter 4 Gatekeeper integration.
 * Extend or instantiate with named guard factory closures.
 */
class GatekeeperConfig
{
    /**
     * @param array<string, Closure(): WebhookGuard> $guards
     * @param (Closure(int, array<string, string>): ResponseInterface)|null $responseFactory
     * @param (Closure(VerificationFailedException): ResponseInterface)|null $failureResponder
     */
    public function __construct(
        public array $guards = [],
        public ?Closure $responseFactory = null,
        public ?Closure $failureResponder = null,
    ) {
    }

    public function guard(string $name = 'default'): WebhookGuard
    {
        if (!isset($this->guards[$name])) {
            throw new ConfigurationException(sprintf('Gatekeeper CodeIgniter 4 guard "%s" is not configured.', $name));
        }

        return ($this->guards[$name])();
    }
}
