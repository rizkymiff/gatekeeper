<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Symfony;

use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\WebhookGuard;

final class GuardRegistry
{
    /** @var array<string, WebhookGuard> */
    private array $guards = [];

    /**
     * @param iterable<string, WebhookGuard> $guards
     */
    public function __construct(iterable $guards = [])
    {
        foreach ($guards as $name => $guard) {
            $this->guards[$name] = $guard;
        }
    }

    public function register(string $name, WebhookGuard $guard): void
    {
        $this->guards[$name] = $guard;
    }

    public function get(string $name = 'default'): WebhookGuard
    {
        if (!isset($this->guards[$name])) {
            throw new ConfigurationException(sprintf('Gatekeeper Symfony guard "%s" is not registered.', $name));
        }

        return $this->guards[$name];
    }
}
