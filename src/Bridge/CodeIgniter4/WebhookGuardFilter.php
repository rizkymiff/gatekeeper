<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\CodeIgniter4;

use CodeIgniter\Filters\FilterInterface;
use CodeIgniter\HTTP\Header;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use CodeIgniter\Config\Services;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\Exception\InFlightConflictException;
use RizkyMiff\Gatekeeper\Exception\ReplayDetectedException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\WebhookRequest;
use WeakMap;

final class WebhookGuardFilter implements FilterInterface
{
    /** @var WeakMap<RequestInterface, PendingLock> */
    private WeakMap $pending;

    public function __construct(
        private readonly ?GatekeeperConfig $config = null,
    ) {
        /** @var WeakMap<RequestInterface, PendingLock> $map */
        $map = new WeakMap();
        $this->pending = $map;
    }

    /**
     * @param list<string>|null $arguments
     */
    public function before(RequestInterface $request, $arguments = null): ?ResponseInterface
    {
        $config = $this->resolveConfig();
        $guardName = is_array($arguments) && isset($arguments[0]) && $arguments[0] !== '' ? $arguments[0] : 'default';
        $guard = $config->guard($guardName);

        try {
            $result = $guard->begin(self::toWebhookRequest($request));
            $this->pending[$request] = new PendingLock($guard, $result);

            return null;
        } catch (VerificationFailedException $e) {
            if ($config->failureResponder !== null) {
                return ($config->failureResponder)($e);
            }

            $status = ($e instanceof ReplayDetectedException || $e instanceof InFlightConflictException) ? 409 : 401;
            $payload = [
                'error' => $e->result->reason !== null ? $e->result->reason->value : 'verification_failed',
                'message' => $e->getMessage(),
            ];

            if ($config->responseFactory !== null) {
                return ($config->responseFactory)($status, $payload);
            }

            $response = Services::response();
            $response->setStatusCode($status);
            $response->setHeader('Content-Type', 'application/json');
            $response->setBody((string) json_encode($payload));

            return $response;
        }
    }

    /**
     * @param list<string>|null $arguments
     */
    public function after(RequestInterface $request, ResponseInterface $response, $arguments = null): ?ResponseInterface
    {
        if (!isset($this->pending[$request])) {
            return null;
        }

        $pending = $this->pending[$request];
        $pending->disarm();
        unset($this->pending[$request]);

        $status = $response->getStatusCode();
        if ($status >= 200 && $status < 300) {
            $pending->guard->commit($pending->result);
        } else {
            $pending->guard->release($pending->result);
        }

        return null;
    }

    private function resolveConfig(): GatekeeperConfig
    {
        if ($this->config !== null) {
            return $this->config;
        }

        if (function_exists('config')) {
            $cfg = config('Gatekeeper');
            if ($cfg instanceof GatekeeperConfig) {
                return $cfg;
            }
        }

        throw new ConfigurationException('GatekeeperConfig was not provided and Config\\Gatekeeper could not be resolved.');
    }

    private static function toWebhookRequest(RequestInterface $request): WebhookRequest
    {
        $body = $request->getBody();
        $rawBody = is_string($body) ? $body : '';

        /** @var array<string, list<string>> $headers */
        $headers = [];
        foreach ($request->headers() as $name => $header) {
            if ($header instanceof Header) {
                $val = $header->getValue();
                if (is_array($val)) {
                    $headers[(string) $name] = array_values(array_map(static fn (mixed $v): string => is_scalar($v) ? (string) $v : '', $val));
                } elseif (is_scalar($val)) {
                    $headers[(string) $name] = [(string) $val];
                }
            }
        }

        return new WebhookRequest(
            rawBody: $rawBody,
            headers: $headers,
            method: $request->getMethod(),
            uri: (string) $request->getUri(),
        );
    }
}
