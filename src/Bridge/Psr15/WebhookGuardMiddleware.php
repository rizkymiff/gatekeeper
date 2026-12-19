<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Psr15;

use Closure;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RizkyMiff\Gatekeeper\Exception\InFlightConflictException;
use RizkyMiff\Gatekeeper\Exception\ReplayDetectedException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\WebhookGuard;
use RizkyMiff\Gatekeeper\WebhookRequest;
use Throwable;

final readonly class WebhookGuardMiddleware implements MiddlewareInterface
{
    /**
     * @param (Closure(VerificationFailedException, ServerRequestInterface): ResponseInterface)|null $failureResponder
     */
    public function __construct(
        private WebhookGuard $guard,
        private ResponseFactoryInterface $responseFactory,
        private ?Closure $failureResponder = null,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $body = $request->getBody();
        if ($body->isSeekable()) {
            $body->rewind();
        }
        $rawBody = (string) $body;
        if ($body->isSeekable()) {
            $body->rewind();
        }

        /** @var array<string, list<string>> $headers */
        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            $headers[(string) $name] = array_values($values);
        }

        $webhookRequest = new WebhookRequest(
            rawBody: $rawBody,
            headers: $headers,
            method: $request->getMethod(),
            uri: (string) $request->getUri(),
        );

        try {
            $result = $this->guard->begin($webhookRequest);
        } catch (VerificationFailedException $e) {
            if ($this->failureResponder !== null) {
                return ($this->failureResponder)($e, $request);
            }

            $status = ($e instanceof ReplayDetectedException || $e instanceof InFlightConflictException) ? 409 : 401;
            $response = $this->responseFactory->createResponse($status)->withHeader('Content-Type', 'application/json');
            $payload = json_encode([
                'error' => $e->result->reason !== null ? $e->result->reason->value : 'verification_failed',
                'message' => $e->getMessage(),
            ]);
            if (is_string($payload)) {
                $response->getBody()->write($payload);
            }

            return $response;
        }

        try {
            $response = $handler->handle($request);
        } catch (Throwable $e) {
            $this->guard->release($result);
            throw $e;
        }

        if ($response->getStatusCode() >= 200 && $response->getStatusCode() < 300) {
            $this->guard->commit($result);
        } else {
            $this->guard->release($result);
        }

        return $response;
    }
}
