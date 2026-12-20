<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Laravel;

use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use RizkyMiff\Gatekeeper\Bridge\HttpFoundationRequestMapper;
use RizkyMiff\Gatekeeper\Exception\InFlightConflictException;
use RizkyMiff\Gatekeeper\Exception\ReplayDetectedException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Octane-safe Laravel middleware for inbound webhook verification.
 */
final readonly class WebhookGuardMiddleware
{
    /**
     * @param (Closure(VerificationFailedException, Request): Response)|null $failureResponder
     */
    public function __construct(
        private GuardManager $manager,
        private ?Closure $failureResponder = null,
    ) {
    }

    /**
     * @param Closure(Request): Response $next
     */
    public function handle(Request $request, Closure $next, string $guard = 'default'): Response
    {
        $webhookRequest = HttpFoundationRequestMapper::toWebhookRequest($request);
        $resolvedGuard = $this->manager->guard($guard);

        try {
            $result = $resolvedGuard->begin($webhookRequest);
        } catch (VerificationFailedException $e) {
            if ($this->failureResponder !== null) {
                return ($this->failureResponder)($e, $request);
            }

            $status = ($e instanceof ReplayDetectedException || $e instanceof InFlightConflictException)
                ? Response::HTTP_CONFLICT
                : Response::HTTP_UNAUTHORIZED;

            return new JsonResponse([
                'error' => $e->result->reason !== null ? $e->result->reason->value : 'verification_failed',
                'message' => $e->getMessage(),
            ], $status);
        }

        try {
            $response = $next($request);
        } catch (Throwable $e) {
            $resolvedGuard->release($result);
            throw $e;
        }

        if ($response->getStatusCode() >= 200 && $response->getStatusCode() < 300) {
            $resolvedGuard->commit($result);
        } else {
            $resolvedGuard->release($result);
        }

        return $response;
    }
}
