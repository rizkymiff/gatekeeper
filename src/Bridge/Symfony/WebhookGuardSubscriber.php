<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Symfony;

use Closure;
use ReflectionClass;
use ReflectionFunction;
use ReflectionMethod;
use RizkyMiff\Gatekeeper\Bridge\Symfony\Attribute\VerifyWebhook;
use RizkyMiff\Gatekeeper\Exception\InFlightConflictException;
use RizkyMiff\Gatekeeper\Exception\ReplayDetectedException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookGuard;
use RizkyMiff\Gatekeeper\WebhookRequest;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final readonly class WebhookGuardSubscriber implements EventSubscriberInterface
{
    private const ATTR_PENDING = '_gatekeeper_pending';

    /**
     * @param (Closure(VerificationFailedException, Request): Response)|null $failureResponder
     */
    public function __construct(
        private GuardRegistry $registry,
        private ?Closure $failureResponder = null,
    ) {
    }

    /**
     * @return array<string, array{0: string, 1: int}>
     */
    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::CONTROLLER => ['onController', 100],
            KernelEvents::RESPONSE => ['onResponse', -100],
            KernelEvents::EXCEPTION => ['onException', 255],
        ];
    }

    public function onController(ControllerEvent $event): void
    {
        $attribute = $this->resolveAttribute($event->getController());
        if ($attribute === null) {
            return;
        }

        $request = $event->getRequest();
        $guard = $this->registry->get($attribute->guard);

        try {
            $result = $guard->begin(self::toWebhookRequest($request));
            $request->attributes->set(self::ATTR_PENDING, [$guard, $result]);
        } catch (VerificationFailedException $e) {
            $response = $this->buildFailureResponse($e, $request);
            $event->setController(static fn (): Response => $response);
        }
    }

    public function onResponse(ResponseEvent $event): void
    {
        $pending = $this->popPending($event->getRequest());
        if ($pending === null) {
            return;
        }

        [$guard, $result] = $pending;
        $status = $event->getResponse()->getStatusCode();
        if ($status >= 200 && $status < 300) {
            $guard->commit($result);
        } else {
            $guard->release($result);
        }
    }

    public function onException(ExceptionEvent $event): void
    {
        $pending = $this->popPending($event->getRequest());
        if ($pending === null) {
            return;
        }

        [$guard, $result] = $pending;
        $guard->release($result);
    }

    /**
     * @return array{0: WebhookGuard, 1: VerificationResult}|null
     */
    private function popPending(Request $request): ?array
    {
        $pending = $request->attributes->get(self::ATTR_PENDING);
        $request->attributes->remove(self::ATTR_PENDING);

        if (is_array($pending) && isset($pending[0], $pending[1]) && $pending[0] instanceof WebhookGuard && $pending[1] instanceof VerificationResult) {
            return [$pending[0], $pending[1]];
        }

        return null;
    }

    private function resolveAttribute(callable $controller): ?VerifyWebhook
    {
        if (is_array($controller) && count($controller) === 2 && (is_object($controller[0]) || is_string($controller[0]))) {
            $method = new ReflectionMethod($controller[0], $controller[1]);
            $methodAttrs = $method->getAttributes(VerifyWebhook::class);
            if ($methodAttrs !== []) {
                return $methodAttrs[0]->newInstance();
            }

            $class = new ReflectionClass($controller[0]);
            $classAttrs = $class->getAttributes(VerifyWebhook::class);
            if ($classAttrs !== []) {
                return $classAttrs[0]->newInstance();
            }

            return null;
        }

        if (is_object($controller) && !$controller instanceof Closure) {
            $class = new ReflectionClass($controller);
            $classAttrs = $class->getAttributes(VerifyWebhook::class);
            if ($classAttrs !== []) {
                return $classAttrs[0]->newInstance();
            }

            if ($class->hasMethod('__invoke')) {
                $invokeAttrs = $class->getMethod('__invoke')->getAttributes(VerifyWebhook::class);
                if ($invokeAttrs !== []) {
                    return $invokeAttrs[0]->newInstance();
                }
            }

            return null;
        }

        if ($controller instanceof Closure) {
            $fn = new ReflectionFunction($controller);
            $attrs = $fn->getAttributes(VerifyWebhook::class);
            if ($attrs !== []) {
                return $attrs[0]->newInstance();
            }
        }

        return null;
    }

    private function buildFailureResponse(VerificationFailedException $e, Request $request): Response
    {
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

    private static function toWebhookRequest(Request $request): WebhookRequest
    {
        /** @var array<string, list<string>> $headers */
        $headers = [];
        foreach ($request->headers->all() as $name => $values) {
            $filtered = [];
            foreach ($values as $v) {
                if (is_string($v)) {
                    $filtered[] = $v;
                }
            }
            if ($filtered !== []) {
                $headers[(string) $name] = $filtered;
            }
        }

        return new WebhookRequest(
            rawBody: $request->getContent(),
            headers: $headers,
            method: $request->getMethod(),
            uri: $request->getRequestUri(),
        );
    }
}
