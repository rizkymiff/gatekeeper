<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge;

use RizkyMiff\Gatekeeper\WebhookRequest;
use Symfony\Component\HttpFoundation\Request;

/**
 * @internal
 */
final class HttpFoundationRequestMapper
{
    public static function toWebhookRequest(Request $request): WebhookRequest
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
