<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Replay;

use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookRequest;

final readonly class DefaultReplayKeyResolver implements ReplayKeyResolverInterface
{
    /** @var list<string> */
    private array $idHeaders;

    /**
     * @param list<string> $idHeaders Only include headers that your webhook provider signs.
     */
    public function __construct(
        array $idHeaders = [],
        private bool $fallbackToSignature = true,
    ) {
        $normalized = [];
        foreach ($idHeaders as $header) {
            $trimmed = strtolower(trim($header));
            if ($trimmed !== '') {
                $normalized[] = $trimmed;
            }
        }
        $this->idHeaders = $normalized;
    }

    public function resolve(WebhookRequest $request, VerificationResult $result): ?string
    {
        foreach ($this->idHeaders as $headerName) {
            $value = $request->header($headerName);
            if ($value !== null && trim($value) !== '') {
                return 'id:' . hash('sha256', $headerName . ':' . trim($value));
            }
        }

        if ($this->fallbackToSignature && $result->signature !== null && $result->signature !== '') {
            $tsPart = $result->timestamp !== null ? (string) $result->timestamp : '';

            return 'sig:' . hash('sha256', $tsPart . ':' . $result->signature);
        }

        return null;
    }
}
