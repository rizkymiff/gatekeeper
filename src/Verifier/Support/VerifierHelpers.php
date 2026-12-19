<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier\Support;

use Closure;
use RizkyMiff\Gatekeeper\Clock\ClockInterface;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookRequest;

/**
 * Shared internal helpers for timestamp validation, signature extraction,
 * payload construction, and strict hex decoding across verifiers.
 *
 * @internal
 */
final class VerifierHelpers
{
    public static function assertValidTimestampHeader(?string $timestampHeader): void
    {
        if ($timestampHeader !== null && trim($timestampHeader) === '') {
            throw new ConfigurationException('Timestamp header name must not be empty when configured.');
        }
    }

    /**
     * @param (Closure(string): ?string)|null $timestampExtractor
     * @return array{error: ?VerificationResult, raw: ?string, parsed: ?int}
     */
    public static function resolveTimestamp(
        WebhookRequest $request,
        ?string $timestampHeader,
        int $toleranceSeconds,
        ?Closure $timestampExtractor,
        ClockInterface $clock,
    ): array {
        if ($timestampHeader === null) {
            return ['error' => null, 'raw' => null, 'parsed' => null];
        }

        $headerValue = $request->header($timestampHeader);
        $rawTimestamp = ($headerValue !== null && $timestampExtractor !== null)
            ? $timestampExtractor($headerValue)
            : $headerValue;

        $tsResult = TimestampValidator::validate($rawTimestamp, $toleranceSeconds, $clock);
        if (!$tsResult->valid) {
            return [
                'error' => VerificationResult::failed(
                    reason: $tsResult->reason ?? FailureReason::InvalidTimestamp,
                    message: $tsResult->message,
                    timestamp: $tsResult->timestamp,
                ),
                'raw' => null,
                'parsed' => null,
            ];
        }

        return [
            'error' => null,
            'raw' => $rawTimestamp !== null ? trim($rawTimestamp) : null,
            'parsed' => $tsResult->timestamp,
        ];
    }

    /**
     * @param (Closure(string): list<string>)|null $signatureExtractor
     * @return list<string>
     */
    public static function extractCandidates(
        string $headerValue,
        ?Closure $signatureExtractor,
        string $signaturePrefix = '',
    ): array {
        if ($signatureExtractor !== null) {
            return array_values(array_filter(
                array_map(static fn (string $v): string => trim($v), $signatureExtractor($headerValue)),
                static fn (string $v): bool => $v !== '',
            ));
        }

        $trimmed = trim($headerValue);
        if ($signaturePrefix !== '') {
            if (!str_starts_with($trimmed, $signaturePrefix)) {
                return [];
            }
            $trimmed = substr($trimmed, strlen($signaturePrefix));
        }

        return $trimmed !== '' ? [$trimmed] : [];
    }

    /**
     * @param (Closure(WebhookRequest, ?string): string)|null $signedPayloadBuilder
     */
    public static function buildSignedPayload(
        WebhookRequest $request,
        ?string $rawTimestamp,
        ?Closure $signedPayloadBuilder,
    ): string {
        if ($signedPayloadBuilder !== null) {
            return $signedPayloadBuilder($request, $rawTimestamp);
        }

        return $rawTimestamp !== null ? "{$rawTimestamp}.{$request->rawBody}" : $request->rawBody;
    }

    public static function decodeBinary(string $candidate, string $encoding): ?string
    {
        if ($encoding === 'base64') {
            $decoded = base64_decode($candidate, true);

            return $decoded !== false ? $decoded : null;
        }

        if (strlen($candidate) % 2 !== 0 || !ctype_xdigit($candidate)) {
            return null;
        }

        $decoded = hex2bin($candidate);

        return $decoded !== false ? $decoded : null;
    }
}
