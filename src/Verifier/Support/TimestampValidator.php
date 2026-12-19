<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier\Support;

use DateTimeImmutable;
use RizkyMiff\Gatekeeper\Clock\ClockInterface;
use RizkyMiff\Gatekeeper\FailureReason;

final class TimestampValidator
{
    public static function validate(
        ?string $rawTimestamp,
        int $toleranceSeconds,
        ClockInterface $clock,
    ): TimestampValidationResult {
        if ($rawTimestamp === null || trim($rawTimestamp) === '') {
            return new TimestampValidationResult(
                valid: false,
                reason: FailureReason::MissingTimestamp,
                message: 'Missing webhook timestamp.',
            );
        }

        $trimmed = trim($rawTimestamp);
        $parsed = self::parseTimestamp($trimmed);
        if ($parsed === null) {
            return new TimestampValidationResult(
                valid: false,
                reason: FailureReason::InvalidTimestamp,
                message: 'Invalid webhook timestamp format.',
            );
        }

        if ($toleranceSeconds > 0) {
            $now = $clock->now()->getTimestamp();
            $diff = $now - $parsed;

            if ($diff > $toleranceSeconds) {
                return new TimestampValidationResult(
                    valid: false,
                    timestamp: $parsed,
                    reason: FailureReason::TimestampExpired,
                    message: 'Webhook timestamp is outside the allowed tolerance window.',
                );
            }

            if ($diff < -$toleranceSeconds) {
                return new TimestampValidationResult(
                    valid: false,
                    timestamp: $parsed,
                    reason: FailureReason::TimestampFuture,
                    message: 'Webhook timestamp is too far in the future.',
                );
            }
        }

        return new TimestampValidationResult(valid: true, timestamp: $parsed);
    }

    private static function parseTimestamp(string $value): ?int
    {
        if (preg_match('/^[0-9]+$/', $value) === 1) {
            $normalized = ltrim($value, '0');
            if ($normalized === '') {
                return null;
            }
            $intVal = (int) $normalized;
            if ((string) $intVal !== $normalized || $intVal <= 0) {
                return null;
            }

            return $intVal;
        }

        // Strict RFC-3339 / ISO-8601 timestamp with explicit timezone (Z or +/-HH:MM)
        if (preg_match('/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/i', $value) !== 1) {
            return null;
        }

        try {
            $dt = new DateTimeImmutable($value);
        } catch (\Throwable) {
            return null;
        }

        $ts = $dt->getTimestamp();

        return $ts > 0 ? $ts : null;
    }
}
