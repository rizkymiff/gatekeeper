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
            $intVal = (int) $value;

            return $intVal > 0 ? $intVal : null;
        }

        if (preg_match('/^-?[0-9]+/', $value) === 1 && !str_contains($value, '-') && !str_contains($value, ':')) {
            return null;
        }

        // Strict ISO-8601 / RFC-3339 check (must contain date separator and time separator)
        if (!str_contains($value, '-') || !str_contains($value, ':')) {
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
