<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper;

enum FailureReason: string
{
    case MissingSignature = 'missing_signature';
    case InvalidSignature = 'invalid_signature';
    case MissingTimestamp = 'missing_timestamp';
    case InvalidTimestamp = 'invalid_timestamp';
    case TimestampExpired = 'timestamp_expired';
    case TimestampFuture = 'timestamp_future';
    case ReplayDetected = 'replay_detected';
    case InFlightConflict = 'in_flight_conflict';
}
