<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit\Verifier;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Clock\FrozenClock;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\Verifier\Support\TimestampValidator;

final class TimestampValidatorTest extends TestCase
{
    public function testAcceptsUnixEpochAndIso8601WithinTolerance(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));

        $epoch = TimestampValidator::validate('1699999800', 300, $clock);
        self::assertTrue($epoch->valid);
        self::assertSame(1699999800, $epoch->timestamp);
        self::assertNull($epoch->reason);

        $iso = TimestampValidator::validate('2023-11-14T22:13:20Z', 300, $clock);
        self::assertTrue($iso->valid);
        self::assertSame(1700000000, $iso->timestamp);
        self::assertNull($iso->reason);
    }

    public function testRejectsMissingExpiredFutureAndGarbageTimestamps(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));

        self::assertSame(FailureReason::MissingTimestamp, TimestampValidator::validate(null, 300, $clock)->reason);
        self::assertSame(FailureReason::MissingTimestamp, TimestampValidator::validate('   ', 300, $clock)->reason);
        self::assertSame(FailureReason::InvalidTimestamp, TimestampValidator::validate('0', 300, $clock)->reason);
        self::assertSame(FailureReason::InvalidTimestamp, TimestampValidator::validate('-10', 300, $clock)->reason);
        self::assertSame(FailureReason::InvalidTimestamp, TimestampValidator::validate('123abc', 300, $clock)->reason);
        self::assertSame(FailureReason::InvalidTimestamp, TimestampValidator::validate('not-a-date', 300, $clock)->reason);
        self::assertSame(FailureReason::InvalidTimestamp, TimestampValidator::validate('99999999999999999999', 0, $clock)->reason);
        self::assertSame(FailureReason::InvalidTimestamp, TimestampValidator::validate('2023-11-14 next tuesday 22:13:20', 0, $clock)->reason);
        self::assertSame(FailureReason::InvalidTimestamp, TimestampValidator::validate('2023-11-14T22:13:20', 0, $clock)->reason);

        $expired = TimestampValidator::validate('1699999699', 300, $clock);
        self::assertFalse($expired->valid);
        self::assertSame(FailureReason::TimestampExpired, $expired->reason);
        self::assertSame(1699999699, $expired->timestamp);

        $future = TimestampValidator::validate('1700000301', 300, $clock);
        self::assertFalse($future->valid);
        self::assertSame(FailureReason::TimestampFuture, $future->reason);
        self::assertSame(1700000301, $future->timestamp);
    }

    public function testZeroToleranceDisablesAgeCheckButStillParsesTimestamp(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));

        $old = TimestampValidator::validate('1600000000', 0, $clock);
        self::assertTrue($old->valid);
        self::assertSame(1600000000, $old->timestamp);

        $farFuture = TimestampValidator::validate('1900000000', 0, $clock);
        self::assertTrue($farFuture->valid);
        self::assertSame(1900000000, $farFuture->timestamp);
    }
}
