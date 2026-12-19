<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit\Verifier;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Clock\FrozenClock;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\WebhookRequest;

final class HmacVerifierTest extends TestCase
{
    public function testValidatesHexAndBase64HmacWithOptionalPrefix(): void
    {
        $body = '{"event":"order.paid","amount":50000}';
        $secret = 'whsec_test_secret_123';

        $hexSig = strtoupper(hash_hmac('sha256', $body, $secret));
        $verifier = new HmacVerifier(
            secrets: $secret,
            signatureHeader: 'X-Hub-Signature-256',
            algorithm: 'sha256',
            encoding: 'hex',
            signaturePrefix: 'sha256=',
        );

        $res = $verifier->verify(new WebhookRequest($body, ['X-Hub-Signature-256' => 'sha256=' . $hexSig]));
        self::assertTrue($res->valid);
        self::assertSame(strtolower($hexSig), $res->signature);

        $b64Sig = base64_encode(hash_hmac('sha512', $body, $secret, true));
        $b64Verifier = new HmacVerifier(
            secrets: $secret,
            signatureHeader: 'X-Signature',
            algorithm: 'sha512',
            encoding: 'base64',
        );

        $resB64 = $b64Verifier->verify(new WebhookRequest($body, ['X-Signature' => $b64Sig]));
        self::assertTrue($resB64->valid);
        self::assertSame($b64Sig, $resB64->signature);
    }

    public function testSupportsSecretRotationWithMultipleSecrets(): void
    {
        $body = '{"id":"evt_1"}';
        $oldSecret = 'old_secret';
        $newSecret = 'new_secret';

        $verifier = new HmacVerifier(
            secrets: [$newSecret, $oldSecret],
            signatureHeader: 'X-Signature',
        );

        $oldSig = hash_hmac('sha256', $body, $oldSecret);
        $newSig = hash_hmac('sha256', $body, $newSecret);

        self::assertTrue($verifier->verify(new WebhookRequest($body, ['X-Signature' => $oldSig]))->valid);
        self::assertTrue($verifier->verify(new WebhookRequest($body, ['X-Signature' => $newSig]))->valid);
    }

    public function testRejectsTamperedBodyWrongSecretAndMissingSignatureWithoutLeakingSecret(): void
    {
        $secret = 'super_secret_do_not_leak';
        $body = '{"amount":100}';
        $expected = hash_hmac('sha256', $body, $secret);
        $verifier = new HmacVerifier(secrets: $secret, signatureHeader: 'X-Signature');

        $missing = $verifier->verify(new WebhookRequest($body, []));
        self::assertFalse($missing->valid);
        self::assertSame(FailureReason::MissingSignature, $missing->reason);

        $tampered = $verifier->verify(new WebhookRequest('{"amount":999}', ['X-Signature' => $expected]));
        self::assertFalse($tampered->valid);
        self::assertSame(FailureReason::InvalidSignature, $tampered->reason);
        self::assertStringNotContainsString($secret, $tampered->message);
        self::assertStringNotContainsString($expected, $tampered->message);
    }

    public function testValidatesTimestampAndDefaultTimestampDotBodyPayload(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));
        $secret = 'ts_secret';
        $body = '{"status":"ok"}';
        $ts = '1699999900';
        $sig = hash_hmac('sha256', "{$ts}.{$body}", $secret);

        $verifier = new HmacVerifier(
            secrets: $secret,
            signatureHeader: 'X-Signature',
            timestampHeader: 'X-Timestamp',
            timestampToleranceSeconds: 300,
            clock: $clock,
        );

        $ok = $verifier->verify(new WebhookRequest($body, [
            'X-Signature' => $sig,
            'X-Timestamp' => $ts,
        ]));
        self::assertTrue($ok->valid);
        self::assertSame(1699999900, $ok->timestamp);

        $expired = $verifier->verify(new WebhookRequest($body, [
            'X-Signature' => hash_hmac('sha256', "1699999000.{$body}", $secret),
            'X-Timestamp' => '1699999000',
        ]));
        self::assertFalse($expired->valid);
        self::assertSame(FailureReason::TimestampExpired, $expired->reason);
    }

    public function testSupportsCombinedKeyValueHeaderViaExtractors(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));
        $secret = 'stripe_like_secret';
        $body = '{"type":"charge.succeeded"}';
        $ts = '1700000000';
        $v1 = hash_hmac('sha256', "{$ts}.{$body}", $secret);
        $header = "t={$ts},v1=deadbeef,v1={$v1}";

        $verifier = new HmacVerifier(
            secrets: $secret,
            signatureHeader: 'X-Combined-Sig',
            timestampHeader: 'X-Combined-Sig',
            timestampToleranceSeconds: 300,
            signatureExtractor: static function (string $value): array {
                $sigs = [];
                foreach (explode(',', $value) as $part) {
                    if (str_starts_with(trim($part), 'v1=')) {
                        $sigs[] = substr(trim($part), 3);
                    }
                }

                return $sigs;
            },
            timestampExtractor: static function (string $value): ?string {
                foreach (explode(',', $value) as $part) {
                    if (str_starts_with(trim($part), 't=')) {
                        return substr(trim($part), 2);
                    }
                }

                return null;
            },
            clock: $clock,
        );

        $res = $verifier->verify(new WebhookRequest($body, ['X-Combined-Sig' => $header]));
        self::assertTrue($res->valid);
        self::assertSame(1700000000, $res->timestamp);
        self::assertSame($v1, $res->signature);
    }

    public function testRejectsInvalidConfigurationWithConfigurationException(): void
    {
        $this->expectException(ConfigurationException::class);
        new HmacVerifier(secrets: '   ', signatureHeader: 'X-Sig');
    }

    public function testRejectsUnsupportedAlgorithmWithConfigurationException(): void
    {
        $this->expectException(ConfigurationException::class);
        new HmacVerifier(secrets: 'secret', signatureHeader: 'X-Sig', algorithm: 'not_a_real_algo');
    }

    public function testRejectsInvalidEncodingWithConfigurationException(): void
    {
        $this->expectException(ConfigurationException::class);
        new HmacVerifier(secrets: 'secret', signatureHeader: 'X-Sig', encoding: 'ascii');
    }

    public function testRejectsEmptyTimestampHeaderWithConfigurationException(): void
    {
        $this->expectException(ConfigurationException::class);
        new HmacVerifier(secrets: 'secret', signatureHeader: 'X-Sig', timestampHeader: '  ');
    }

    public function testHandlesMalformedPrefixOrNonHexHeaderAsInvalidSignature(): void
    {
        $verifier = new HmacVerifier(
            secrets: 'secret',
            signatureHeader: 'X-Sig',
            signaturePrefix: 'sha256=',
        );

        $wrongPrefix = $verifier->verify(new WebhookRequest('{}', ['X-Sig' => 'md5=abcdef']));
        self::assertFalse($wrongPrefix->valid);
        self::assertSame(FailureReason::InvalidSignature, $wrongPrefix->reason);

        $garbage = $verifier->verify(new WebhookRequest('{}', ['X-Sig' => "sha256=\xFF\xFE"]));
        self::assertFalse($garbage->valid);
        self::assertSame(FailureReason::InvalidSignature, $garbage->reason);
    }
}
