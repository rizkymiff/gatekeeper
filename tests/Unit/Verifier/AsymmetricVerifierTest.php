<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit\Verifier;

use DateTimeImmutable;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Clock\FrozenClock;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\Verifier\AsymmetricVerifier;
use RizkyMiff\Gatekeeper\WebhookRequest;

final class AsymmetricVerifierTest extends TestCase
{
    /**
     * @return array{private: OpenSSLAsymmetricKey, publicPem: string}
     */
    private static function generateRsaKeyPair(): array
    {
        $res = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $res);
        $details = openssl_pkey_get_details($res);
        self::assertIsArray($details);
        self::assertIsString($details['key']);

        return ['private' => $res, 'publicPem' => $details['key']];
    }

    /**
     * @return array{private: OpenSSLAsymmetricKey, publicPem: string}
     */
    private static function generateEcdsaKeyPair(): array
    {
        $res = openssl_pkey_new([
            'curve_name' => 'prime256v1',
            'private_key_type' => OPENSSL_KEYTYPE_EC,
        ]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $res);
        $details = openssl_pkey_get_details($res);
        self::assertIsArray($details);
        self::assertIsString($details['key']);

        return ['private' => $res, 'publicPem' => $details['key']];
    }

    public function testVerifiesRsaAndEcdsaWithKeyRotationAndTimestamp(): void
    {
        $rsaOld = self::generateRsaKeyPair();
        $rsaNew = self::generateRsaKeyPair();
        $ec = self::generateEcdsaKeyPair();

        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));
        $body = '{"event":"disbursement.completed"}';
        $ts = '1700000000';
        $payload = "{$ts}.{$body}";

        $sigOld = '';
        self::assertTrue(openssl_sign($payload, $sigOld, $rsaOld['private'], OPENSSL_ALGO_SHA256));

        $verifier = new AsymmetricVerifier(
            publicKeys: [$rsaNew['publicPem'], $rsaOld['publicPem']],
            signatureHeader: 'X-Signature',
            algorithm: OPENSSL_ALGO_SHA256,
            encoding: 'base64',
            timestampHeader: 'X-Timestamp',
            timestampToleranceSeconds: 300,
            clock: $clock,
        );

        $ok = $verifier->verify(new WebhookRequest($body, [
            'X-Signature' => base64_encode($sigOld),
            'X-Timestamp' => $ts,
        ]));
        self::assertTrue($ok->valid);
        self::assertSame(1700000000, $ok->timestamp);

        $tampered = $verifier->verify(new WebhookRequest('{"event":"tampered"}', [
            'X-Signature' => base64_encode($sigOld),
            'X-Timestamp' => $ts,
        ]));
        self::assertFalse($tampered->valid);
        self::assertSame(FailureReason::InvalidSignature, $tampered->reason);

        $ecSig = '';
        self::assertTrue(openssl_sign($body, $ecSig, $ec['private'], OPENSSL_ALGO_SHA256));
        $ecVerifier = new AsymmetricVerifier(
            publicKeys: $ec['publicPem'],
            signatureHeader: 'X-EC-Sig',
            encoding: 'hex',
        );
        self::assertTrue($ecVerifier->verify(new WebhookRequest($body, ['X-EC-Sig' => bin2hex($ecSig)]))->valid);
    }

    public function testRejectsMalformedEncodingAsInvalidSignature(): void
    {
        $rsa = self::generateRsaKeyPair();
        $verifier = new AsymmetricVerifier(publicKeys: $rsa['publicPem'], signatureHeader: 'X-Sig', encoding: 'hex');

        $res = $verifier->verify(new WebhookRequest('{}', ['X-Sig' => 'not-valid-hex!']));
        self::assertFalse($res->valid);
        self::assertSame(FailureReason::InvalidSignature, $res->reason);
    }

    public function testRejectsInvalidPemWithConfigurationException(): void
    {
        $this->expectException(ConfigurationException::class);
        new AsymmetricVerifier(publicKeys: 'not-a-pem', signatureHeader: 'X-Sig');
    }

    public function testCanonicalizesSignatureToPreventReplayBypass(): void
    {
        $rsa = self::generateRsaKeyPair();
        $body = '{"event":"canonical"}';
        $sig = '';
        self::assertTrue(openssl_sign($body, $sig, $rsa['private'], OPENSSL_ALGO_SHA256));

        $b64Verifier = new AsymmetricVerifier(publicKeys: $rsa['publicPem'], signatureHeader: 'X-Sig', encoding: 'base64');
        $canonicalB64 = base64_encode($sig);
        $spacedB64 = substr($canonicalB64, 0, 10) . " \n " . substr($canonicalB64, 10);

        $r1 = $b64Verifier->verify(new WebhookRequest($body, ['X-Sig' => $canonicalB64]));
        $r2 = $b64Verifier->verify(new WebhookRequest($body, ['X-Sig' => $spacedB64]));
        self::assertTrue($r1->valid);
        self::assertTrue($r2->valid);
        self::assertSame($r1->signature, $r2->signature);

        $hexVerifier = new AsymmetricVerifier(publicKeys: $rsa['publicPem'], signatureHeader: 'X-Sig', encoding: 'hex');
        $rHex1 = $hexVerifier->verify(new WebhookRequest($body, ['X-Sig' => strtolower(bin2hex($sig))]));
        $rHex2 = $hexVerifier->verify(new WebhookRequest($body, ['X-Sig' => strtoupper(bin2hex($sig))]));
        self::assertTrue($rHex1->valid);
        self::assertTrue($rHex2->valid);
        self::assertSame($rHex1->signature, $rHex2->signature);
    }

    public function testRejectsInvalidAlgorithmWithConfigurationException(): void
    {
        $rsa = self::generateRsaKeyPair();
        $this->expectException(ConfigurationException::class);
        new AsymmetricVerifier(publicKeys: $rsa['publicPem'], signatureHeader: 'X-Sig', algorithm: 'not_a_real_algo');
    }
}
