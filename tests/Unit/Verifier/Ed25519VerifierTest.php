<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit\Verifier;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Clock\FrozenClock;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\Verifier\Ed25519Verifier;
use RizkyMiff\Gatekeeper\WebhookRequest;

final class Ed25519VerifierTest extends TestCase
{
    public function testVerifiesHexAndBase64WithKeyRotationAndTimestamp(): void
    {
        $kp1 = sodium_crypto_sign_keypair();
        $pk1 = sodium_crypto_sign_publickey($kp1);
        $sk1 = sodium_crypto_sign_secretkey($kp1);

        $kp2 = sodium_crypto_sign_keypair();
        $pk2 = sodium_crypto_sign_publickey($kp2);

        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));
        $body = '{"type":1}';
        $ts = '1700000000';
        $sig = sodium_crypto_sign_detached("{$ts}.{$body}", $sk1);

        $verifier = new Ed25519Verifier(
            publicKeys: [bin2hex($pk2), bin2hex($pk1)],
            signatureHeader: 'X-Signature-Ed25519',
            encoding: 'hex',
            keyEncoding: 'hex',
            timestampHeader: 'X-Signature-Timestamp',
            timestampToleranceSeconds: 300,
            clock: $clock,
        );

        $ok = $verifier->verify(new WebhookRequest($body, [
            'X-Signature-Ed25519' => bin2hex($sig),
            'X-Signature-Timestamp' => $ts,
        ]));
        self::assertTrue($ok->valid);
        self::assertSame(1700000000, $ok->timestamp);

        $b64Verifier = new Ed25519Verifier(
            publicKeys: base64_encode($pk1),
            signatureHeader: 'X-Sig',
            encoding: 'base64',
            keyEncoding: 'base64',
        );
        $b64Sig = sodium_crypto_sign_detached($body, $sk1);
        self::assertTrue($b64Verifier->verify(new WebhookRequest($body, ['X-Sig' => base64_encode($b64Sig)]))->valid);
    }

    public function testRejectsWrongLengthOrMalformedSignatureWithoutThrowingSodiumException(): void
    {
        $kp = sodium_crypto_sign_keypair();
        $pk = sodium_crypto_sign_publickey($kp);

        $verifier = new Ed25519Verifier(
            publicKeys: $pk,
            signatureHeader: 'X-Sig',
            encoding: 'hex',
            keyEncoding: 'raw',
        );

        $short = $verifier->verify(new WebhookRequest('{}', ['X-Sig' => 'deadbeef']));
        self::assertFalse($short->valid);
        self::assertSame(FailureReason::InvalidSignature, $short->reason);

        $garbage = $verifier->verify(new WebhookRequest('{}', ['X-Sig' => 'zzzz!not-hex']));
        self::assertFalse($garbage->valid);
        self::assertSame(FailureReason::InvalidSignature, $garbage->reason);
    }

    public function testRejectsInvalidKeyLengthWithConfigurationException(): void
    {
        $this->expectException(ConfigurationException::class);
        new Ed25519Verifier(publicKeys: 'deadbeef', signatureHeader: 'X-Sig', keyEncoding: 'hex');
    }

    public function testCanonicalizesHexAndBase64SignatureToPreventReplayBypass(): void
    {
        $kp = sodium_crypto_sign_keypair();
        $pk = sodium_crypto_sign_publickey($kp);
        $sk = sodium_crypto_sign_secretkey($kp);
        $body = '{"event":"canonical_ed25519"}';
        $sig = sodium_crypto_sign_detached($body, $sk);

        $hexVerifier = new Ed25519Verifier(publicKeys: bin2hex($pk), signatureHeader: 'X-Sig', encoding: 'hex');
        $r1 = $hexVerifier->verify(new WebhookRequest($body, ['X-Sig' => strtolower(bin2hex($sig))]));
        $r2 = $hexVerifier->verify(new WebhookRequest($body, ['X-Sig' => strtoupper(bin2hex($sig))]));
        self::assertTrue($r1->valid);
        self::assertTrue($r2->valid);
        self::assertSame($r1->signature, $r2->signature);

        $b64Verifier = new Ed25519Verifier(publicKeys: base64_encode($pk), signatureHeader: 'X-Sig', encoding: 'base64', keyEncoding: 'base64');
        $b64 = base64_encode($sig);
        $spaced = substr($b64, 0, 8) . "\n " . substr($b64, 8);
        $b1 = $b64Verifier->verify(new WebhookRequest($body, ['X-Sig' => $b64]));
        $b2 = $b64Verifier->verify(new WebhookRequest($body, ['X-Sig' => $spaced]));
        self::assertTrue($b1->valid);
        self::assertTrue($b2->valid);
        self::assertSame($b1->signature, $b2->signature);
    }
}
