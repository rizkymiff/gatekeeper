<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit\Replay;

use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Replay\DefaultReplayKeyResolver;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookRequest;

final class DefaultReplayKeyResolverTest extends TestCase
{
    public function testIgnoresUnsignedDeliveryIdHeadersByDefault(): void
    {
        $resolver = new DefaultReplayKeyResolver();
        $result = VerificationResult::passed(timestamp: 1700000000, signature: 'sig123');

        $req = new WebhookRequest('{"a":1}', [
            'X-Delivery-Id' => 'deliv_2',
            'Webhook-Id' => 'wh_1',
        ]);

        $key = $resolver->resolve($req, $result);
        self::assertSame('sig:' . hash('sha256', '1700000000:sig123'), $key);
    }

    public function testPrefersExplicitlyConfiguredDeliveryIdHeadersInPriorityOrder(): void
    {
        $resolver = new DefaultReplayKeyResolver(idHeaders: ['webhook-id', 'x-delivery-id']);
        $result = VerificationResult::passed(timestamp: 1700000000, signature: 'sig123');

        $req = new WebhookRequest('{"a":1}', [
            'X-Delivery-Id' => 'deliv_2',
            'Webhook-Id' => 'wh_1',
        ]);

        $key = $resolver->resolve($req, $result);
        self::assertSame('id:' . hash('sha256', 'webhook-id:wh_1'), $key);
    }

    public function testFallsBackToTimestampAndSignatureNotRawBody(): void
    {
        $resolver = new DefaultReplayKeyResolver();
        $sameBody = '{"order_id":"ORD-1","status":"PAID"}';

        $req1 = new WebhookRequest($sameBody, []);
        $res1 = VerificationResult::passed(timestamp: 1700000000, signature: 'sig_first');

        $req2 = new WebhookRequest($sameBody, []);
        $res2 = VerificationResult::passed(timestamp: 1700000060, signature: 'sig_resend');

        $key1 = $resolver->resolve($req1, $res1);
        $key2 = $resolver->resolve($req2, $res2);

        self::assertNotNull($key1);
        self::assertNotNull($key2);
        self::assertStringStartsWith('sig:', $key1);
        self::assertNotSame($key1, $key2);
    }

    public function testReturnsNullWhenNoIdHeaderAndNoSignatureOrFallbackDisabled(): void
    {
        $resolver = new DefaultReplayKeyResolver();
        $req = new WebhookRequest('{"a":1}', []);
        $staticResult = VerificationResult::passed(timestamp: null, signature: null);

        self::assertNull($resolver->resolve($req, $staticResult));

        $noFallback = new DefaultReplayKeyResolver(fallbackToSignature: false);
        self::assertNull($noFallback->resolve($req, VerificationResult::passed(timestamp: 1700000000, signature: 'sig')));

        // Unsigned proxy header X-Request-Id is NOT trusted by default
        $reqWithProxyId = new WebhookRequest('{"a":1}', ['X-Request-Id' => 'proxy-123']);
        $key = $resolver->resolve($reqWithProxyId, VerificationResult::passed(timestamp: 1700000000, signature: 'sig_abc'));
        self::assertNotNull($key);
        self::assertStringStartsWith('sig:', $key);
    }
}
