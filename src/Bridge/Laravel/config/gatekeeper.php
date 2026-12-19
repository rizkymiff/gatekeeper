<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Named Inbound Webhook Guards
    |--------------------------------------------------------------------------
    |
    | Supported drivers: "hmac", "asymmetric", "ed25519", "static_token".
    | Note for Laravel Octane: always use a shared cache store (e.g. "redis")
    | for replay_cache rather than an in-memory per-worker store.
    |
    */
    'guards' => [
        'default' => [
            'driver' => 'hmac',
            'secrets' => '',
            'signature_header' => 'X-Signature',
            'algorithm' => 'sha256',
            'encoding' => 'hex',
            'signature_prefix' => '',
            'timestamp_header' => 'X-Timestamp',
            'timestamp_tolerance' => 300,
            'replay_cache' => [
                'enabled' => true,
                'store' => null, // null uses Laravel's default cache store
                'prefix' => null, // defaults to "gatekeeper:<guard>:"
                'ttl' => 86400,
                'lock_ttl' => 30,
            ],
        ],
    ],
];
