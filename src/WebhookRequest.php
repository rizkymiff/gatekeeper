<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper;

final readonly class WebhookRequest
{
    /** @var array<string, list<string>> */
    public array $headers;

    /**
     * @param array<string, string|list<string>> $headers
     */
    public function __construct(
        public string $rawBody,
        array $headers = [],
        public string $method = 'POST',
        public string $uri = '',
    ) {
        $normalized = [];
        foreach ($headers as $name => $value) {
            $key = strtolower(trim($name));
            if ($key === '') {
                continue;
            }
            $values = is_array($value) ? array_values($value) : [$value];
            $normalized[$key] = isset($normalized[$key])
                ? [...$normalized[$key], ...$values]
                : $values;
        }
        $this->headers = $normalized;
    }

    public function header(string $name): ?string
    {
        $values = $this->headers[strtolower(trim($name))] ?? null;
        if ($values === null || $values === []) {
            return null;
        }

        return $values[0];
    }

    /**
     * @return list<string>
     */
    public function headerValues(string $name): array
    {
        return $this->headers[strtolower(trim($name))] ?? [];
    }

    public static function fromGlobals(): self
    {
        $rawBody = file_get_contents('php://input');
        if ($rawBody === false) {
            $rawBody = '';
        }

        /** @var array<string, string> $headers */
        $headers = [];
        if (function_exists('getallheaders')) {
            /** @var array<string, string>|false $all */
            $all = getallheaders();
            if (is_array($all)) {
                foreach ($all as $name => $value) {
                    $headers[(string) $name] = (string) $value;
                }
            }
        }

        if ($headers === []) {
            foreach ($_SERVER as $key => $value) {
                if (!is_string($value)) {
                    continue;
                }
                if (str_starts_with($key, 'HTTP_')) {
                    $headerName = str_replace('_', '-', substr($key, 5));
                    $headers[$headerName] = $value;
                } elseif ($key === 'CONTENT_TYPE') {
                    $headers['Content-Type'] = $value;
                } elseif ($key === 'CONTENT_LENGTH') {
                    $headers['Content-Length'] = $value;
                }
            }
        }

        $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
            ? $_SERVER['REQUEST_METHOD']
            : 'POST';
        $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])
            ? $_SERVER['REQUEST_URI']
            : '';

        return new self($rawBody, $headers, $method, $uri);
    }
}
