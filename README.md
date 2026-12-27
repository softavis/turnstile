# softavis/turnstile

[![Latest Stable Version](https://img.shields.io/packagist/v/softavis/turnstile?style=flat-square)](https://packagist.org/packages/softavis/turnstile)
[![CI](https://img.shields.io/github/actions/workflow/status/softavis/turnstile/ci.yml?branch=support%2F1.x&style=flat-square&label=CI)](https://github.com/softavis/turnstile/actions/workflows/ci.yml)
[![Total Downloads](https://img.shields.io/packagist/dt/softavis/turnstile?style=flat-square)](https://packagist.org/packages/softavis/turnstile)
[![PHP requirement](https://img.shields.io/packagist/php-v/softavis/turnstile?style=flat-square)](https://github.com/softavis/turnstile/blob/support/1.x/composer.json)
[![License: MIT](https://img.shields.io/packagist/l/softavis/turnstile?style=flat-square)](https://github.com/softavis/turnstile/blob/support/1.x/LICENSE)

A small, framework-independent PHP library for verifying Cloudflare Turnstile tokens on the server. It provides a reusable verification layer with explicit security policies; a separate Symfony integration can consume the verifier interface without coupling this package to a framework.

This package only verifies tokens. It does not provide widgets, framework integrations, middleware, authentication, or CSRF handling.

## Why this package?

We want to reuse the same server-side Turnstile verification across projects and frameworks, with a framework-independent core and a separate Symfony integration. This architecture fits our needs and may fit yours; other packages remain valid choices.

- Explicit PSR-18 client and PSR-17 factories, without requiring a particular HTTP implementation or automatic discovery.
- Configurable expected action and hostname checks, with rejected verification distinguished from operational failure.
- A focused verification API without frontend rendering or application authentication logic.

## Requirements and installation

PHP 8.2 or later, the Filter and JSON extensions, and PSR-18/PSR-17 implementations are required. The library itself depends only on the PSR HTTP client and factory interfaces:

```sh
composer require softavis/turnstile:^1.1
```

For example, install Guzzle as a PSR-18 client and Guzzle PSR-7 as the PSR-17 request and stream factory:

```sh
composer require guzzlehttp/guzzle:^7.9 guzzlehttp/psr7:^2.7
```

The package does not select or discover a transport implementation. Supply the client and both factories explicitly.

## Usage

The example uses the new failure categories and optional exception redaction in 1.1. Only an accepted result permits the protected operation.

```php
<?php

declare(strict_types=1);

use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use Softavis\Turnstile\Exception\TurnstileException;
use Softavis\Turnstile\HttpTurnstileVerifier;
use Softavis\Turnstile\VerificationRequest;

$httpClient = new Client([
    'connect_timeout' => 3.0,
    'timeout' => 10.0,
]);
$psr17Factory = new HttpFactory();

// Obtain these values from your application's explicit configuration and form handling.
$secret = $configuration['turnstile_secret'];
$token = $submittedTurnstileToken;
$verifier = new HttpTurnstileVerifier($secret, $httpClient, $psr17Factory, $psr17Factory, redactExceptions: true);

try {
    $result = $verifier->verify(new VerificationRequest(
        response: $token,
        remoteIp: $trustedClientIp ?? null,
        expectedAction: 'signup',
        expectedHostnames: ['www.example.com', 'example.com'],
    ));

    if ($result->isOperationalFailure()) {
        // Record only a bounded category for diagnostics, never the submitted token.
        $category = $result->failureCategory();
        http_response_code(503);
        return;
    }

    if (!$result->isAccepted()) {
        // Reject the submission, including failures with an unknown cause.
        http_response_code(422);
        return;
    }
} catch (TurnstileException $exception) {
    // Reply with a generic unavailable message. Never replay the token.
    http_response_code(503);
    return;
}

// Only an accepted result reaches the protected operation.
```

`TurnstileVerifier` is the small interface intended for consumers such as the Symfony bundle. `HttpTurnstileVerifier` posts once to Cloudflare's HTTPS Siteverify endpoint. `VerificationResult::isAccepted()` is the acceptance check; the result also exposes Cloudflare error codes and available `hostname`, `action`, `challengeTimestamp`, and `cdata` metadata.

The Guzzle timeout values above are examples to adjust for your application. Timeout support and configuration come from the injected HTTP implementation; PSR-18 itself does not standardize timeout options.

### Expected action and hostname

Set `expectedAction` to an action value your application controls, and `expectedHostnames` to the exact hostname(s) it intends to accept. Do not derive either expectation from untrusted request data. Action comparison is exact. Hostname comparison is case-insensitive but exact: there is no suffix or wildcard matching. A missing Cloudflare response field rejects the verification whenever that expectation is configured. An empty hostname allowlist is invalid. Omitting either expectation disables that additional check; Cloudflare's own token validation still runs.

When supplied, `remoteIp` must be a valid IP address and `idempotencyKey` must be a UUID.

### Rejections and operational failures

An empty/whitespace-only token or a token longer than Cloudflare's documented 2,048-character limit is rejected locally without an HTTP call. Cloudflare `success: false` and configured action/hostname mismatches also produce a rejected result. Local rejection reasons are `RejectionReason` enum cases; Cloudflare's `errorCodes()` remain separate and preserve unknown future code strings.

Network/client failures, non-2xx HTTP status codes, and malformed responses throw typed exceptions under `Softavis\Turnstile\Exception\TurnstileException`: `TransportException`, `HttpStatusException`, and `ResponseException`. Invalid verifier configuration or request options throw `InvalidArgumentException`. Treat operational failures as inability to verify, not as acceptance.

### Failure classification in 1.1

`VerificationResult::failureCategory(): ?FailureCategory` returns a string-backed `Softavis\Turnstile\FailureCategory` or `null` on acceptance. Use `isAccepted()` as the only authorization gate. `isOperationalFailure(): bool` identifies **known** operational causes. It also returns false for unknown failures, so a false value alone cannot authorize a request.

For rejected results, the first matching row wins regardless of code order or duplicates.

| Priority | Category and backing value | Evidence | Operational |
| --- | --- | --- | --- |
| 1 | `ConfigurationError` / `configuration_error` | `missing-input-secret`, `invalid-input-secret` or `bad-request` | Yes |
| 2 | `ProviderError` / `provider_error` | `internal-error` | Yes |
| 3 | `Unknown` / `unknown` | Any unrecognized code, even alongside a token error | No |
| 4 | `TokenRejected` / `token_rejected` | `missing-input-response`, `invalid-input-response`, `timeout-or-duplicate` or local `InvalidToken`, `ActionMismatch`, `HostnameMismatch` | No |
| 5 | `Unknown` / `unknown` | No specific cause, including `CloudflareRejected` alone with missing or empty codes | No |

`bad-request` indicates a malformed Siteverify request. Check the integration and its parameters. For `ConfigurationError` investigate the request or credentials before asking users to try again. For `ProviderError` offer a later attempt with a fresh token. For `Unknown` deny the operation and monitor the category. For example, `['timeout-or-duplicate', 'internal-error']` yields `ProviderError`. The original codes stay in their original order in `errorCodes()`, including duplicate and future values.

A missing or empty local secret still throws `InvalidArgumentException` before sending a request. The secret codes above describe a well-formed negative response from Cloudflare. See the [Siteverify error reference](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/#error-codes-reference).

### Upgrading from 1.0 to 1.1

The four-argument constructor, named arguments, verification interface, result semantics and original rejection codes remain compatible. Calling `failureCategory()` or `isOperationalFailure()` makes no additional requests.

**Default behavior.** Existing clients retain the original exceptions. A PSR-18 client failure remains available through `TransportException::getPrevious()`. JSON and stream runtime failures remain available through `ResponseException::getPrevious()`. The previous exception can contain a request, token, secret or raw response. Exclude these details from logs and error reporting. This applies to existing integrations using the four-argument constructor, including the Symfony bundle.

**Opt-in redaction.** Pass `redactExceptions: true` to `HttpTurnstileVerifier` to drop previous exceptions. Request factory and client failures become `TransportException`. Status and body read errors become `ResponseException`. This includes PHP errors such as `TypeError`. Non-2xx responses retain their numeric status in `HttpStatusException`. Applications using the original PSR-18 exception type for retry decisions should review that logic before opting in.

Both modes redact sensitive constructor and verification arguments in the library's own stack frames and restrict debug output. Core 2.0 makes exception redaction mandatory and removes the previous exception parameters. Use the 1.x constraint above to stay on this line.

## Token lifecycle and application security

Turnstile tokens are single-use and expire after 300 seconds (five minutes). After an unsuccessful form submission, obtain a fresh token before retrying instead of reusing the prior token. Cloudflare remains authoritative for expiry and replay checks; this library does not recreate those checks locally.

Pass the secret and token explicitly from application configuration and form handling. The library does not read environment variables, globals, framework requests, or forwarding headers. Only supply `remoteIp` when your application has a trustworthy client IP; the library does not infer one.

The library does not log. It uses `#[SensitiveParameter]` on sensitive inputs and limits `var_dump` and `print_r` output for verifier, request and result objects. These protections do not hide public properties from direct access, serialization, `var_export`, custom dumpers or caller frames. Keep `zend.exception_ignore_args=On` in production. Disable HTTP body logging and redact tokens, secrets, IP addresses, metadata and raw provider data in application logs and monitoring.

Turnstile does not replace CSRF protection, rate limiting, or other application security controls.

### Cloudflare test credentials

Use matching dummy sitekeys and secrets only in isolated tests. Production secrets reject dummy tokens. Dummy widgets can run on `localhost`, but the [documented successful test response](https://developers.cloudflare.com/turnstile/troubleshooting/testing/) always reports `hostname: example.com` and omits both `action` and `cdata`. The corresponding accessors return `null`. A configured action or an allowlist excluding `example.com` will reject even an always-pass test response. Use synthetic PSR-18 responses to exercise your actual metadata policies without weakening production checks.

See Cloudflare's [server-side validation guide](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/) and [testing documentation](https://developers.cloudflare.com/turnstile/troubleshooting/testing/) for current details.

## Symfony integration

Bundle releases requiring `^1.0` accept this version. Applications using a lock file can run `composer update softavis/turnstile` to pick up 1.1.

Symfony users can use [`softavis/turnstile-bundle`](https://github.com/softavis/turnstile-bundle) ([Packagist](https://packagist.org/packages/softavis/turnstile-bundle)) for Forms, Twig, and opt-in password-login protection. This package remains the framework-independent verification core.

```sh
composer require softavis/turnstile-bundle
```

See the [bundle documentation](https://github.com/softavis/turnstile-bundle/blob/support/1.x/docs/index.md#credentials-and-configuration) for configuration.

## Alternatives

These are independent Symfony integrations with their own features and approaches, and may suit your application's needs:

- [vuillaume-agency/symfony-turnstile](https://github.com/vuillaume-agency/symfony-turnstile)
- [pixelopen/cloudflare-turnstile-bundle](https://github.com/pixelopen/cloudflare-turnstile-bundle)

## Development

```sh
composer install
composer test
composer analyse
composer style
```

The test suite uses stubbed HTTP clients and real PSR-7 messages; it makes no live Cloudflare requests and requires no credentials.
