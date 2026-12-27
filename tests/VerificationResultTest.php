<?php

declare(strict_types=1);

namespace Softavis\Turnstile\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Softavis\Turnstile\FailureCategory;
use Softavis\Turnstile\RejectionReason;
use Softavis\Turnstile\VerificationResult;

final class VerificationResultTest extends TestCase
{
    public function testSuccessTakesPrecedenceEvenWithUnexpectedMetadata(): void
    {
        foreach ([[], ['internal-error', 'future']] as $codes) {
            $result = new VerificationResult(true, $codes);
            self::assertTrue($result->isAccepted());
            self::assertNull($result->failureCategory());
            self::assertFalse($result->isOperationalFailure());
            self::assertSame($codes, $result->errorCodes());
        }
    }

    #[DataProvider('rejections')]
    public function testRejectionClassificationIsIndependentOfCodeOrder(
        array $codes,
        FailureCategory $expected,
        bool $operational,
        array $reasons = [RejectionReason::CloudflareRejected],
    ): void {
        foreach (count($codes) > 1 ? [$codes, array_reverse($codes)] : [$codes] as $ordered) {
            $result = new VerificationResult(false, $ordered, $reasons);
            self::assertSame($expected, $result->failureCategory());
            self::assertSame($operational, $result->isOperationalFailure());
            self::assertFalse($result->isAccepted());
            self::assertSame($ordered, $result->errorCodes());
            self::assertSame($reasons, $result->rejectionReasons());
        }
    }

    public static function rejections(): iterable
    {
        foreach (['missing-input-response', 'invalid-input-response', 'timeout-or-duplicate'] as $code) {
            yield $code => [[$code], FailureCategory::TokenRejected, false];
        }
        foreach (['missing-input-secret', 'invalid-input-secret', 'bad-request'] as $code) {
            yield $code => [[$code], FailureCategory::ConfigurationError, true];
        }
        foreach ([RejectionReason::InvalidToken, RejectionReason::ActionMismatch, RejectionReason::HostnameMismatch] as $reason) {
            yield $reason->value => [[], FailureCategory::TokenRejected, false, [$reason]];
        }
        yield 'internal' => [['internal-error'], FailureCategory::ProviderError, true];
        yield 'missing codes' => [[], FailureCategory::Unknown, false];
        yield 'no details' => [[], FailureCategory::Unknown, false, []];
        yield 'future' => [['future'], FailureCategory::Unknown, false];
        yield 'unknown and token' => [['future', 'timeout-or-duplicate'], FailureCategory::Unknown, false];
        yield 'duplicate codes' => [
            ['invalid-input-response', 'invalid-input-response'], FailureCategory::TokenRejected, false,
        ];
        yield 'provider over token and unknown' => [
            ['internal-error', 'invalid-input-response', 'future'], FailureCategory::ProviderError, true,
        ];
        yield 'configuration over all' => [
            ['bad-request', 'timeout-or-duplicate', 'internal-error', 'future'], FailureCategory::ConfigurationError, true,
        ];
    }
}
