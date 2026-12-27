<?php

declare(strict_types=1);

namespace Softavis\Turnstile;

final readonly class VerificationResult
{
    /**
     * @param list<string> $errorCodes Cloudflare error codes, kept separate from local rejection reasons.
     * @param list<RejectionReason> $rejectionReasons
     */
    public function __construct(
        #[\SensitiveParameter] private bool $accepted,
        #[\SensitiveParameter] private array $errorCodes = [],
        #[\SensitiveParameter] private array $rejectionReasons = [],
        #[\SensitiveParameter] private ?string $hostname = null,
        #[\SensitiveParameter] private ?string $action = null,
        #[\SensitiveParameter] private ?string $challengeTimestamp = null,
        #[\SensitiveParameter] private ?string $cdata = null,
    ) {
    }

    /** @return array{accepted: bool} */
    public function __debugInfo(): array
    {
        return ['accepted' => $this->accepted];
    }

    public function isAccepted(): bool
    {
        return $this->accepted;
    }

    public function failureCategory(): ?FailureCategory
    {
        if ($this->accepted) {
            return null;
        }

        if (array_intersect($this->errorCodes, ['missing-input-secret', 'invalid-input-secret', 'bad-request'])) {
            return FailureCategory::ConfigurationError;
        }

        if (in_array('internal-error', $this->errorCodes, true)) {
            return FailureCategory::ProviderError;
        }

        $tokenCodes = ['missing-input-response', 'invalid-input-response', 'timeout-or-duplicate'];
        if (array_diff($this->errorCodes, $tokenCodes)) {
            return FailureCategory::Unknown;
        }

        // CloudflareRejected alone says nothing about the cause.
        if ($this->errorCodes !== []
            || in_array(RejectionReason::InvalidToken, $this->rejectionReasons, true)
            || in_array(RejectionReason::ActionMismatch, $this->rejectionReasons, true)
            || in_array(RejectionReason::HostnameMismatch, $this->rejectionReasons, true)
        ) {
            return FailureCategory::TokenRejected;
        }

        return FailureCategory::Unknown;
    }

    public function isOperationalFailure(): bool
    {
        return match ($this->failureCategory()) {
            FailureCategory::ConfigurationError, FailureCategory::ProviderError => true,
            default => false,
        };
    }

    /**
     * @return list<string>
     */
    public function errorCodes(): array
    {
        return $this->errorCodes;
    }

    /**
     * @return list<RejectionReason>
     */
    public function rejectionReasons(): array
    {
        return $this->rejectionReasons;
    }

    public function hostname(): ?string
    {
        return $this->hostname;
    }

    public function action(): ?string
    {
        return $this->action;
    }

    public function challengeTimestamp(): ?string
    {
        return $this->challengeTimestamp;
    }

    public function cdata(): ?string
    {
        return $this->cdata;
    }
}
