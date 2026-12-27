<?php

declare(strict_types=1);

namespace Softavis\Turnstile;

enum FailureCategory: string
{
    case TokenRejected = 'token_rejected';
    case ConfigurationError = 'configuration_error';
    case ProviderError = 'provider_error';
    case Unknown = 'unknown';
}
