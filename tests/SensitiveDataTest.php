<?php

declare(strict_types=1);

namespace Softavis\Turnstile\Tests;

use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;
use Softavis\Turnstile\Exception\HttpStatusException;
use Softavis\Turnstile\Exception\ResponseException;
use Softavis\Turnstile\Exception\TransportException;
use Softavis\Turnstile\Exception\TurnstileException;
use Softavis\Turnstile\HttpTurnstileVerifier;
use Softavis\Turnstile\VerificationRequest;
use Softavis\Turnstile\VerificationResult;

final class SensitiveDataTest extends TestCase
{
    private string $ignoreArgs;

    protected function setUp(): void
    {
        $this->ignoreArgs = (string) ini_set('zend.exception_ignore_args', '0');
    }

    protected function tearDown(): void
    {
        ini_set('zend.exception_ignore_args', $this->ignoreArgs);
    }

    public static function failureSources(): iterable
    {
        yield 'factory' => ['factory', TransportException::class];
        yield 'client' => ['client', TransportException::class];
        yield 'status read' => ['status', ResponseException::class];
        yield 'invalid factory return type' => ['factory', TransportException::class, true];
        yield 'client error' => ['client', TransportException::class, true];
        yield 'status error' => ['status', ResponseException::class, true];
        yield 'body error' => ['stream', ResponseException::class, true];
        yield 'HTTP 503' => ['http', HttpStatusException::class];
        yield 'body read' => ['stream', ResponseException::class];
        yield 'JSON decoding' => ['json', ResponseException::class];
    }

    #[DataProvider('failureSources')]
    public function testVerifierDropsUnsafeTraces(string $source, string $expected, bool $error = false): void
    {
        $client = $this->createStub(ClientInterface::class);
        $factory = new HttpFactory();
        $streams = $factory;
        $message = 'private-transport secret=private-secret&response=private-token';
        $failure = $error ? new \Error($message) : new \RuntimeException($message);
        $response = new Response($source === 'http' ? 503 : 200, [], 'private-body');

        if ($source === 'factory') {
            $streams = $this->createStub(StreamFactoryInterface::class);
            if ($error) {
                // Force a real TypeError while the encoded request is on the stack.
                $streams->method('createStream')->willReturnCallback(static fn (string $body) => $body);
            } else {
                $streams->method('createStream')->willThrowException($failure);
            }
        } elseif ($source === 'client') {
            $client->method('sendRequest')->willThrowException($failure);
        } elseif ($source === 'status') {
            $response = $this->createStub(ResponseInterface::class);
            $response->method('getStatusCode')->willThrowException($failure);
        } elseif ($source === 'stream') {
            $stream = $this->createStub(StreamInterface::class);
            $stream->method('getContents')->willThrowException($failure);
            $response = $response->withBody($stream);
        }

        if ($source !== 'client') {
            $client->method('sendRequest')->willReturn($response);
        }

        $verifier = new HttpTurnstileVerifier('private-secret', $client, $factory, $streams);
        try {
            $verifier->verify(new VerificationRequest('private-token'));
            self::fail('Expected an operational failure.');
        } catch (TurnstileException $e) {
            self::assertInstanceOf($expected, $e);
            self::assertNull($e->getPrevious());
            self::assertInstanceOf(\SensitiveParameterValue::class, $e->getTrace()[0]['args'][0]);
            self::assertStringNotContainsString('private-', (string) $e);
            self::assertStringNotContainsString('private-', print_r($e, true));
        }
    }

    public function testRequestValidationRedactsConstructorArguments(): void
    {
        try {
            new VerificationRequest('private-token', 'private-ip', 'private-id');
            self::fail('Expected an invalid IP.');
        } catch (\InvalidArgumentException $e) {
            self::assertContainsOnlyInstancesOf(\SensitiveParameterValue::class, $e->getTrace()[0]['args']);
            self::assertStringNotContainsString('private-', (string) $e);
        }
    }

    public function testVerifierValidationRedactsSecretAndClient(): void
    {
        $client = $this->createStub(ClientInterface::class);
        $factory = new HttpFactory();
        try {
            new HttpTurnstileVerifier('', $client, $factory, $factory);
            self::fail('Expected an invalid secret.');
        } catch (\InvalidArgumentException $e) {
            self::assertContainsOnlyInstancesOf(\SensitiveParameterValue::class, $e->getTrace()[0]['args']);
        }
    }

    public function testDebugViewsHideSecretsAndMetadata(): void
    {
        $factory = new HttpFactory();
        $client = $this->createStub(ClientInterface::class);
        $values = [
            new HttpTurnstileVerifier('private-secret', $client, $factory, $factory),
            new VerificationRequest('private-token', '192.0.2.1'),
            new VerificationResult(false, ['private-code'], cdata: 'private-data'),
        ];
        ob_start();
        var_dump($values);
        $output = ob_get_clean() . print_r($values, true);
        self::assertStringNotContainsString('private-', $output);
        self::assertStringNotContainsString('192.0.2.1', $output);
    }

    public function testResultTypeErrorRedactsProviderMetadata(): void
    {
        try {
            new VerificationResult(
                'invalid',
                ['private-code'],
                [],
                'private-host',
                'private-action',
                'private-time',
                'private-data',
            );
            self::fail('Expected an invalid acceptance flag.');
        } catch (\TypeError $e) {
            self::assertCount(7, $e->getTrace()[0]['args']);
            self::assertContainsOnlyInstancesOf(\SensitiveParameterValue::class, $e->getTrace()[0]['args']);
            self::assertStringNotContainsString('private-', print_r($e, true));
        }
    }

    public function testDiagnosticExceptionsDoNotAcceptPreviousExceptions(): void
    {
        foreach ([TransportException::class, ResponseException::class] as $class) {
            self::assertSame(0, (new \ReflectionMethod($class, '__construct'))->getNumberOfParameters());
            self::assertNull((new $class())->getPrevious());
        }
    }
}
