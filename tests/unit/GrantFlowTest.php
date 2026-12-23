<?php declare(strict_types=1);

namespace Pdsinterop\Solid\Auth;

use ArrayObject;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Pdsinterop\Solid\Auth\Config\Client as ClientConfig;
use Pdsinterop\Solid\Auth\Entity\User;
use Pdsinterop\Solid\Auth\Enum\Repository;
use Pdsinterop\Solid\Auth\Factory\AuthorizationServerFactory;
use Pdsinterop\Solid\Auth\Factory\ConfigFactory;
use Pdsinterop\Solid\Auth\Repository\AuthCode;
use Pdsinterop\Solid\Auth\Repository\Client as ClientRepository;
use Pdsinterop\Solid\Auth\Repository\RefreshToken;
use Pdsinterop\Solid\Auth\Utils\Base64Url;

/**
 * The authorization code and refresh token grants end to end, through the
 * AuthorizationServer the library builds for a server.
 *
 * @covers \Pdsinterop\Solid\Auth\Factory\AuthorizationServerFactory
 * @covers \Pdsinterop\Solid\Auth\Server
 *
 * @uses \Pdsinterop\Solid\Auth\Config
 * @uses \Pdsinterop\Solid\Auth\Config\Client
 * @uses \Pdsinterop\Solid\Auth\Config\Expiration
 * @uses \Pdsinterop\Solid\Auth\Config\Keys
 * @uses \Pdsinterop\Solid\Auth\Config\Server
 * @uses \Pdsinterop\Solid\Auth\Entity\AccessToken
 * @uses \Pdsinterop\Solid\Auth\Entity\AuthCode
 * @uses \Pdsinterop\Solid\Auth\Entity\Client
 * @uses \Pdsinterop\Solid\Auth\Entity\RefreshToken
 * @uses \Pdsinterop\Solid\Auth\Entity\Scope
 * @uses \Pdsinterop\Solid\Auth\Entity\User
 * @uses \Pdsinterop\Solid\Auth\Enum\AbstractEnum
 * @uses \Pdsinterop\Solid\Auth\Factory\ConfigFactory
 * @uses \Pdsinterop\Solid\Auth\Factory\GrantTypeFactory
 * @uses \Pdsinterop\Solid\Auth\Factory\RepositoryFactory
 * @uses \Pdsinterop\Solid\Auth\Repository\AccessToken
 * @uses \Pdsinterop\Solid\Auth\Repository\AuthCode
 * @uses \Pdsinterop\Solid\Auth\Repository\Client
 * @uses \Pdsinterop\Solid\Auth\Repository\RefreshToken
 * @uses \Pdsinterop\Solid\Auth\Repository\Scope
 * @uses \Pdsinterop\Solid\Auth\Utils\Base64Url::encode
 */
class GrantFlowTest extends AbstractTestCase
{
    private const CLIENT = 'https://app.example/id';
    private const REDIRECT = 'https://app.example/cb';
    private const VERIFIER = 'mock-code-verifier-that-is-long-enough-for-rfc-7636';

    private string $privateKey;
    private string $publicKey;
    private string $encryptionKey;
    private ArrayObject $used;

    protected function setUp(): void
    {
        $keyPath = __DIR__ . '/../fixtures/keys';
        $this->privateKey = file_get_contents($keyPath . '/private.key');
        $this->publicKey = file_get_contents($keyPath . '/public.key');
        $this->encryptionKey = base64_encode(random_bytes(32));
        $this->used = new ArrayObject();
    }

    /**
     * @testdox A code and a refresh token SHOULD be refused WHEN used a second time with repositories that remember them
     */
    public function testServerRepositoriesMakeCodesAndRefreshTokensSingleUse(): void
    {
        $code = $this->issueCode();

        $first = $this->token($this->codePost($code));
        $this->assertSame(200, $first->getStatusCode(), (string) $first->getBody());
        $this->assertRefused($this->token($this->codePost($code)));

        $refreshPost = ['grant_type' => 'refresh_token', 'client_id' => self::CLIENT, 'refresh_token' => $this->json($first)['refresh_token']];
        $refreshed = $this->token($refreshPost);
        $this->assertSame(200, $refreshed->getStatusCode(), (string) $refreshed->getBody());
        $this->assertRefused($this->token($refreshPost));
    }

    /**
     * @testdox The authorize endpoint SHOULD refuse the code flow WHEN PKCE is $_dataName
     *
     * @dataProvider provideRefusedPkce
     */
    public function testAuthorizeRefusesCodeFlowWithoutS256Pkce(array $pkce, string $secret = ''): void
    {
        $response = $this->authorize($pkce, $secret);

        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame('invalid_request', $this->json($response)['error']);
    }

    public static function provideRefusedPkce(): array
    {
        $challenge = str_repeat('a', 43);
        return [
            'missing (confidential client)' => [[], 'secret'],
            'plain' => [['code_challenge' => $challenge, 'code_challenge_method' => 'plain']],
            'missing the method (league defaults to plain)' => [['code_challenge' => $challenge]],
        ];
    }

    ////////////////////////////// UTILITY METHODS \\\\\\\\\\\\\\\\\\\\\\\\\\\\\

    private function createServer(string $secret = ''): Server
    {
        $client = new ClientConfig(self::CLIENT, $secret, [self::REDIRECT]);
        $config = (new ConfigFactory($client, $this->encryptionKey, $this->privateKey, $this->publicKey, [
            'issuer' => 'https://pods.example/',
            'authorization_endpoint' => 'https://pods.example/authorize',
            'jwks_uri' => 'https://pods.example/jwks',
            'token_endpoint' => 'https://pods.example/token',
            'userinfo_endpoint' => 'https://pods.example/userinfo',
            'registration_endpoint' => 'https://pods.example/register',
        ]))->create();

        // What a server supplies: repositories that remember used codes and refresh tokens.
        $clientEntity = (new ClientRepository(self::CLIENT))->createClientEntity(self::CLIENT);
        $repositories = [
            Repository::AUTH_CODE => new class($clientEntity, $this->used) extends AuthCode {
                public function __construct($clientEntity, private ArrayObject $used) { parent::__construct($clientEntity); }
                public function revokeAuthCode($codeId) : void { $this->used[$codeId] = true; }
                public function isAuthCodeRevoked($codeId) : bool { return isset($this->used[$codeId]); }
            },
            Repository::REFRESH_TOKEN => new class($this->used) extends RefreshToken {
                public function __construct(private ArrayObject $used) {}
                public function revokeRefreshToken($tokenId) : void { $this->used[$tokenId] = true; }
                public function isRefreshTokenRevoked($tokenId) : bool { return isset($this->used[$tokenId]); }
            },
        ];

        return new Server((new AuthorizationServerFactory($config, $repositories))->create(), $config, new Response());
    }

    private function authorize(array $pkce, string $secret = ''): Response
    {
        $query = ['client_id' => self::CLIENT, 'redirect_uri' => self::REDIRECT, 'response_type' => 'code', 'scope' => 'openid', 'state' => 's'] + $pkce;
        $request = (new ServerRequest([], [], 'https://pods.example/authorize', 'GET'))->withQueryParams($query);
        $user = new User();
        $user->setIdentifier('https://alice.pods.example/profile/card#me');

        return $this->withoutDeprecations(fn() => $this->createServer($secret)->respondToAuthorizationRequest($request, $user, true));
    }

    private function issueCode(): string
    {
        $challenge = Base64Url::encode(hash('sha256', self::VERIFIER, true));
        $response = $this->authorize(['code_challenge' => $challenge, 'code_challenge_method' => 'S256']);
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $query);
        $this->assertArrayHasKey('code', $query, (string) $response->getBody());

        return $query['code'];
    }

    private function codePost(string $code): array
    {
        return [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT,
            'code' => $code,
            'redirect_uri' => self::REDIRECT,
            'code_verifier' => self::VERIFIER,
        ];
    }

    private function token(array $post): Response
    {
        $request = (new ServerRequest([], [], 'https://pods.example/token', 'POST'))->withParsedBody($post);

        return $this->withoutDeprecations(fn() => $this->createServer()->respondToAccessTokenRequest($request));
    }

    private function withoutDeprecations(callable $callback): Response
    {
        // league/oauth2-server still calls a League\Uri method that league/uri 7 deprecates
        $errorReporting = error_reporting(E_ALL & ~E_USER_DEPRECATED & ~E_DEPRECATED);
        try {
            return $callback();
        } finally {
            error_reporting($errorReporting);
        }
    }

    private function assertRefused(Response $response): void
    {
        $this->assertGreaterThanOrEqual(400, $response->getStatusCode(), (string) $response->getBody());
        $this->assertArrayNotHasKey('access_token', $this->json($response));
    }

    private function json(Response $response): array
    {
        $response->getBody()->rewind();

        return json_decode($response->getBody()->getContents(), true) ?? [];
    }
}
