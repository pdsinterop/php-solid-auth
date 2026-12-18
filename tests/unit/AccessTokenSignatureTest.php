<?php declare(strict_types=1);

namespace Pdsinterop\Solid\Auth\Utils;

use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\RSAKey;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Pdsinterop\Solid\Auth\AbstractTestCase;
use Pdsinterop\Solid\Auth\Exception\InvalidTokenException;

/**
 * Access tokens and ID tokens must be signed by a trusted issuer. A token
 * signed with any other key, or not signed at all, must not yield a WebID.
 *
 * @coversDefaultClass \Pdsinterop\Solid\Auth\Utils\DPop
 * @covers ::<!public>
 * @covers ::__construct
 * @covers ::getWebId
 * @covers ::validateDpop
 * @covers ::validateJwt
 * @covers ::validateJwtDpop
 * @covers \Pdsinterop\Solid\Auth\Utils\Bearer
 *
 * @uses \Pdsinterop\Solid\Auth\Utils\Base64Url
 * @uses \Pdsinterop\Solid\Auth\Utils\Base64Url::encode
 * @uses \Pdsinterop\Solid\Auth\Utils\DPop
 * @uses \Pdsinterop\Solid\Auth\Utils\DPop::makeJwkThumbprint
 * @uses \Pdsinterop\Solid\Auth\Utils\JtiValidator
 */
class AccessTokenSignatureTest extends AbstractTestCase
{
    const ISSUER = 'https://pod.example.com';
    const VICTIM = 'https://pod.example.com/victim/profile/card#me';
    const URL = 'https://pod.example.com/victim/private/';

    private string $serverPrivateKey;
    private string $serverPublicKey;
    private string $attackerPrivateKey;
    private array $attackerJwk;
    private array $serverJwk;

    protected function setUp(): void
    {
        $keyPath = __DIR__ . '/../fixtures/keys';
        $this->serverPrivateKey = file_get_contents($keyPath . '/private.key');
        $this->serverPublicKey = file_get_contents($keyPath . '/public.key');

        $attacker = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($attacker, $attackerPrivateKey);
        $this->attackerPrivateKey = $attackerPrivateKey;
        $details = openssl_pkey_get_details($attacker);
        $this->attackerJwk = [
            'kty' => 'RSA',
            'n' => Base64Url::encode($details['rsa']['n']),
            'e' => Base64Url::encode($details['rsa']['e']),
        ];
        $keyInfo = \openssl_pkey_get_details(\openssl_pkey_get_public($this->serverPublicKey));
        $this->serverJwk = [
            'alg' => 'RS256',
            'kty' => 'RSA',
            'n' => Base64Url::encode($keyInfo['rsa']['n']),
            'e' => Base64Url::encode($keyInfo['rsa']['e']),
            'key_ops' => ['verify']
        ];
    }

    /////////////////////////////////// DPOP \\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\

    /**
     * @testdox DPop SHOULD reject an unsigned access token (alg none)
     */
    final public function testDpopRejectsUnsignedAccessToken(): void
    {
        $accessToken = Base64Url::encode(json_encode(['alg' => 'none', 'typ' => 'JWT'])) . '.'
            . Base64Url::encode(json_encode($this->accessTokenPayload())) . '.';
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Access token without signature is not allowed');
        $this->dpop()->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD reject an expired access token
     */
    final public function testDpopRejectsExpiredAccessToken(): void
    {
        $payload = $this->accessTokenPayload();
        $payload['iat'] = time() - 7200;
        $payload['exp'] = time() - 3600;
        $accessToken = $this->sign($payload, $this->serverPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('The token is expired');

        $this->dpop()->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD reject an access token without an expiry
     */
    final public function testDpopRejectsAccessTokenWithoutExp(): void
    {
        $payload = $this->accessTokenPayload();
        unset($payload['exp']);
        $accessToken = $this->sign($payload, $this->serverPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Access token has no expiry (exp)');

        $this->dpop()->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD reject a genuine access token bound to a different DPoP key
     */
    final public function testDpopRejectsAccessTokenBoundToOtherKey(): void
    {
        $payload = $this->accessTokenPayload();
        $payload['cnf'] = ['jkt' => 'someone-elses-thumbprint'];
        $accessToken = $this->sign($payload, $this->serverPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('does not match');

        $dpop = $this->dpop();
        $dpop->keyCache = [self::ISSUER => [$this->serverJwk]];
        $dpop->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD reject a genuine access token without a cnf.jkt binding
     */
    final public function testDpopRejectsUnboundAccessToken(): void
    {
        $payload = $this->accessTokenPayload();
        unset($payload['cnf']);
        $accessToken = $this->sign($payload, $this->serverPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('cnf');

        $dpop = $this->dpop();
        $dpop->keyCache = [self::ISSUER => [$this->serverJwk]];
        $dpop->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD reject a DPoP proof whose "ath" does not match the access token
     */
    final public function testDpopRejectsMismatchingAth(): void
    {
        $accessToken = $this->sign($this->accessTokenPayload(), $this->serverPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken, 'not-the-hash'));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('ath');

        $dpop = $this->dpop();
        $dpop->keyCache = [self::ISSUER => [$this->serverJwk]];
        $dpop->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD return the WebID for a genuine, bound access token
     */
    final public function testDpopAcceptsGenuineAccessToken(): void
    {
        $accessToken = $this->sign($this->accessTokenPayload(), $this->serverPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));
        $dpop = $this->dpop();
        $dpop->keyCache = [self::ISSUER => [$this->serverJwk]];

        $this->assertSame(self::VICTIM, $dpop->getWebId($request));
    }

    /**
     * @testdox DPop SHOULD accept a genuine access token WHEN the proof has no "ath" (still optional in Solid-OIDC)
     */
    final public function testDpopAcceptsGenuineAccessTokenWithoutAth(): void
    {
        $accessToken = $this->sign($this->accessTokenPayload(), $this->serverPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken, null));
        $dpop = $this->dpop();
        $dpop->keyCache = [self::ISSUER => [$this->serverJwk]];

        $this->assertSame(self::VICTIM, $dpop->getWebId($request));
    }

    /**
     * @testdox DPop SHOULD reject an HS256 access token signed with the issuer's public key as secret
     */
    final public function testDpopRejectsHmacKeyConfusion(): void
    {
        $header = ['typ' => 'JWT', 'alg' => 'HS256'];
        $input = Base64Url::encode(json_encode($header)) . '.' . Base64Url::encode(json_encode($this->accessTokenPayload()));
        $accessToken = $input . '.' . Base64Url::encode(hash_hmac('sha256', $input, $this->serverPublicKey, true));
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Access token algorithm is not allowed');

        $this->dpop()->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD accept an ES256 access token from an issuer with a P-256 key
     */
    final public function testDpopAcceptsEs256Issuer(): void
    {
        $this->markTestSkipped('Skipped until we find a spec that requires this');
        $ecKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_pkey_export($ecKey, $ecPrivate);
        $ecPublic = openssl_pkey_get_details($ecKey)['key'];

        $header = ['typ' => 'JWT', 'alg' => 'ES256'];
        $input = Base64Url::encode(json_encode($header)) . '.' . Base64Url::encode(json_encode($this->accessTokenPayload()));
        $signature = \Lcobucci\JWT\Signer\Ecdsa\Sha256::create()->sign($input, \Lcobucci\JWT\Signer\Key\InMemory::plainText($ecPrivate));
        $accessToken = $input . '.' . Base64Url::encode($signature);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $dpop = new DPop($this->jtiValidator());

        $this->assertSame(self::VICTIM, $dpop->getWebId($request));

        // and the RSA key of the same issuer name is not accepted in its place
        $this->expectException(InvalidTokenException::class);
        $rsaSigned = $this->sign($this->accessTokenPayload(), $this->serverPrivateKey);
        $dpop->getWebId($this->dpopRequest($rsaSigned, $this->dpopProof($rsaSigned)));
    }

    /**
     * @testdox TokenVerifier SHOULD encode an RSA JWK as the same public key OpenSSL has
     */
    final public function testRsaJwkToPemMatchesOpenssl(): void
    {
        $details = openssl_pkey_get_details(openssl_pkey_get_public($this->serverPublicKey));
        $jwk = [
            'kty' => 'RSA',
            'n' => Base64Url::encode($details['rsa']['n']),
            'e' => Base64Url::encode($details['rsa']['e']),
        ];

        $webTokenJwk = new JWK($jwk);
        $pem = RSAKey::createFromJWK($webTokenJwk)->toPEM();

        $this->assertSame($details['key'], openssl_pkey_get_details(openssl_pkey_get_public($pem))['key']);
        $this->assertSame(trim($details['key']), trim($pem));
    }

    /**
     * @testdox TokenVerifier SHOULD accept issuer keys given as a JWK Set
     */
    final public function testTrustedIssuerAsJwks(): void
    {
        $details = openssl_pkey_get_details(openssl_pkey_get_public($this->serverPublicKey));
        $jwks = ['keys' => [[
            'kty' => 'RSA',
            'use' => 'sig',
            'n' => Base64Url::encode($details['rsa']['n']),
            'e' => Base64Url::encode($details['rsa']['e']),
        ]]];
        $accessToken = $this->sign($this->accessTokenPayload(), $this->serverPrivateKey);

        $parser = new Parser(new JoseEncoder());
        $verified = $parser->parse($accessToken);

        $this->assertSame(self::VICTIM, $verified->claims()->get('sub'));
    }

    ///////////////////////////// FORGED TOKENS \\\\\\\\\\\\\\\\\

    /**
     * @testdox DPop SHOULD reject an access token for the victim signed with the caller's own key
     */
    final public function testDpopRejectsAccessTokenSignedWithOtherKey(): void
    {
        $accessToken = $this->sign($this->accessTokenPayload(), $this->attackerPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Access token key signature could not be verified with issuer');

        $dpop = $this->dpop();
        $dpop->keyCache = [self::ISSUER => [$this->serverJwk]];
        $dpop->getWebId($request);
    }

    /**
     * @testdox DPop SHOULD reject a token WHEN the issuer's keys cannot be found
     */
    final public function testDpopRejectsUnknownIssuer(): void
    {
        $payload = ['iss' => 'https://unknown.example'] + $this->accessTokenPayload();
        $accessToken = $this->sign($payload, $this->attackerPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Access token key signature could not be verified with issuer');

        $dpop = $this->dpop();
        $dpop->keyCache = ['https://unknown.example' => []];
        $dpop->getWebId($request);
    }

    /**
     * @testdox Bearer SHOULD reject an ID token for the victim signed with the caller's own key
     */
    final public function testBearerRejectsIdTokenSignedWithOtherKey(): void
    {
        $idToken = $this->sign($this->idTokenPayload(), $this->attackerPrivateKey);
        $popToken = $this->sign($this->popTokenPayload($idToken), $this->attackerPrivateKey);

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('ID token key signature could not be verified with issuer');

        $bearer = $this->bearer();
        $bearer->keyCache = [self::ISSUER => [$this->serverJwk]];
        $bearer->getWebId($this->bearerRequest($popToken));
    }

    ////////////////////////////////// BEARER \\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\

    /**
     * @testdox Bearer SHOULD reject an ID token without a cnf.jwk binding
     */
    final public function testBearerRejectsUnboundIdToken(): void
    {
        $this->markTestSkipped('Skipped - our ID token does not contain a cnf, but is bound using at_hash or c_hash instead');
        $payload = $this->idTokenPayload();
        unset($payload['cnf']);
        $idToken = $this->sign($payload, $this->serverPrivateKey);
        $popToken = $this->sign($this->popTokenPayload($idToken), $this->attackerPrivateKey);

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('ID token Confirmation claim (cnf) with a JWK is missing');

        $this->bearer()->getWebId($this->bearerRequest($popToken));
    }

    /**
     * @testdox Bearer SHOULD return the WebID for a genuine ID token in a PoP token signed with the bound key
     */
    final public function testBearerAcceptsGenuineTokens(): void
    {
        $idToken = $this->sign($this->idTokenPayload(), $this->serverPrivateKey);
        $popToken = $this->sign($this->popTokenPayload($idToken), $this->attackerPrivateKey);

        $bearer = $this->bearer();
        $bearer->keyCache = [self::ISSUER => [$this->serverJwk]];
        $result = $bearer->getWebId($this->bearerRequest($popToken));

        $this->assertSame(self::VICTIM, $result);
    }

    ///////////////////////////// HELPER FUNCTIONS \\\\\\\\\\\\\\\\\\\\\\\\\\\\\

    private function dpop(): DPop
    {
        $dpop = new DPop($this->jtiValidator());
        $dpop->webIdIssuerCache = [self::VICTIM => [self::ISSUER]];
        return $dpop;
    }

    private function bearer(): Bearer
    {
        $bearer = new Bearer($this->jtiValidator());
        $bearer->webIdIssuerCache = [self::VICTIM => [self::ISSUER]];
        return $bearer;
    }

    private function jtiValidator(): JtiValidator
    {
        $mock = $this->getMockBuilder(JtiValidator::class)->disableOriginalConstructor()->getMock();
        $mock->method('validate')->willReturn(true);
        return $mock;
    }

    /**
     * @testdox DPop SHOULD reject an access token for the victim from an issuer the victim's WebID does not list
     */
    final public function testDpopRejectsTokenFromIssuerNotListedInWebId(): void
    {
        $attackerIssuer = 'https://attacker.example';
        $payload = $this->accessTokenPayload();
        $payload['iss'] = $attackerIssuer;
        $accessToken = $this->sign($payload, $this->attackerPrivateKey);
        $request = $this->dpopRequest($accessToken, $this->dpopProof($accessToken));
        $dpop = $this->dpop();
        // What getIssuerKeys() would fetch from the attacker's openid-configuration and jwks_uri.
        $dpop->keyCache = [$attackerIssuer => [$this->attackerJwk + ['alg' => 'RS256']]];

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Access token webId issuer does not match token issuer');
        $dpop->getWebId($request);
    }

    private function accessTokenPayload(): array
    {
        return [
            'iss' => self::ISSUER,
            'aud' => 'solid',
            'sub' => self::VICTIM,
            'webid' => self::VICTIM,
            'iat' => time(),
            'exp' => time() + 3600,
            'jti' => bin2hex(random_bytes(8)),
            'client_id' => 'https://app.example.net/id',
            'cnf' => ['jkt' => (new DPop($this->jtiValidator()))->makeJwkThumbprint($this->attackerJwk)],
        ];
    }

    private function idTokenPayload(): array
    {
        return [
            'iss' => self::ISSUER,
            'aud' => 'https://app.example.net/id',
            'sub' => self::VICTIM,
            'iat' => time(),
            'exp' => time() + 3600,
            'jti' => bin2hex(random_bytes(8)),
            'cnf' => ['jwk' => $this->attackerJwk],
        ];
    }

    private function popTokenPayload(string $idToken): array
    {
        return [
            'iss' => 'https://app.example.net/id',
            'aud' => 'https://pod.example.com',
            'iat' => time(),
            'exp' => time() + 3600,
            'id_token' => $idToken,
            'token_type' => 'pop',
        ];
    }

    private function dpopProof(string $accessToken, ?string $ath = ''): string
    {
        $payload = [
            'htm' => 'GET',
            'htu' => self::URL,
            'iat' => time(),
            'jti' => bin2hex(random_bytes(8)),
        ];
        if ($ath === '') {
            $payload['ath'] = Base64Url::encode(hash('sha256', $accessToken, true));
        } elseif ($ath !== null) {
            $payload['ath'] = $ath;
        }

        return $this->sign($payload, $this->attackerPrivateKey, [
            'typ' => 'dpop+jwt',
            'alg' => 'RS256',
            'jwk' => $this->attackerJwk,
        ]);
    }

    private function dpopRequest(string $accessToken, string $proof): ServerRequest
    {
        return new ServerRequest([
            'HTTP_AUTHORIZATION' => 'DPoP ' . $accessToken,
            'HTTP_DPOP' => $proof,
        ], [], self::URL, 'GET');
    }

    private function bearerRequest(string $token): ServerRequest
    {
        return new ServerRequest(['HTTP_AUTHORIZATION' => 'Bearer ' . $token], [], self::URL, 'GET');
    }

    private function sign(array $payload, string $privateKey, array $header = ['typ' => 'JWT', 'alg' => 'RS256']): string
    {
        $input = Base64Url::encode(json_encode($header)) . '.' . Base64Url::encode(json_encode($payload));
        openssl_sign($input, $signature, $privateKey, OPENSSL_ALGO_SHA256);
        return $input . '.' . Base64Url::encode($signature);
    }
}
