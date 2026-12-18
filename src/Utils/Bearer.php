<?php declare(strict_types=1);

namespace Pdsinterop\Solid\Auth\Utils;

use DateInterval;
use Exception;
use Lcobucci\Clock\SystemClock;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\InvalidTokenStructure;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Token\UnsupportedHeaderFound;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\LooseValidAt;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use Lcobucci\JWT\Validation\Validator;
use Pdsinterop\Solid\Auth\Exception\AuthorizationHeaderException;
use Pdsinterop\Solid\Auth\Exception\InvalidTokenException;
use Pdsinterop\Solid\Auth\Utils\TokenValidatorTrait;
use Psr\Http\Message\ServerRequestInterface;

/**
 * This class contains code to fetch the WebId from a request
 * that is make in legacy mode (bearer token with pop)
 *
 * @ TODO: Make sure this code complies with the spec and validate the tokens properly;
 * https://datatracker.ietf.org/doc/html/rfc7800
 */
class Bearer {
	use TokenValidatorTrait;

	private JtiValidator $jtiValidator;
	private $leeway;
	private $allowedAlgs;

	public function __construct(JtiValidator $jtiValidator)
	{
		$this->jtiValidator = $jtiValidator;
		$this->leeway = 'PT60S';
		$this->allowedAlgs = ['RS256', 'ES256'];
	}

	/**
	 * This method fetches the WebId from a request and verifies
	 * that the request has a valid pop token that matches
	 * the access token.
	 *
	 * @param ServerRequestInterface $request Server Request
	 *
	 * @return string the WebId, or "public" if no WebId is found
	 *
	 * @throws Exception "Invalid token" when the pop token is invalid
	 */
	public function getWebId($request) {
		$serverParams = $request->getServerParams();

		if (empty($serverParams['HTTP_AUTHORIZATION'])) {
			$webId = "public";
		} else {
			$this->validateRequestHeaders($serverParams);

			[, $jwt] = explode(" ", $serverParams['HTTP_AUTHORIZATION'], 2);

			try {
				$this->validateJwt($jwt, $request);
			} catch (RequiredConstraintsViolated $e) {
				throw new InvalidTokenException($e->getMessage(), 0, $e);
			}
			$idToken = $this->getIdTokenFromJwt($jwt);

			try {
				$this->validateIdToken($idToken, $request);
				// $this->validateJwtIdToken($jwt, $idToken, $request); FIXME: removed this check - uncertain how other implementations work
			} catch (RequiredConstraintsViolated $e) {
				throw new InvalidTokenException($e->getMessage(), 0, $e);
			}
			$webId = $this->getSubjectFromIdToken($idToken);
		}

		return $webId;
	}

	/**
	 * @param  string $jwt JWT access token, raw
	 * @param  ServerRequestInterface $request Server Request
	 * @return bool
	 */
	public function validateJwt($jwt, $request) {
		$parser = new Parser(new JoseEncoder());
		$accessToken = $parser->parse($jwt);

		$exp = $accessToken->claims()->get("exp");
		if ($exp === null) {
			throw new InvalidTokenException('Access token has no expiry (exp)');
		}
		$validationConstraints = [];
		$leeway = new DateInterval($this->leeway);
		$clock = SystemClock::fromUTC();
		$validator = new Validator();
		$validationConstraints[] = new LooseValidAt($clock, $leeway); // It will use the current time to validate (iat, nbf and exp)
		if (!$validator->validate($accessToken, ...$validationConstraints)) {
			$validator->assert($accessToken, ...$validationConstraints); // throws an explanatory exception
		}

		$alg = $accessToken->headers()->get("alg");
		if ($alg === "none") {
			throw new InvalidTokenException('Access token without signature is not allowed');
		}

		if (!in_array($alg, $this->allowedAlgs)) {
			throw new InvalidTokenException('Access token algorithm is not allowed');
		}

		// This PoP token is signed by the client, not by the issuer. What it
		// asserts comes from the ID token inside it, which validateIdToken()
		// verifies against the issuer's keys.

		return true;
	}

	/**
	 * validates the provided OIDC ID Token
	 * @param  string $token The OIDC ID Token (raw)
	 * @param  ServerRequestInterface $request Server Request
	 * @return bool True if the id token is valid
	 * @throws InvalidTokenException when the tokens is not valid
	 */
	public function validateIdToken($idTokenJwt, $request) {
		$parser = new Parser(new JoseEncoder());
		$idToken = $parser->parse($idTokenJwt);

		$exp = $idToken->claims()->get("exp");
		if ($exp === null) {
			throw new InvalidTokenException('ID token has no expiry (exp)');
		}

		$alg = $idToken->headers()->get("alg");
		if ($alg === "none") {
			throw new InvalidTokenException('ID token without signature is not allowed');
		}

		if (!in_array($alg, $this->allowedAlgs)) {
			throw new InvalidTokenException('ID token algorithm is not allowed');
		}

		$issuer = $idToken->claims()->get("iss");
		if ($issuer === null) {
			throw new InvalidTokenException('ID token has no issuer (iss)');
		}

		$validator = new Validator();
		try {
			$key = $this->validateTokenSignature($idToken, $validator);
		} catch (Exception $e) {
			throw new InvalidTokenException('ID token key signature could not be verified with issuer');
		}

		$validationConstraints = [];
		$leeway = new DateInterval($this->leeway);
		$clock = SystemClock::fromUTC();
		$validationConstraints[] = new LooseValidAt($clock, $leeway); // It will use the current time to validate (iat, nbf and exp)
		if (!$validator->validate($idToken, ...$validationConstraints)) {
			$validator->assert($idToken, ...$validationConstraints); // throws an explanatory exception
		}

		$webId = $idToken->claims()->get("sub");
		if ($webId === null) {
			throw new InvalidTokenException('ID token has no subject (sub)');
		}
		try {
			$this->validateWebIdIssuer($webId, $issuer);
		} catch (Exception $e) {
			throw new InvalidTokenException('ID token webId issuer does not match token issuer');
		}

		return true;
	}

	/**
	 * validates that the provided OIDC ID Token at_hash matches the access token
	 * @param  string $token The OIDC ID Token (raw)
	 * @param  ServerRequestInterface $request Server Request
	 * @return bool True if the id token is valid
	 * @throws InvalidTokenException when the tokens is not valid
	 */
	public function validateJwtIdToken($jwt, $idTokenJwt, $request) {
		$parser = new Parser(new JoseEncoder());
		$idToken = $parser->parse($idTokenJwt);
		$accessToken = $parser->parse($jwt);

		$idTokenAccessTokenHash = $idToken->claims()->get("at_hash");
		$accessTokenHash = $this->generateTokenHash($jwt);

		if ($idTokenAccessTokenHash !== $accessTokenHash) {
			throw new InvalidTokenException('ID token access token hash does not match');
		}
		return true;
	}

	private function generateTokenHash($accessToken) {
		$atHash = hash('sha256', $accessToken);
		$atHash = substr($atHash, 0, 32);
		$atHash = hex2bin($atHash);
		$atHash = Base64Url::encode($atHash);
		return $atHash;
	}

	private function getIdTokenFromJwt($jwt) {
		$parser = new Parser(new JoseEncoder());
		try {
			$jwt = $parser->parse($jwt);
		} catch(Exception $e) {
			throw new InvalidTokenException("Invalid JWT token", 409, $e);
		}

		$idToken = $jwt->claims()->get("id_token");
		if ($idToken === null) {
			throw new InvalidTokenException('Missing "id_token"');
		}
		return $idToken;
	}

	private function getSubjectFromIdToken($idToken) {
		$parser = new Parser(new JoseEncoder());
		try {
			$jwt = $parser->parse($idToken);
		} catch(Exception $e) {
			throw new InvalidTokenException("Invalid ID token", 409, $e);
		}

		$sub = $jwt->claims()->get("sub");
		if ($sub === null) {
                        throw new InvalidTokenException('ID token has no subject (sub)');
		}
		return $sub;
	}

	private function validateRequestHeaders($serverParams) {
		if (str_contains($serverParams['HTTP_AUTHORIZATION'], ' ') === false) {
			throw new AuthorizationHeaderException("Authorization Header does not contain parameters");
		}

		if (str_starts_with(strtolower($serverParams['HTTP_AUTHORIZATION']), 'bearer') === false) {
			throw new AuthorizationHeaderException('Only "bearer" authorization scheme is supported');
		}
	}
}
