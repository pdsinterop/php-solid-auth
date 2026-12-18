<?php declare(strict_types=1);

namespace Pdsinterop\Solid\Auth\Utils;

use Exception;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\ECKey;
use Jose\Component\Core\Util\RSAKey;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Pdsinterop\Solid\Auth\Exception\InvalidTokenException;

trait TokenValidatorTrait {
	public $keyCache = [];
	public $webIdIssuerCache = [];
	private $allowInsecureTls = false;

	public function allowInsecureTls() {
		// When this functions is called, fetching issuer information will allow insecure TLS (i.e. self-signed certificates, disable peer verification).
		// It is here to allow testing environments, and should not be called in a production setting.
		$this->allowInsecureTls = true;
	}

	private function validateTokenSignature($token, $validator) {
                $issuer = $token->claims()->get("iss");
                if ($issuer === null) {
                        throw new InvalidTokenException('Token has no issuer (iss)');
                }
		$issuerKeys = $this->getIssuerKeys($issuer);
		
		foreach ($issuerKeys as $issuerKey) {
			$alg = $issuerKey['alg'];
			switch ($alg) {
				case "RS256":
					$pem = RSAKey::createFromJWK(new JWK($issuerKey))->toPEM();
					$signer = new \Lcobucci\JWT\Signer\Rsa\Sha256();
				break;
				case "ES256":
					$pem = ECKey::convertToPEM(new JWK($issuerKey));
					$signer = Sha256::create();
				break;
				default:
					continue 2;
				break;
			}

			$key = InMemory::plainText($pem);
			$validationConstraints = [];
			$validationConstraints[] = new SignedWith($signer, $key);
			if ($validator->validate($token, ...$validationConstraints)) {
				return $key;
			}
		}

		throw new Exception('No valid key found');
	}

	private function getIssuerKeys($issuer) {
		if (isset($this->keyCache[$issuer])) {
			return $this->keyCache[$issuer];
		} else {
			$streamContext = null;
			if ($this->allowInsecureTls === true) {
				$streamContext = stream_context_create([
					'ssl' => [
						'verify_peer' => false,
						'verify_peer_name' => false,
						'allow_self_signed'=> true
					]
				]);
			}
			$maxLength = 1024*128;
			$wellKnownUri = $issuer . "/.well-known/openid-configuration";
			$wellKnownJson = file_get_contents($wellKnownUri, false, $streamContext, 0, $maxLength);
			$wellKnown = json_decode($wellKnownJson, true);
			if (!isset($wellKnown['jwks_uri'])) {
				throw new Exception('No JWKs URI found in well-known');
			}

			$jwksUri = $wellKnown['jwks_uri'];
			$jwksJson = file_get_contents($jwksUri, false, $streamContext, 0, $maxLength);
			$issuerKeys = json_decode($jwksJson, true);
			if (!isset($issuerKeys['keys'])) {
				throw new Exception('No keys entry found in jwks document');
			}
			$keys = $issuerKeys['keys'];
			$this->keyCache[$issuer] = $keys;
			return $keys;
		}
		return $keys;
	}

	// Solid-OIDC 6.1: the WebID profile must list the token issuer as solid:oidcIssuer,
	// otherwise any issuer could sign a token for any WebID.
	private function validateWebIdIssuer($webId, $issuer) {
		$webIdIssuers = $this->getWebIdIssuers($webId);
		$issuer = rtrim((string) $issuer, "/");
		if (!in_array($issuer, $webIdIssuers, true)) {
			throw new Exception('Token issuer is not listed as solid:oidcIssuer in the WebID profile');
		}
	}

	private function getWebIdIssuers($webId) {
		if (!isset($this->webIdIssuerCache[$webId])) {
			$contextOptions = [
				'http' => [
					'header' => "Accept: text/turtle\r\n"
				]
			];
			if ($this->allowInsecureTls === true) {
				$contextOptions['ssl'] = [
					'verify_peer' => false,
					'verify_peer_name' => false,
					'allow_self_signed' => true
				];
			}
			$streamContext = stream_context_create($contextOptions);
			$profileUri = preg_replace('/#.*$/', '', $webId);
			$maxLength = 1024*128;
			$profile = file_get_contents($profileUri, false, $streamContext, 0, $maxLength);
			if ($profile === false) {
				throw new Exception('Could not fetch the WebID profile');
			}
			$graph = new \EasyRdf\Graph();
			try {
				$graph->parse($profile, 'turtle', $profileUri);
			} catch (Exception $e) {
				throw new Exception('Could not parse the WebID profile', 0, $e);
			}
			$issuers = [];
			foreach ($graph->all($webId, '<http://www.w3.org/ns/solid/terms#oidcIssuer>') as $oidcIssuer) {
				$oidcIssuer = rtrim((string) $oidcIssuer, "/");
				$issuers[] = $oidcIssuer;
			}
			$this->webIdIssuerCache[$webId] = $issuers;
		}
		return $this->webIdIssuerCache[$webId];
	}
}