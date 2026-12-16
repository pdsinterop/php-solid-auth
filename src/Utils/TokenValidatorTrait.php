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
}