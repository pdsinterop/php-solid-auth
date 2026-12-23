<?php declare(strict_types=1);

namespace Pdsinterop\Solid\Auth\Factory;

use League\OAuth2\Server\AuthorizationServer;
use Pdsinterop\Solid\Auth\Config;
use Pdsinterop\Solid\Auth\Enum\Repository;
use Pdsinterop\Solid\Auth\Repository\Client;

class AuthorizationServerFactory
{
    ////////////////////////////// CLASS PROPERTIES \\\\\\\\\\\\\\\\\\\\\\\\\\\\

    /** @var Config */
    private $config;
    /** @var array */
    private $repositories;

    //////////////////////////////// PUBLIC API \\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\

    /**
     * @param array $repositories Repositories to use instead of the defaults, keyed by Enum\Repository.
     *        The default AuthCode and RefreshToken repositories store nothing, so they can not tell
     *        that a code or refresh token was already used. A server must pass its own to make
     *        codes single use and to refuse a refresh token once it has been rotated.
     */
    final public function __construct(Config $config, array $repositories = [])
    {
        $this->config = $config;
        $this->repositories = $repositories;
    }

    final public function create() : AuthorizationServer
    {
        $config = $this->config;

        $client = $config->getClient();
        $expiration = $config->getExpiration();
        $grantTypes = $config->getGrantTypes();
        $keys = $config->getKeys();

        $repositoryFactory = new RepositoryFactory([
            Repository::CLIENT => new Client(
                $client->getIdentifier(),
                $client->getSecret(),
                $client->getName(),
                $grantTypes,
                $client->getRedirectUris()
            ),
        ] + $this->repositories);

        $server = new AuthorizationServer(
            $repositoryFactory->createClientRepository(),
            $repositoryFactory->createAccessTokenRepository(),
            $repositoryFactory->createScopeRepository(),
            $keys->getPrivateKey(),
            $keys->getEncryptionKey()
        );

        $grantTypeFactory = new GrantTypeFactory($expiration, $repositoryFactory);

        array_walk($grantTypes, static function ($grantType) use ($expiration, $grantTypeFactory, $server) {
            $grant = $grantTypeFactory->createGrantType($grantType);

            $server->enableGrantType(
                $grant,
                $expiration->forAccessToken()
            );
        });

        return $server;
    }
}
