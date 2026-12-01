<?php

namespace Pdsinterop\Solid\Auth;

use Laminas\Diactoros\ServerRequest;
use PHPUnit\Framework\TestCase;

/**
 * acl:AuthenticatedAgent must only match requests that carry an authenticated
 * WebID. An anonymous request (no Authorization header, which the Bearer and
 * DPop utils report as the WebID "public", or an empty WebID) must not get
 * the grants of an AuthenticatedAgent rule.
 *
 * @covers \Pdsinterop\Solid\Auth\WAC
 */
class WACAuthenticatedAgentTest extends TestCase
{
    private const BASE = 'https://pod.example';
    private const ALICE = 'https://pod.example/profile/card#me';
    private const BOB = 'https://bob.example/profile/card#me';

    private const ACL = <<<'TTL'
@prefix acl: <http://www.w3.org/ns/auth/acl#>.

<#owner> a acl:Authorization;
    acl:agent <https://pod.example/profile/card#me>;
    acl:accessTo <./>;
    acl:default <./>;
    acl:mode acl:Read, acl:Write, acl:Control.

<#authenticated> a acl:Authorization;
    acl:agentClass acl:AuthenticatedAgent;
    acl:accessTo <./>;
    acl:default <./>;
    acl:mode acl:Read.
TTL;

    private function wac(): WAC
    {
        $acl = self::ACL;
        $filesystem = new class($acl) {
            public function __construct(private string $acl) {}
            public function fileExists($path) { return $path === '/shared/.acl'; }
            public function directoryExists($path) { return $path === '/shared/' || $path === '/shared'; }
            public function read($path) { return $path === '/shared/.acl' ? $this->acl : false; }
        };
        $adapter = new class {
            private $format = '';
            public function getFormat() { return $this->format; }
            public function setFormat($format) { $this->format = $format; }
        };
        $wac = new WAC($filesystem, $adapter);
        $wac->setBaseUrl(self::BASE);
        return $wac;
    }

    private function get(): ServerRequest
    {
        return new ServerRequest([], [], self::BASE . '/shared/x.ttl', 'GET');
    }

    public function testAuthenticatedAgentCanRead(): void
    {
        $this->assertTrue($this->wac()->isAllowed($this->get(), self::BOB));
    }

    public function testOwnerCanRead(): void
    {
        $this->assertTrue($this->wac()->isAllowed($this->get(), self::ALICE));
    }

    public function testAnonymousPublicWebIdCannotRead(): void
    {
        $this->assertFalse($this->wac()->isAllowed($this->get(), 'public'));
    }

    public function testEmptyWebIdCannotRead(): void
    {
        $this->assertFalse($this->wac()->isAllowed($this->get(), ''));
    }

    public function testAnonymousGetsNoUserGrantsInWacAllowHeader(): void
    {
        $response = $this->wac()->addWACHeaders($this->get(), new \Laminas\Diactoros\Response(), 'public');
        $this->assertStringNotContainsString('user="read', $response->getHeaderLine('WAC-Allow'));
    }
}