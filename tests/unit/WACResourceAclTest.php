<?php

namespace Pdsinterop\Solid\Auth;

use Laminas\Diactoros\ServerRequest;
use PHPUnit\Framework\TestCase;

/**
 * Access to a resource's own ACL document (x.ttl.acl) needs acl:Control.
 * The container owner keeps it, a reader never gets it, and anonymous
 * requests never get it, whether or not the resource has its own ACL.
 *
 * @covers \Pdsinterop\Solid\Auth\WAC
 */
class WACResourceAclTest extends TestCase
{
    private const BASE = 'https://pod.example';
    private const ALICE = 'https://pod.example/profile/card#me';
    private const BOB = 'https://bob.example/profile/card#me';

    private const CONTAINER_ACL = <<<'TTL'
@prefix acl: <http://www.w3.org/ns/auth/acl#>.
<#owner> a acl:Authorization;
    acl:agent <https://pod.example/profile/card#me>;
    acl:accessTo <./>;
    acl:default <./>;
    acl:mode acl:Read, acl:Write, acl:Control.
TTL;

    private const RESOURCE_ACL = <<<'TTL'
@prefix acl: <http://www.w3.org/ns/auth/acl#>.
<#owner> a acl:Authorization;
    acl:agent <https://pod.example/profile/card#me>;
    acl:accessTo <./x.ttl>;
    acl:mode acl:Read, acl:Write, acl:Control.
<#reader> a acl:Authorization;
    acl:agent <https://bob.example/profile/card#me>;
    acl:accessTo <./x.ttl>;
    acl:mode acl:Read.
TTL;

    private function wac(bool $withResourceAcl): WAC
    {
        $files = ['/shared/.acl' => self::CONTAINER_ACL];
        if ($withResourceAcl) {
            $files['/shared/x.ttl.acl'] = self::RESOURCE_ACL;
        }
        $filesystem = new class($files) {
            public function __construct(private array $files) {}
            public function fileExists($path) { return isset($this->files[$path]); }
            public function directoryExists($path) { return $path === '/shared/' || $path === '/shared'; }
            public function read($path) { return $this->files[$path] ?? false; }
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

    private function request(string $method, string $path): ServerRequest
    {
        return new ServerRequest([], [], self::BASE . $path, $method);
    }

    public static function cases(): array
    {
        return [
            'owner reads own resource acl' => [true, 'GET', self::ALICE, true],
            'owner writes own resource acl' => [true, 'PUT', self::ALICE, true],
            'owner creates resource acl' => [false, 'PUT', self::ALICE, true],
            'reader cannot read resource acl' => [true, 'GET', self::BOB, false],
            'reader cannot write resource acl' => [true, 'PUT', self::BOB, false],
            'anonymous cannot read resource acl' => [true, 'GET', 'public', false],
            'anonymous cannot create resource acl' => [false, 'PUT', 'public', false],
        ];
    }

    /** @dataProvider cases */
    public function testResourceAclNeedsControl(bool $withResourceAcl, string $method, string $webId, bool $expected): void
    {
        $allowed = $this->wac($withResourceAcl)->isAllowed($this->request($method, '/shared/x.ttl.acl'), $webId);
        $this->assertSame($expected, $allowed);
    }
}
