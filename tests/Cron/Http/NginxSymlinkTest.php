<?php

use Froxlor\Cron\Http\Nginx;
use PHPUnit\Framework\TestCase;

/**
 * GHSA-cvrp-8g95-qf62: the webserver has read-access to the files of all customers, a
 * symlink in a customer's folder must not make it deliver the files of someone else
 *
 * @covers \Froxlor\Cron\Http\Nginx
 */
class NginxSymlinkTest extends TestCase
{
	private function getWebroot(string $documentroot): string
	{
		$method = new ReflectionMethod(Nginx::class, 'getWebroot');
		if (PHP_VERSION_ID < 80100) {
			$method->setAccessible(true);
		}
		return $method->invoke(new Nginx(), [
			'domain' => 'symlink.local',
			'deactivated' => '0',
			'customer_deactivated' => '0',
			'customerroot' => '/var/customers/webs/symtest/',
			'documentroot' => $documentroot,
			'phpenabled_customer' => 0,
			'phpenabled_vhost' => '0',
			'notryfiles' => 0
		]);
	}

	public function testSymlinksOfOtherOwnersAreNotFollowedInCustomerDocroot()
	{
		$expected = "\tdisable_symlinks if_not_owner from=/var/customers/webs/symtest;\n";
		$this->assertStringContainsString($expected, $this->getWebroot('/var/customers/webs/symtest/'));
		$this->assertStringContainsString($expected, $this->getWebroot('/var/customers/webs/symtest/sub/dir/'));
	}

	public function testAdminDefinedDocrootOutsideOfCustomerRootIsNotRestricted()
	{
		$this->assertStringNotContainsString('disable_symlinks', $this->getWebroot('/srv/www/app/'));
	}
}
