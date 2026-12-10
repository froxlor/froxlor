<?php

use Froxlor\Api\Commands\Customers;
use Froxlor\Api\Commands\Domains;
use Froxlor\Api\Commands\EmailAccounts;
use Froxlor\Api\Commands\EmailForwarders;
use Froxlor\Api\Commands\Emails;
use Froxlor\Api\Commands\Ftps;
use Froxlor\Api\Commands\Mysqls;
use Froxlor\Api\Commands\SubDomains;
use Froxlor\Settings;
use PHPUnit\Framework\TestCase;

/**
 * a request which has read its entry before a concurrent request changed or removed it:
 * the given commands return the data read "back then" instead of the current one
 */
trait ReadsStaleData
{
	public static $stale = [];

	protected function apiCall($command = null, $params = null, $internal = false)
	{
		if (isset(self::$stale[$command])) {
			return self::$stale[$command];
		}
		return parent::apiCall($command, $params, $internal);
	}
}

class StaleEmails extends Emails
{
	use ReadsStaleData;
}

class StaleEmailForwarders extends EmailForwarders
{
	use ReadsStaleData;
}

class StaleEmailAccounts extends EmailAccounts
{
	use ReadsStaleData;
}

class StaleFtps extends Ftps
{
	use ReadsStaleData;
}

class StaleMysqls extends Mysqls
{
	use ReadsStaleData;
}

class StaleSubDomains extends SubDomains
{
	use ReadsStaleData;
}

/**
 * GHSA-h9cm-8cxj-qhhg: concurrent requests all read the same entry, but only the one which
 * actually removes/changes it may reduce the resource-usage of the customer. Otherwise the
 * usage drops below the real number of entries and more than the limit can be created.
 *
 * @covers \Froxlor\Api\ApiCommand
 * @covers \Froxlor\Api\Commands\Emails
 * @covers \Froxlor\Api\Commands\EmailForwarders
 * @covers \Froxlor\Api\Commands\EmailAccounts
 * @covers \Froxlor\Api\Commands\Ftps
 * @covers \Froxlor\Api\Commands\Mysqls
 * @covers \Froxlor\Api\Commands\SubDomains
 */
class ConcurrentDeleteTest extends TestCase
{

	private static $customerid = 0;

	private static $mail_quota_enabled;

	const USAGE = [
		'emails_used',
		'email_forwarders_used',
		'email_accounts_used',
		'email_quota_used',
		'ftps_used',
		'mysqls_used',
		'subdomains_used'
	];

	public static function setUpBeforeClass(): void
	{
		global $admin_userdata;

		self::$mail_quota_enabled = Settings::Get('system.mail_quota_enabled');
		Settings::Set('system.mail_quota_enabled', '1', true);

		$json_result = Customers::getLocal($admin_userdata, [
			'new_loginname' => 'ccdel',
			'email' => 'ccdel@froxlor.org',
			'firstname' => 'Test',
			'name' => 'Concurrent',
			'new_customer_password' => 'h0lYmo1y-ccdel',
			'subdomains' => 5,
			'emails' => 5,
			'email_accounts' => 5,
			'email_forwarders' => 5,
			'email_quota' => 500,
			'ftps' => 5,
			'mysqls' => 5,
			'diskspace_ul' => 1,
			'traffic_ul' => 1,
			'createstdsubdomain' => 0
		])->add();
		self::$customerid = (int)json_decode($json_result, true)['data']['customerid'];

		Domains::getLocal($admin_userdata, [
			'domain' => 'ccdel.local',
			'customerid' => self::$customerid,
			'isemaildomain' => 1
		])->add();
	}

	public static function tearDownAfterClass(): void
	{
		global $admin_userdata;
		Settings::Set('system.mail_quota_enabled', self::$mail_quota_enabled, true);
		try {
			Customers::getLocal($admin_userdata, ['loginname' => 'ccdel'])->delete();
		} catch (Exception $e) {
			// ignore - best-effort cleanup
		}
	}

	private static function getCustomer(): array
	{
		global $admin_userdata;
		return json_decode(Customers::getLocal($admin_userdata, ['id' => self::$customerid])->get(), true)['data'];
	}

	private static function getUsage(): array
	{
		return array_map('intval', array_intersect_key(self::getCustomer(), array_flip(self::USAGE)));
	}

	private static function data(string $json_result): array
	{
		return json_decode($json_result, true)['data'];
	}

	private static function addAddress(string $local, array $forwarders = []): array
	{
		$address = self::data(Emails::getLocal(self::getCustomer(), [
			'email_part' => $local,
			'domain' => 'ccdel.local'
		])->add());
		foreach ($forwarders as $forwarder) {
			$address = self::data(EmailForwarders::getLocal(self::getCustomer(), [
				'id' => $address['id'],
				'destination' => $forwarder
			])->add());
		}
		return $address;
	}

	private static function addAccount(int $id, int $quota): array
	{
		return self::data(EmailAccounts::getLocal(self::getCustomer(), [
			'id' => $id,
			'email_password' => 'h0lYmo1y-Mailpw#ccdel',
			'email_quota' => $quota,
			'sendinfomail' => 0
		])->add());
	}

	/**
	 * the late request must fail and must not have changed any usage
	 */
	private function assertLateRequestFails(callable $request, array $expected_usage, ?int $code = 409): void
	{
		try {
			$request();
			$this->fail('request based on outdated data was executed');
		} catch (Exception $e) {
			if ($code !== null) {
				$this->assertEquals($code, $e->getCode(), $e->getMessage());
			}
		}
		$this->assertSame($expected_usage, self::getUsage());
	}

	public function testEmailsDelete()
	{
		// one address stays, so a wrong decrease is not hidden by the lower bound of zero
		self::addAddress('keep', ['keep@froxlor.org']);
		$address = self::addAddress('gone', ['one@froxlor.org', 'two@froxlor.org']);
		$this->assertEquals(3, self::getUsage()['email_forwarders_used']);

		StaleEmails::$stale = ['Emails.get' => $address];
		Emails::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		$usage = self::getUsage();
		$this->assertEquals(1, $usage['emails_used']);
		$this->assertEquals(1, $usage['email_forwarders_used']);

		$this->assertLateRequestFails(function () use ($address) {
			StaleEmails::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		}, $usage);
	}

	/**
	 * @depends testEmailsDelete
	 */
	public function testEmailsDeleteWithChangedForwarders()
	{
		$address = self::addAddress('changed', ['one@froxlor.org']);
		StaleEmails::$stale = ['Emails.get' => $address];
		// another forwarder is added after the address was read
		EmailForwarders::getLocal(self::getCustomer(), ['id' => $address['id'], 'destination' => 'two@froxlor.org'])->add();
		$usage = self::getUsage();
		$this->assertEquals(3, $usage['email_forwarders_used']);

		$this->assertLateRequestFails(function () use ($address) {
			StaleEmails::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		}, $usage);

		// the address is still there and can be deleted based on current data
		Emails::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		$usage = self::getUsage();
		$this->assertEquals(1, $usage['emails_used']);
		$this->assertEquals(1, $usage['email_forwarders_used']);
	}

	/**
	 * @depends testEmailsDeleteWithChangedForwarders
	 */
	public function testEmailForwardersDelete()
	{
		$address = self::addAddress('fwd', ['one@froxlor.org', 'two@froxlor.org']);
		StaleEmailForwarders::$stale = ['Emails.get' => $address];

		EmailForwarders::getLocal(self::getCustomer(), ['id' => $address['id'], 'forwarderid' => 0])->delete();
		$usage = self::getUsage();
		$this->assertEquals(2, $usage['email_forwarders_used']);

		$this->assertLateRequestFails(function () use ($address) {
			StaleEmailForwarders::getLocal(self::getCustomer(), ['id' => $address['id'], 'forwarderid' => 0])->delete();
		}, $usage);
		// the remaining forwarder must not be removed by the late request either
		$current = self::data(Emails::getLocal(self::getCustomer(), ['id' => $address['id']])->get());
		$this->assertEquals('two@froxlor.org', $current['destination']);
	}

	/**
	 * @depends testEmailForwardersDelete
	 */
	public function testEmailAccountsUpdateQuota()
	{
		$address = self::addAddress('quota');
		$address = self::addAccount((int)$address['id'], 100);
		$this->assertEquals(100, self::getUsage()['email_quota_used']);
		StaleEmailAccounts::$stale = ['Emails.get' => $address];

		EmailAccounts::getLocal(self::getCustomer(), ['id' => $address['id'], 'email_quota' => 10])->update();
		$usage = self::getUsage();
		$this->assertEquals(10, $usage['email_quota_used']);

		// the late request would lower the usage by another 90
		$this->assertLateRequestFails(function () use ($address) {
			StaleEmailAccounts::getLocal(self::getCustomer(), ['id' => $address['id'], 'email_quota' => 10])->update();
		}, $usage);

		// and deleting based on the old quota would lower the usage by 100 instead of 10
		$this->assertLateRequestFails(function () use ($address) {
			StaleEmailAccounts::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		}, $usage);
	}

	/**
	 * @depends testEmailAccountsUpdateQuota
	 */
	public function testEmailAccountsDelete()
	{
		$address = self::addAddress('account');
		$address = self::addAccount((int)$address['id'], 50);
		$this->assertEquals(60, self::getUsage()['email_quota_used']);
		StaleEmailAccounts::$stale = ['Emails.get' => $address];

		EmailAccounts::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		$usage = self::getUsage();
		$this->assertEquals(1, $usage['email_accounts_used']);
		$this->assertEquals(10, $usage['email_quota_used']);

		$this->assertLateRequestFails(function () use ($address) {
			StaleEmailAccounts::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		}, $usage);
	}

	public function testFtpsDelete()
	{
		$params = ['path' => '/', 'ftp_password' => 'h0lYmo1y-Ftppw#ccdel'];
		Ftps::getLocal(self::getCustomer(), $params)->add();
		$ftp = self::data(Ftps::getLocal(self::getCustomer(), $params)->add());
		StaleFtps::$stale = ['Ftps.get' => $ftp];

		Ftps::getLocal(self::getCustomer(), ['id' => $ftp['id']])->delete();
		$usage = self::getUsage();
		$this->assertEquals(1, $usage['ftps_used']);

		$this->assertLateRequestFails(function () use ($ftp) {
			StaleFtps::getLocal(self::getCustomer(), ['id' => $ftp['id']])->delete();
		}, $usage);
	}

	public function testSubDomainsDelete()
	{
		SubDomains::getLocal(self::getCustomer(), ['subdomain' => 'keep', 'domain' => 'ccdel.local'])->add();
		$subdomain = self::data(SubDomains::getLocal(self::getCustomer(), ['subdomain' => 'gone', 'domain' => 'ccdel.local'])->add());
		StaleSubDomains::$stale = ['SubDomains.get' => $subdomain];

		SubDomains::getLocal(self::getCustomer(), ['id' => $subdomain['id']])->delete();
		$usage = self::getUsage();
		$this->assertEquals(1, $usage['subdomains_used']);

		$this->assertLateRequestFails(function () use ($subdomain) {
			StaleSubDomains::getLocal(self::getCustomer(), ['id' => $subdomain['id']])->delete();
		}, $usage);
	}

	public function testMysqlsDelete()
	{
		$params = ['mysql_password' => 'h0lYmo1y-Dbpw#ccdel'];
		Mysqls::getLocal(self::getCustomer(), $params)->add();
		$database = self::data(Mysqls::getLocal(self::getCustomer(), $params)->add());
		StaleMysqls::$stale = ['Mysqls.get' => $database];

		Mysqls::getLocal(self::getCustomer(), ['id' => $database['id']])->delete();
		$usage = self::getUsage();
		$this->assertEquals(1, $usage['mysqls_used']);

		// dropping the already dropped database may fail before the entry is looked at
		$this->assertLateRequestFails(function () use ($database) {
			StaleMysqls::getLocal(self::getCustomer(), ['id' => $database['id']])->delete();
		}, $usage, null);
	}
}
