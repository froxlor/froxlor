<?php

use Froxlor\Api\Commands\Admins;
use Froxlor\Api\Commands\Customers;
use Froxlor\Api\Commands\Domains;
use Froxlor\Api\Commands\SubDomains;
use Froxlor\Database\Database;
use Froxlor\Settings;
use PHPUnit\Framework\TestCase;

/**
 * moving a domain to a customer of another admin/reseller must
 * not leave the domain with the previous admin/reseller
 *
 * @covers \Froxlor\Api\Commands\Domains
 */
class DomainMoveAdminTest extends TestCase
{

	private static $reseller = [];
	private static $custAdmin = [];
	private static $custAdmin2 = [];
	private static $custReseller = [];

	public static function setUpBeforeClass(): void
	{
		global $admin_userdata;

		Settings::Set('panel.allow_domain_change_customer', '1', true);
		Settings::Set('panel.allow_domain_change_admin', '0', true);

		$json_result = Admins::getLocal($admin_userdata, [
			'new_loginname' => 'mvres',
			'email' => 'mvres@froxlor.org',
			'name' => 'Move Reseller',
			'admin_password' => 'h0lYmo1y-mvres',
			'diskspace_ul' => 1,
			'traffic_ul' => 1,
			'customers_ul' => 1,
			'domains_ul' => 1,
			'subdomains_ul' => 1,
			'emails_ul' => 1,
			'email_accounts_ul' => 1,
			'email_forwarders_ul' => 1,
			'ftps_ul' => 1,
			'mysqls_ul' => 1,
			'sendpassword' => 0
		])->add();
		self::$reseller = json_decode($json_result, true)['data'];
		self::$reseller['adminsession'] = 1;

		self::$custAdmin = self::addCustomer($admin_userdata, 'mvada');
		self::$custAdmin2 = self::addCustomer($admin_userdata, 'mvadb');
		self::$custReseller = self::addCustomer(self::$reseller, 'mvrsa');

		Domains::getLocal($admin_userdata, [
			'domain' => 'mvadm.local',
			'customerid' => self::$custAdmin['customerid'],
			'caneditdomain' => 1
		])->add();
		SubDomains::getLocal($admin_userdata, [
			'subdomain' => 'shop',
			'domain' => 'mvadm.local',
			'customerid' => self::$custAdmin['customerid']
		])->add();
	}

	public static function tearDownAfterClass(): void
	{
		global $admin_userdata;
		foreach (['mvada', 'mvadb', 'mvrsa'] as $loginname) {
			try {
				Customers::getLocal($admin_userdata, ['loginname' => $loginname])->delete();
			} catch (Exception $e) {
				// ignore - best-effort cleanup
			}
		}
		try {
			Admins::getLocal($admin_userdata, ['loginname' => 'mvres'])->delete();
		} catch (Exception $e) {
			// ignore - best-effort cleanup
		}
		Settings::Set('panel.allow_domain_change_admin', '1', true);
	}

	private static function addCustomer(array $userdata, string $loginname): array
	{
		$json_result = Customers::getLocal($userdata, [
			'new_loginname' => $loginname,
			'email' => $loginname . '@froxlor.org',
			'firstname' => 'Test',
			'name' => 'Move',
			'new_customer_password' => 'h0lYmo1y-' . $loginname,
			'subdomains' => -1,
			'diskspace_ul' => 1,
			'traffic_ul' => 1,
			'createstdsubdomain' => 0
		])->add();
		return json_decode($json_result, true)['data'];
	}

	private static function getAdmin(int $adminid): array
	{
		global $admin_userdata;
		return json_decode(Admins::getLocal($admin_userdata, ['id' => $adminid])->get(), true)['data'];
	}

	private static function getDomainAdminIds(): array
	{
		$stmt = Database::prepare("
			SELECT `domain`, `adminid` FROM `" . TABLE_PANEL_DOMAINS . "` WHERE `domain` IN ('mvadm.local', 'shop.mvadm.local')
		");
		Database::pexecute($stmt);
		$result = [];
		while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
			$result[$row['domain']] = (int)$row['adminid'];
		}
		return $result;
	}

	public function testMoveDomainBetweenCustomersOfSameAdminKeepsAdmin()
	{
		global $admin_userdata;

		$before = self::getAdmin((int)$admin_userdata['adminid']);

		Domains::getLocal($admin_userdata, [
			'domainname' => 'mvadm.local',
			'customerid' => self::$custAdmin2['customerid']
		])->update();

		$this->assertEquals([
			'mvadm.local' => (int)$admin_userdata['adminid'],
			'shop.mvadm.local' => (int)$admin_userdata['adminid']
		], self::getDomainAdminIds());
		$this->assertEquals($before['domains_used'], self::getAdmin((int)$admin_userdata['adminid'])['domains_used']);
	}

	/**
	 * @depends testMoveDomainBetweenCustomersOfSameAdminKeepsAdmin
	 */
	public function testMoveDomainOfFullAdminToCustomerOfResellerKeepsAdmin()
	{
		global $admin_userdata;

		$before = self::getAdmin((int)$admin_userdata['adminid']);

		// a domain assigned to an admin who sees all customers anyway stays with that admin
		$json_result = Domains::getLocal($admin_userdata, [
			'domainname' => 'mvadm.local',
			'customerid' => self::$custReseller['customerid']
		])->update();
		$result = json_decode($json_result, true)['data'];
		$this->assertEquals(self::$custReseller['customerid'], $result['customerid']);

		$this->assertEquals([
			'mvadm.local' => (int)$admin_userdata['adminid'],
			'shop.mvadm.local' => (int)$admin_userdata['adminid']
		], self::getDomainAdminIds());
		$this->assertEquals($before['domains_used'], self::getAdmin((int)$admin_userdata['adminid'])['domains_used']);
	}

	public function testMoveDomainOfResellerToCustomerOfOtherAdminMovesAdmin()
	{
		global $admin_userdata;

		// the reseller hosts a domain for its own customer
		Domains::getLocal(self::$reseller, [
			'domain' => 'mvres.local',
			'customerid' => self::$custReseller['customerid'],
			'caneditdomain' => 1
		])->add();
		SubDomains::getLocal(self::$reseller, [
			'subdomain' => 'shop',
			'domain' => 'mvres.local',
			'customerid' => self::$custReseller['customerid']
		])->add();

		$old_before = self::getAdmin((int)self::$reseller['adminid']);
		$new_before = self::getAdmin((int)$admin_userdata['adminid']);

		$json_result = Domains::getLocal($admin_userdata, [
			'domainname' => 'mvres.local',
			'customerid' => self::$custAdmin['customerid']
		])->update();
		$result = json_decode($json_result, true)['data'];
		$this->assertEquals(self::$custAdmin['customerid'], $result['customerid']);
		$this->assertEquals($admin_userdata['adminid'], $result['adminid']);

		// the subdomains follow as well
		$stmt = Database::prepare("
			SELECT COUNT(*) AS `cnt` FROM `" . TABLE_PANEL_DOMAINS . "`
			WHERE `domain` IN ('mvres.local', 'shop.mvres.local') AND `adminid` = :adminid
		");
		$count = Database::pexecute_first($stmt, ['adminid' => $admin_userdata['adminid']]);
		$this->assertEquals(2, $count['cnt']);

		// domain usage is booked to the new admin
		$this->assertEquals($old_before['domains_used'] - 1, self::getAdmin((int)self::$reseller['adminid'])['domains_used']);
		$this->assertEquals($new_before['domains_used'] + 1, self::getAdmin((int)$admin_userdata['adminid'])['domains_used']);

		// the previous reseller has no access to the domain anymore
		$this->expectExceptionCode(404);
		Domains::getLocal(self::$reseller, ['domainname' => 'mvres.local'])->get();
	}
}
