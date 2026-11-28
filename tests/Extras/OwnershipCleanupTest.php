<?php

use Froxlor\Api\Commands\Customers;
use Froxlor\Api\Commands\Domains;
use Froxlor\Api\Commands\EmailAccounts;
use Froxlor\Api\Commands\Emails;
use Froxlor\Api\Commands\SubDomains;
use Froxlor\Database\Database;
use PHPUnit\Framework\TestCase;

/**
 * nothing which belongs to a domain or an email-account may stay
 * behind (and usable) when it gets deleted, deactivated or re-assigned
 *
 * @covers \Froxlor\Api\Commands\Domains
 * @covers \Froxlor\Api\Commands\SubDomains
 * @covers \Froxlor\Api\Commands\EmailAccounts
 * @covers \Froxlor\Domain\Domain
 */
class OwnershipCleanupTest extends TestCase
{

	private static $custA = [];
	private static $custB = [];

	public static function setUpBeforeClass(): void
	{
		global $admin_userdata;

		self::$custA = self::addCustomer('oca');
		self::$custB = self::addCustomer('ocb');

		self::addDomain('oc-keep.local', self::$custA);
		self::addDomain('oc-d1.local', self::$custA);

		SubDomains::getLocal($admin_userdata, [
			'subdomain' => 'shop',
			'domain' => 'oc-d1.local',
			'customerid' => self::$custA['customerid'],
			'isemaildomain' => 1
		])->add();

		self::addAccount('box', 'oc-keep.local');
		self::addAccount('ceo', 'shop.oc-d1.local');
	}

	public static function tearDownAfterClass(): void
	{
		global $admin_userdata;
		foreach (['oca', 'ocb'] as $loginname) {
			try {
				Customers::getLocal($admin_userdata, ['loginname' => $loginname])->delete();
			} catch (Exception $e) {
				// ignore - best-effort cleanup
			}
		}
	}

	private static function addCustomer(string $loginname): array
	{
		global $admin_userdata;
		$json_result = Customers::getLocal($admin_userdata, [
			'new_loginname' => $loginname,
			'email' => $loginname . '@froxlor.org',
			'firstname' => 'Test',
			'name' => 'Cleanup',
			'new_customer_password' => 'h0lYmo1y-' . $loginname,
			'subdomains' => -1,
			'emails' => -1,
			'email_accounts' => -1,
			'email_forwarders' => -1,
			'email_quota' => -1,
			'diskspace_ul' => 1,
			'traffic_ul' => 1,
			'createstdsubdomain' => 0
		])->add();
		return json_decode($json_result, true)['data'];
	}

	private static function addDomain(string $domain, array $customer): void
	{
		global $admin_userdata;
		Domains::getLocal($admin_userdata, [
			'domain' => $domain,
			'customerid' => $customer['customerid'],
			'isemaildomain' => 1,
			'subcanemaildomain' => 1,
			'caneditdomain' => 1
		])->add();
	}

	private static function addAccount(string $local, string $domain): void
	{
		global $admin_userdata;
		Emails::getLocal($admin_userdata, [
			'customerid' => self::$custA['customerid'],
			'email_part' => $local,
			'domain' => $domain
		])->add();
		EmailAccounts::getLocal($admin_userdata, [
			'customerid' => self::$custA['customerid'],
			'emailaddr' => $local . '@' . $domain,
			'email_password' => 'h0lYmo1y-Mailpw#' . strlen($domain),
			'sendinfomail' => 0
		])->add();
	}

	private static function addSender(string $account, string $allowed_sender): void
	{
		$stmt = Database::prepare("
			INSERT INTO `" . TABLE_MAIL_SENDER_ALIAS . "` SET `email` = :email, `allowed_sender` = :sender
		");
		Database::pexecute($stmt, ['email' => $account, 'sender' => $allowed_sender]);
	}

	private static function countSenders(string $account): int
	{
		$stmt = Database::prepare("
			SELECT COUNT(*) AS `cnt` FROM `" . TABLE_MAIL_SENDER_ALIAS . "` WHERE `email` = :email
		");
		$result = Database::pexecute_first($stmt, ['email' => $account]);
		return (int)$result['cnt'];
	}

	private static function getAccount(string $email): array
	{
		$stmt = Database::prepare("
			SELECT `postfix`, `imap`, `pop3` FROM `" . TABLE_MAIL_USERS . "` WHERE `email` = :email
		");
		return Database::pexecute_first($stmt, ['email' => $email]);
	}

	public function testDeactivatedDomainDisablesAccountsOfSubdomains()
	{
		global $admin_userdata;

		$this->assertEquals('Y', self::getAccount('ceo@shop.oc-d1.local')['postfix']);

		Domains::getLocal($admin_userdata, ['domainname' => 'oc-d1.local', 'deactivated' => 1])->update();
		$account = self::getAccount('ceo@shop.oc-d1.local');
		$this->assertEquals('N', $account['postfix']);
		$this->assertEquals(0, $account['imap']);
		$this->assertEquals(0, $account['pop3']);

		Domains::getLocal($admin_userdata, ['domainname' => 'oc-d1.local', 'deactivated' => 0])->update();
		$this->assertEquals('Y', self::getAccount('ceo@shop.oc-d1.local')['postfix']);
	}

	public function testDeletedAccountDoesNotLeaveAllowedSenders()
	{
		global $admin_userdata;

		self::addSender('ceo@shop.oc-d1.local', '@oc-keep.local');
		$this->assertEquals(1, self::countSenders('ceo@shop.oc-d1.local'));

		EmailAccounts::getLocal($admin_userdata, [
			'customerid' => self::$custA['customerid'],
			'emailaddr' => 'ceo@shop.oc-d1.local'
		])->delete();

		// a new account with the same address would have inherited it
		$this->assertEquals(0, self::countSenders('ceo@shop.oc-d1.local'));
	}

	/**
	 * @depends testDeletedAccountDoesNotLeaveAllowedSenders
	 */
	public function testSubdomainWithAddressesCannotBeDeletedWithoutEmailFlag()
	{
		global $admin_userdata;

		// main-domain switches off email for its subdomains, the addresses stay
		Domains::getLocal($admin_userdata, ['domainname' => 'oc-d1.local', 'subcanemaildomain' => 0])->update();
		$sub = json_decode(SubDomains::getLocal($admin_userdata, ['domainname' => 'shop.oc-d1.local'])->get(), true)['data'];
		$this->assertEquals(0, $sub['isemaildomain']);

		$this->expectExceptionMessage('You cannot delete a domain which is used as an email-domain.');
		SubDomains::getLocal($admin_userdata, [
			'domainname' => 'shop.oc-d1.local',
			'customerid' => self::$custA['customerid']
		])->delete();
	}

	/**
	 * @depends testSubdomainWithAddressesCannotBeDeletedWithoutEmailFlag
	 */
	public function testDomainGivenToOtherCustomerRemovesAllowedSendersOfPreviousOwner()
	{
		global $admin_userdata;

		// allowed while both domains belong to the same customer
		self::addSender('box@oc-keep.local', '@oc-d1.local');
		self::addSender('box@oc-keep.local', 'ceo@shop.oc-d1.local');
		// external domain, not on this system
		self::addSender('box@oc-keep.local', '@external.tld');

		Domains::getLocal($admin_userdata, ['domainname' => 'oc-d1.local'])->delete();
		$this->assertEquals(3, self::countSenders('box@oc-keep.local'));

		// includes the sender of the (not existing) subdomain below the domain
		self::addDomain('oc-d1.local', self::$custB);
		$this->assertEquals(1, self::countSenders('box@oc-keep.local'));
	}

	/**
	 * @depends testDomainGivenToOtherCustomerRemovesAllowedSendersOfPreviousOwner
	 */
	public function testDeletedCustomerDoesNotLeaveAllowedSenders()
	{
		global $admin_userdata;

		$this->assertEquals(1, self::countSenders('box@oc-keep.local'));
		Customers::getLocal($admin_userdata, ['loginname' => 'oca'])->delete();
		$this->assertEquals(0, self::countSenders('box@oc-keep.local'));
	}

	public function testLocalDomainOwner()
	{
		$this->assertEquals(self::$custB['customerid'], \Froxlor\Domain\Domain::getLocalDomainOwner('oc-d1.local'));
		$this->assertEquals(self::$custB['customerid'], \Froxlor\Domain\Domain::getLocalDomainOwner('a.b.oc-d1.local'));
		$this->assertNull(\Froxlor\Domain\Domain::getLocalDomainOwner('notoc-d1.local'));
		$this->assertNull(\Froxlor\Domain\Domain::getLocalDomainOwner('local'));
	}
}
