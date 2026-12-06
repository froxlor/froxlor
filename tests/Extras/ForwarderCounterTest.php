<?php

use Froxlor\Api\Commands\Customers;
use Froxlor\Api\Commands\Domains;
use Froxlor\Api\Commands\EmailAccounts;
use Froxlor\Api\Commands\EmailForwarders;
use Froxlor\Api\Commands\Emails;
use PHPUnit\Framework\TestCase;

/**
 * GHSA-9gvh-w9vv-8v23: only real forwarders can be deleted as forwarder, anything
 * else must not lower the number of used forwarders of the customer
 *
 * @covers \Froxlor\Api\Commands\EmailForwarders
 * @covers \Froxlor\Api\Commands\Customers
 * @covers \Froxlor\Api\ApiCommand
 */
class ForwarderCounterTest extends TestCase
{

	private static $customerid = 0;

	public static function setUpBeforeClass(): void
	{
		global $admin_userdata;

		$json_result = Customers::getLocal($admin_userdata, [
			'new_loginname' => 'fwcnt',
			'email' => 'fwcnt@froxlor.org',
			'firstname' => 'Test',
			'name' => 'Forwarder',
			'new_customer_password' => 'h0lYmo1y-fwcnt',
			'emails' => 3,
			'email_accounts' => 1,
			'email_forwarders' => 0,
			'email_quota' => -1,
			'diskspace_ul' => 1,
			'traffic_ul' => 1,
			'createstdsubdomain' => 0
		])->add();
		self::$customerid = (int)json_decode($json_result, true)['data']['customerid'];

		Domains::getLocal($admin_userdata, [
			'domain' => 'fwcnt.local',
			'customerid' => self::$customerid,
			'isemaildomain' => 1
		])->add();
	}

	public static function tearDownAfterClass(): void
	{
		global $admin_userdata;
		try {
			Customers::getLocal($admin_userdata, ['loginname' => 'fwcnt'])->delete();
		} catch (Exception $e) {
			// ignore - best-effort cleanup
		}
	}

	private static function getCustomer(): array
	{
		global $admin_userdata;
		return json_decode(Customers::getLocal($admin_userdata, ['id' => self::$customerid])->get(), true)['data'];
	}

	private static function addAddress(string $local, int $iscatchall = 0): array
	{
		$json_result = Emails::getLocal(self::getCustomer(), [
			'email_part' => $local,
			'domain' => 'fwcnt.local',
			'iscatchall' => $iscatchall
		])->add();
		return json_decode($json_result, true)['data'];
	}

	private static function addAccount(int $id): array
	{
		$json_result = EmailAccounts::getLocal(self::getCustomer(), [
			'id' => $id,
			'email_password' => 'h0lYmo1y-Mailpw#fwcnt',
			'sendinfomail' => 0
		])->add();
		return json_decode($json_result, true)['data'];
	}

	private function deleteForwarderFails(int $id, $forwarderid): void
	{
		try {
			EmailForwarders::getLocal(self::getCustomer(), ['id' => $id, 'forwarderid' => $forwarderid])->delete();
			$this->fail('entry #' . $forwarderid . ' was deleted as forwarder');
		} catch (Exception $e) {
			$this->assertEquals(404, $e->getCode(), $e->getMessage());
		}
	}

	public function testMailboxOfCatchallAddressIsNoForwarder()
	{
		$address = self::addAddress('info', 1);
		$this->assertEquals('@fwcnt.local', $address['email']);
		$address = self::addAccount((int)$address['id']);
		$this->assertEquals('info@fwcnt.local', $address['destination']);

		$this->deleteForwarderFails((int)$address['id'], 0);

		$this->assertEquals(0, self::getCustomer()['email_forwarders_used']);
		$address = json_decode(Emails::getLocal(self::getCustomer(), ['id' => $address['id']])->get(), true)['data'];
		$this->assertEquals('info@fwcnt.local', $address['destination']);

		EmailAccounts::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
	}

	/**
	 * would be the same entry as the one of the mailbox
	 */
	public function testCatchallAddressCannotForwardToItself()
	{
		global $admin_userdata;
		$this->expectExceptionMessage('already exists as active email-address');
		EmailForwarders::getLocal($admin_userdata, [
			'customerid' => self::$customerid,
			'emailaddr' => 'info@fwcnt.local',
			'destination' => 'info@fwcnt.local'
		])->add();
	}

	public function testEmptyDestinationIsNoForwarder()
	{
		$address = self::addAddress('plain');
		$this->assertEquals('', $address['destination']);
		$this->deleteForwarderFails((int)$address['id'], 0);

		// same after an account was removed again
		self::addAccount((int)$address['id']);
		EmailAccounts::getLocal(self::getCustomer(), ['id' => $address['id']])->delete();
		$this->deleteForwarderFails((int)$address['id'], 0);
		$this->deleteForwarderFails((int)$address['id'], 1);

		$this->assertEquals(0, self::getCustomer()['email_forwarders_used']);
	}

	public function testUsageIsNeverDecreasedBelowZero()
	{
		Customers::decreaseUsage(self::$customerid, 'email_forwarders_used');
		Customers::decreaseUsage(self::$customerid, 'email_forwarders_used', '', 5);
		$this->assertEquals(0, self::getCustomer()['email_forwarders_used']);
	}

	/**
	 * @depends testMailboxOfCatchallAddressIsNoForwarder
	 * @depends testEmptyDestinationIsNoForwarder
	 * @depends testUsageIsNeverDecreasedBelowZero
	 */
	public function testLimitOfZeroForwardersStillHolds()
	{
		$this->expectExceptionCode(406);
		EmailForwarders::getLocal(self::getCustomer(), [
			'emailaddr' => 'plain@fwcnt.local',
			'destination' => 'someone@external.tld'
		])->add();
	}

	/**
	 * @depends testLimitOfZeroForwardersStillHolds
	 */
	public function testRealForwarderOfCatchallAddressCanBeDeleted()
	{
		global $admin_userdata;
		Customers::getLocal($admin_userdata, ['id' => self::$customerid, 'email_forwarders' => 2])->update();

		// the catchall-address with its mailbox and one forwarder
		$address = json_decode(Emails::getLocal(self::getCustomer(), ['emailaddr' => 'info@fwcnt.local'])->get(), true)['data'];
		$id = (int)$address['id'];
		self::addAccount($id);
		$json_result = EmailForwarders::getLocal(self::getCustomer(), ['id' => $id, 'destination' => 'a@external.tld'])->add();
		$this->assertEquals('info@fwcnt.local a@external.tld', json_decode($json_result, true)['data']['destination']);
		$this->assertEquals(1, self::getCustomer()['email_forwarders_used']);

		$this->deleteForwarderFails($id, 0);
		$this->assertEquals(1, self::getCustomer()['email_forwarders_used']);

		$json_result = EmailForwarders::getLocal(self::getCustomer(), ['id' => $id, 'forwarderid' => 1])->delete();
		$this->assertEquals('info@fwcnt.local', json_decode($json_result, true)['data']['destination']);
		$this->assertEquals(0, self::getCustomer()['email_forwarders_used']);
	}
}
