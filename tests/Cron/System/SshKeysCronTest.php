<?php

use Froxlor\Cron\System\SshKeys;
use PHPUnit\Framework\TestCase;

/**
 * The authorized_keys file is located in the home of the customer, who can swap the file
 * or the .ssh folder for a symlink at any time (also right after any check). It must be
 * read and written with the rights of the customer, nothing may be chown'ed by name.
 *
 * @covers \Froxlor\Cron\System\SshKeys
 */
class SshKeysCronTest extends TestCase
{
	private const UID = 54321;

	private $homedir;

	private $outsidedir;

	protected function setUp(): void
	{
		if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
			$this->markTestSkipped('needs to run as root');
		}
		$id = uniqid();
		$this->homedir = sys_get_temp_dir() . '/frx_sshkeystest_' . $id . '/';
		$this->outsidedir = sys_get_temp_dir() . '/frx_sshkeystest_outside_' . $id . '/';
		mkdir($this->homedir, 0755, true);
		mkdir($this->outsidedir, 0755, true);
		chown($this->homedir, self::UID);
		chgrp($this->homedir, self::UID);
	}

	protected function tearDown(): void
	{
		if (!empty($this->homedir)) {
			exec('rm -rf ' . escapeshellarg($this->homedir) . ' ' . escapeshellarg($this->outsidedir));
		}
	}

	private function keys(): array
	{
		return [
			['id' => 1, 'ssh_pubkey' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYONE comment one'],
			['id' => 2, 'ssh_pubkey' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYTWO'],
			['id' => 3, 'ssh_pubkey' => 'invalid']
		];
	}

	public function testWritesKeysAsUserAndKeepsForeignEntries()
	{
		$file = $this->homedir . '.ssh/authorized_keys';
		$this->assertTrue(SshKeys::writeAuthorizedKeys($file, $this->keys(), self::UID, self::UID));
		clearstatcache(true);
		$this->assertEquals(self::UID, fileowner($this->homedir . '.ssh'));
		$this->assertEquals(0700, fileperms($this->homedir . '.ssh') & 0777);
		$this->assertEquals(self::UID, fileowner($file));
		$this->assertEquals(0600, fileperms($file) & 0777);
		$this->assertEquals(
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYONE comment one froxlor:id=1\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYTWO froxlor:id=2\n",
			file_get_contents($file)
		);

		// an own entry of the customer is kept, removed keys vanish, known keys are not added twice
		file_put_contents($file, "ssh-rsa AAAAOWN own@key\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYTWO mine\n" . file_get_contents($file));
		$this->assertTrue(SshKeys::writeAuthorizedKeys($file, [$this->keys()[1]], self::UID, self::UID));
		$this->assertEquals("ssh-rsa AAAAOWN own@key\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYTWO mine\n", file_get_contents($file));
		$this->assertEquals(0, posix_geteuid());

		// only froxlor-managed entries left and no keys anymore: file gets removed
		file_put_contents($file, "ssh-rsa AAAAOLD froxlor:id=9\n");
		$this->assertTrue(SshKeys::writeAuthorizedKeys($file, [], self::UID, self::UID));
		clearstatcache(true);
		$this->assertFalse(file_exists($file));
	}

	public function testSymlinkedFileIsReplacedAndTargetUntouched()
	{
		$target = $this->outsidedir . 'secret';
		file_put_contents($target, "root-only content\n");
		chmod($target, 0600);
		mkdir($this->homedir . '.ssh', 0700);
		chown($this->homedir . '.ssh', self::UID);
		symlink($target, $this->homedir . '.ssh/authorized_keys');

		$file = $this->homedir . '.ssh/authorized_keys';
		$this->assertTrue(SshKeys::writeAuthorizedKeys($file, $this->keys(), self::UID, self::UID));
		clearstatcache(true);
		// the link is replaced by a file of the user which has nothing of the target in it
		$this->assertFalse(is_link($file));
		$this->assertEquals(self::UID, fileowner($file));
		$this->assertStringNotContainsString('root-only', file_get_contents($file));
		// target neither changed nor handed over
		$this->assertEquals("root-only content\n", file_get_contents($target));
		$this->assertEquals(0, fileowner($target));
		$this->assertEquals(0600, fileperms($target) & 0777);

		// without keys the link itself is removed
		unlink($file);
		symlink($target, $file);
		$this->assertTrue(SshKeys::writeAuthorizedKeys($file, [], self::UID, self::UID));
		clearstatcache(true);
		$this->assertFalse(is_link($file));
		$this->assertEquals("root-only content\n", file_get_contents($target));
	}

	public function testSymlinkedSshDirDoesNotLeadOutside()
	{
		// .ssh swapped for a link to a folder of root with an authorized_keys in it
		$target = $this->outsidedir . 'authorized_keys';
		file_put_contents($target, "ssh-rsa AAAAROOT root@host\n");
		chmod($target, 0644);
		symlink(rtrim($this->outsidedir, '/'), $this->homedir . '.ssh');

		$this->assertFalse(SshKeys::writeAuthorizedKeys($this->homedir . '.ssh/authorized_keys', $this->keys(), self::UID, self::UID));
		clearstatcache(true);
		$this->assertEquals("ssh-rsa AAAAROOT root@host\n", file_get_contents($target));
		$this->assertEquals(0, fileowner($target));
		$this->assertEquals(0644, fileperms($target) & 0777);
		$this->assertEquals(0, fileowner($this->outsidedir));
		$this->assertEquals(0755, fileperms($this->outsidedir) & 0777);
		$this->assertEquals(0, posix_geteuid());
	}
}
