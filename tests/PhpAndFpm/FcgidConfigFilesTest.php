<?php

use Froxlor\Cron\Http\Php\Fcgid;
use Froxlor\Settings;
use PHPUnit\Framework\TestCase;

/**
 * GHSA-c2w8-x85f-wqpc: the per-domain fcgid directory belongs to the customer (suexec
 * requires that), so nothing in there may be written, chown'ed or chmod'ed by its name as root
 *
 * @covers \Froxlor\Cron\Http\Php\Fcgid
 * @covers \Froxlor\FileDir
 */
class FcgidConfigFilesTest extends TestCase
{
	private const GUID = 54321;

	private $basedir;
	private $old_settings = [];
	private $child = 0;

	protected function setUp(): void
	{
		if (!function_exists('posix_geteuid') || posix_geteuid() !== 0 || !function_exists('pcntl_fork')) {
			$this->markTestSkipped('needs root, posix and pcntl');
		}
		$this->basedir = sys_get_temp_dir() . '/frx_fcgid_' . uniqid();
		mkdir($this->basedir, 0755);
		foreach (['system.mod_fcgid_configdir' => '/cfg', 'system.mod_fcgid_tmpdir' => '/tmp'] as $setting => $dir) {
			$this->old_settings[$setting] = Settings::Get($setting);
			Settings::Set($setting, $this->basedir . $dir, false);
		}
		file_put_contents($this->basedir . '/protected', 'secret');
		chmod($this->basedir . '/protected', 0600);
	}

	protected function tearDown(): void
	{
		if ($this->child > 0) {
			posix_kill($this->child, SIGKILL);
			pcntl_waitpid($this->child, $status);
		}
		foreach ($this->old_settings as $setting => $value) {
			Settings::Set($setting, $value, false);
		}
		if (!empty($this->basedir)) {
			exec('rm -rf ' . escapeshellarg($this->basedir));
		}
	}

	private function getFcgid($guid = self::GUID): Fcgid
	{
		return new Fcgid([
			'id' => 1,
			'domain' => 'race.local',
			'loginname' => 'racetest',
			'guid' => $guid,
			'adminid' => 1,
			'email' => 'racetest@froxlor.org',
			'openbasedir' => 0,
			'documentroot' => '/var/customers/webs/racetest/',
			'customerroot' => '/var/customers/webs/racetest/',
			'mod_fcgid_starter' => -1,
			'mod_fcgid_maxrequests' => -1
		]);
	}

	private function getPhpConfig(): array
	{
		return [
			'id' => 1,
			'description' => 'test',
			'binary' => '/usr/bin/php-cgi',
			'mod_fcgid_umask' => '022',
			'mod_fcgid_starter' => -1,
			'mod_fcgid_maxrequests' => -1,
			'phpsettings' => "memory_limit = 64M\n"
		];
	}

	public function testFilesAreCreatedWithCorrectOwnerAndMode()
	{
		$fcgid = $this->getFcgid();
		// twice, the second run replaces existing files
		for ($i = 0; $i < 2; $i++) {
			$fcgid->createConfig($this->getPhpConfig());
			$fcgid->createIniFile($this->getPhpConfig());
		}
		clearstatcache(true);

		$configdir = $this->basedir . '/cfg/racetest/race.local/';
		// suexec only runs the starter if directory and file belong to the user
		$this->assertEquals(self::GUID, fileowner($configdir));
		$this->assertEquals(0, fileowner(dirname($configdir)));

		$starter = $configdir . 'php-fcgi-starter';
		$this->assertTrue(is_file($starter) && !is_link($starter));
		$this->assertEquals(self::GUID, fileowner($starter));
		$this->assertEquals(self::GUID, filegroup($starter));
		$this->assertEquals(0750, fileperms($starter) & 0777);
		$this->assertStringContainsString('exec /usr/bin/php-cgi -c', file_get_contents($starter));

		$ini = $configdir . 'php.ini';
		$this->assertTrue(is_file($ini) && !is_link($ini));
		$this->assertEquals(0, fileowner($ini));
		$this->assertEquals(0, filegroup($ini));
		$this->assertEquals(0644, fileperms($ini) & 0777);
		$this->assertStringContainsString('memory_limit = 64M', file_get_contents($ini));

		// no temporary files stay behind
		$this->assertEquals(['php-fcgi-starter', 'php.ini'], array_values(array_diff(scandir($configdir), ['.', '..'])));
	}

	/**
	 * the vhost of froxlor itself passes the name of the user instead of an id
	 */
	public function testStarterForUserGivenByName()
	{
		$user = posix_getpwnam('www-data');
		if (empty($user)) {
			$this->markTestSkipped('no user www-data');
		}
		$group = posix_getgrnam('www-data');
		$fcgid = $this->getFcgid('www-data');
		$fcgid->createConfig($this->getPhpConfig());
		clearstatcache(true);

		$starter = $this->basedir . '/cfg/racetest/race.local/php-fcgi-starter';
		$this->assertEquals($user['uid'], fileowner($starter));
		$this->assertEquals($group['gid'], filegroup($starter));
		$this->assertEquals(0750, fileperms($starter) & 0777);
		$this->assertEquals(0, posix_geteuid());
		$this->assertEquals(0, posix_getegid());
	}

	public function testSymlinkAtFilenameIsReplacedAndNotFollowed()
	{
		$fcgid = $this->getFcgid();
		$configdir = $fcgid->getConfigDir();
		$protected = $this->basedir . '/protected';
		symlink($protected, $configdir . 'php-fcgi-starter');
		symlink($protected, $configdir . 'php.ini');

		// must not stop the cron-run for all other domains either
		$fcgid->createConfig($this->getPhpConfig());
		$fcgid->createIniFile($this->getPhpConfig());

		$this->assertProtectedFileUntouched();
		$this->assertFalse(is_link($configdir . 'php-fcgi-starter'));
		$this->assertFalse(is_link($configdir . 'php.ini'));
	}

	public function testSymlinkSwappedInWhileFilesAreWrittenIsNotFollowed()
	{
		$fcgid = $this->getFcgid();
		$configdir = $fcgid->getConfigDir();
		$protected = $this->basedir . '/protected';

		// the customer: puts a link at the filenames and removes it again, over and over
		$this->child = pcntl_fork();
		if ($this->child === 0) {
			posix_setgid(self::GUID);
			posix_setuid(self::GUID);
			while (true) {
				foreach (['php-fcgi-starter', 'php.ini'] as $name) {
					@symlink($protected, $configdir . $name);
				}
				usleep(random_int(0, 400));
				foreach (['php-fcgi-starter', 'php.ini'] as $name) {
					@unlink($configdir . $name);
				}
				usleep(random_int(0, 400));
			}
		}

		$until = microtime(true) + 3;
		$runs = 0;
		$touched = false;
		while (microtime(true) < $until && !$touched) {
			try {
				$fcgid->createConfig($this->getPhpConfig());
				$fcgid->createIniFile($this->getPhpConfig());
			} catch (Exception $e) {
				// a link which is in place is refused, that is fine
			}
			$runs++;
			clearstatcache(true);
			$touched = fileowner($protected) !== 0 || (fileperms($protected) & 0777) !== 0600 || file_get_contents($protected) !== 'secret';
		}

		$this->assertGreaterThan(10, $runs);
		$this->assertProtectedFileUntouched('after ' . $runs . ' runs');
	}

	private function assertProtectedFileUntouched(string $message = ''): void
	{
		$protected = $this->basedir . '/protected';
		clearstatcache(true);
		$this->assertEquals('secret', file_get_contents($protected), $message);
		$this->assertEquals(0, fileowner($protected), $message);
		$this->assertEquals(0600, fileperms($protected) & 0777, $message);
	}
}
