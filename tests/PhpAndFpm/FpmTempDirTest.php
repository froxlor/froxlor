<?php

use Froxlor\Cron\Http\Php\Fpm;
use Froxlor\Settings;
use PHPUnit\Framework\TestCase;

/**
 * GHSA-cvrp-8g95-qf62: the php tmp-directory holds the session-files (named after the
 * session-id), nobody but the user of the pool may be able to list it
 *
 * @covers \Froxlor\Cron\Http\Php\Fpm
 */
class FpmTempDirTest extends TestCase
{
	public function testTempDirIsOnlyAccessibleForItsUser()
	{
		$basedir = sys_get_temp_dir() . '/frx_fpmtmp_' . uniqid();
		$old_tmpdir = Settings::Get('phpfpm.tmpdir');
		Settings::Set('phpfpm.tmpdir', $basedir, false);
		$guid = function_exists('posix_geteuid') ? posix_geteuid() : 0;

		try {
			$fpm = new Fpm(['loginname' => 'froxlor.panel', 'guid' => $guid, 'fpm_config_id' => 1]);
			$tmpdir = $fpm->getTempDir();
			clearstatcache(true);
			$this->assertEquals(0700, fileperms($tmpdir) & 0777);

			// directories of existing installations get corrected
			chmod($tmpdir, 0750);
			clearstatcache(true);
			$fpm->getTempDir();
			clearstatcache(true);
			$this->assertEquals(0700, fileperms($tmpdir) & 0777);
		} finally {
			Settings::Set('phpfpm.tmpdir', $old_tmpdir, false);
			exec('rm -rf ' . escapeshellarg($basedir));
		}
	}
}
