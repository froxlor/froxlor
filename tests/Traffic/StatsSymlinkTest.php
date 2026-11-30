<?php

use Froxlor\Cron\Traffic\TrafficCron;
use Froxlor\Settings;
use PHPUnit\Framework\TestCase;

/**
 * GHSA-w97r-9wqf-797r: the statistics-tools run as root and follow symlinks, they
 * must not write anything into the folder of the customer themselves
 *
 * @covers \Froxlor\Cron\Traffic\TrafficCron
 * @covers \Froxlor\FileDir
 */
class StatsSymlinkTest extends TestCase
{
	private $basedir;
	private $old_logdir;
	private $old_path;

	protected function setUp(): void
	{
		$this->basedir = sys_get_temp_dir() . '/frx_statstest_' . uniqid() . '/';
		mkdir($this->basedir . 'bin', 0755, true);
		mkdir($this->basedir . 'logs', 0755, true);
		mkdir($this->basedir . 'web1/goaccess', 0755, true);
		mkdir($this->basedir . 'outside', 0755, true);

		// stand-in for goaccess: like the real one it follows symlinks for everything it writes
		file_put_contents($this->basedir . 'bin/goaccess', <<<'SH'
#!/bin/sh
if [ "$1" = "--version" ]; then echo "GoAccess - 1.7."; exit 0; fi
cat > /dev/null
next=0
for arg in "$@"; do
	if [ "$next" = "1" ]; then echo "GOACCESS-OUTPUT" > "$arg"; next=0; continue; fi
	case "$arg" in
		--db-path=*) echo "GOACCESS-DB" > "${arg#--db-path=}/IS32_REQUESTS_MTRC_DATAMAP.db" ;;
		-o) next=1 ;;
	esac
done
SH
		);
		file_put_contents($this->basedir . 'bin/jq', "#!/bin/sh\necho 2048\n");
		chmod($this->basedir . 'bin/goaccess', 0755);
		chmod($this->basedir . 'bin/jq', 0755);

		file_put_contents($this->basedir . 'logs/web1-access.log', "x\n");

		$this->old_path = getenv('PATH');
		putenv('PATH=' . $this->basedir . 'bin:' . $this->old_path);
		$this->old_logdir = Settings::Get('system.logfiles_directory');
		Settings::Set('system.logfiles_directory', $this->basedir . 'logs/', false);
	}

	protected function tearDown(): void
	{
		putenv('PATH=' . $this->old_path);
		Settings::Set('system.logfiles_directory', $this->old_logdir, false);
		exec('rm -rf ' . escapeshellarg($this->basedir));
	}

	public function testGoaccessDoesNotWriteThroughSymlinksOfTheCustomer()
	{
		$outputdir = $this->basedir . 'web1/goaccess/';
		$uid = function_exists('posix_geteuid') ? posix_geteuid() : 0;

		// planted by the customer: database-file, json-report and html-report
		symlink($this->basedir . 'outside/Zz.php', $outputdir . 'IS32_REQUESTS_MTRC_DATAMAP.db');
		symlink($this->basedir . 'outside/json.php', $outputdir . '.tmp.json');
		symlink($this->basedir . 'outside/html.php', $outputdir . 'index.html');
		// database of a previous version
		file_put_contents($outputdir . 'SI32_DATES.db', 'OLD-DB');

		$method = new ReflectionMethod(TrafficCron::class, 'callGoaccessGetTraffic');
		$method->setAccessible(true);
		$traffic = $method->invoke(null, false, 'web1', $outputdir, 'web1', ['month' => 'Nov', 'year' => '2026'], time(), $this->basedir . 'web1/', $uid);

		// nothing was created where the links point to
		$this->assertEquals(['.', '..'], scandir($this->basedir . 'outside'));

		// traffic is still counted and the report is there
		$this->assertEquals(2, $traffic);
		$this->assertFalse(is_link($outputdir . 'index.html'));
		$this->assertEquals("GOACCESS-OUTPUT\n", file_get_contents($outputdir . 'index.html'));

		// the database is kept where only root has access to, the old one was taken over
		$statedir = $this->basedir . 'logs/.froxlor-stats/goaccess/web1/';
		$this->assertEquals('0700', substr(sprintf('%o', fileperms($statedir)), -4));
		$this->assertEquals('0700', substr(sprintf('%o', fileperms($this->basedir . 'logs/.froxlor-stats/')), -4));
		$this->assertFileExists($statedir . 'IS32_REQUESTS_MTRC_DATAMAP.db');
		$this->assertEquals('OLD-DB', file_get_contents($statedir . 'SI32_DATES.db'));
		$this->assertFileDoesNotExist($outputdir . 'SI32_DATES.db');
		$this->assertFileDoesNotExist($statedir . '.tmp.json');
	}

	public function testWebalizerDoesNotWriteThroughSymlinksOfTheCustomer()
	{
		if (file_exists('/usr/bin/webalizer') || file_exists('/usr/local/bin/webalizer') || !is_writable('/usr/local/bin')) {
			$this->markTestSkipped('cannot place a stand-in for webalizer');
		}
		// stand-in for webalizer: like the real one it follows symlinks for everything it writes
		file_put_contents('/usr/local/bin/webalizer', <<<'SH'
#!/bin/sh
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then dir="$2"; fi; shift; done
echo "11 2026 1 1 1 5000 1 1" > "$dir/webalizer.hist"
echo "current" > "$dir/webalizer.current"
echo "WEBALIZER-HTML" > "$dir/index.html"
echo "WEBALIZER-PNG" > "$dir/usage.png"
SH
		);
		chmod('/usr/local/bin/webalizer', 0755);

		try {
			$outputdir = $this->basedir . 'web1/webalizer/';
			mkdir($outputdir);
			$uid = function_exists('posix_geteuid') ? posix_geteuid() : 0;

			// planted by the customer
			symlink($this->basedir . 'outside/html.php', $outputdir . 'index.html');
			symlink($this->basedir . 'outside/png.php', $outputdir . 'usage.png');
			symlink($this->basedir . 'outside/current.php', $outputdir . 'webalizer.current');
			symlink($this->basedir . 'outside/hist1.php', $outputdir . 'webalizer.hist.1');
			// history of a previous version: 3000 KB were already counted
			file_put_contents($outputdir . 'webalizer.hist', "11 2026 1 1 1 3000 1 1\n");

			$method = new ReflectionMethod(TrafficCron::class, 'callWebalizerGetTraffic');
			$method->setAccessible(true);
			$traffic = $method->invoke(null, 'web1', $outputdir, 'web1', ['example.test'], $this->basedir . 'web1/', $uid);

			$this->assertEquals(['.', '..'], scandir($this->basedir . 'outside'));
			// only the difference to the history which was taken over
			$this->assertEquals(2000, $traffic);
			$this->assertFalse(is_link($outputdir . 'index.html'));
			$this->assertEquals("WEBALIZER-HTML\n", file_get_contents($outputdir . 'index.html'));
			$this->assertEquals("WEBALIZER-PNG\n", file_get_contents($outputdir . 'usage.png'));
			$this->assertFileDoesNotExist($outputdir . 'webalizer.hist');
			$statedir = $this->basedir . 'logs/.froxlor-stats/webalizer/web1/';
			$this->assertEquals("11 2026 1 1 1 3000 1 1\n", file_get_contents($statedir . 'webalizer.hist.1'));

			// second run: nothing new
			$traffic = $method->invoke(null, 'web1', $outputdir, 'web1', ['example.test'], $this->basedir . 'web1/', $uid);
			$this->assertEquals(0, $traffic);
		} finally {
			unlink('/usr/local/bin/webalizer');
		}
	}

	public function testAwstatsDoesNotWriteThroughSymlinksOfTheCustomer()
	{
		$uid = function_exists('posix_geteuid') ? posix_geteuid() : 0;
		$domain = 'example.test';
		mkdir($this->basedir . 'conf');
		mkdir($this->basedir . 'tools');
		// stand-in for awstats: like the real one it follows symlinks for everything it writes
		file_put_contents($this->basedir . 'tools/awstats_buildstaticpages.pl', <<<'SH'
#!/bin/sh
for arg in "$@"; do
	case "$arg" in
		-dir=*) dir="${arg#-dir=}" ;;
		-config=*) config="${arg#-config=}" ;;
		-month=*) month="${arg#-month=}" ;;
		-year=*) year="${arg#-year=}" ;;
	esac
done
echo "AWSTATS-HTML" > "$dir/awstats.$config.html"
printf 'BEGIN_DOMAIN 1\nhost 1 1 4096\nEND_DOMAIN\n' > "$(dirname "$dir")/awstats$month$year.$config.txt"
SH
		);
		chmod($this->basedir . 'tools/awstats_buildstaticpages.pl', 0755);

		$old = [
			'system.awstats_conf' => Settings::Get('system.awstats_conf'),
			'system.awstats_path' => Settings::Get('system.awstats_path')
		];
		Settings::Set('system.awstats_conf', $this->basedir . 'conf/', false);
		Settings::Set('system.awstats_path', $this->basedir . 'tools/', false);

		try {
			$statedir = TrafficCron::getStatsStateDir('awstats', $domain);
			$outputdir = $this->basedir . 'web1/awstats/';
			$month_dir = date('Y') . '-' . date('m');
			mkdir($outputdir . $domain . '/' . $month_dir, 0755, true);
			mkdir($this->basedir . 'outside/dir');

			// planted by the customer
			symlink($this->basedir . 'outside/index.php', $outputdir . $domain . '/index.html');
			symlink($this->basedir . 'outside/nav.php', $outputdir . $domain . '/nav.html');
			symlink($this->basedir . 'outside/dir', $outputdir . $domain . '/current');
			symlink($this->basedir . 'outside/page.php', $outputdir . $domain . '/' . $month_dir . '/awstats.' . $domain . '.html');
			symlink($this->basedir . 'outside/data.php', $outputdir . $domain . '/awstats' . date('mY') . '.' . $domain . '.txt');

			$method = new ReflectionMethod(TrafficCron::class, 'awstatsDoSingleDomain');
			$method->setAccessible(true);

			// a config which keeps its data in the folder of the customer is not processed
			file_put_contents($this->basedir . 'conf/awstats.' . $domain . '.conf', 'DirData="' . $outputdir . $domain . '/"' . "\n");
			$this->assertEquals(0, $method->invoke(null, $domain, $outputdir, time(), $this->basedir . 'web1/', $uid));
			$this->assertEquals(['.', '..', 'dir'], scandir($this->basedir . 'outside'));
			$this->assertTrue(is_link($outputdir . $domain . '/index.html'));

			file_put_contents($this->basedir . 'conf/awstats.' . $domain . '.conf', "LogType=W\nDirData=\"" . $statedir . "\"\n");
			$traffic = $method->invoke(null, $domain, $outputdir, time(), $this->basedir . 'web1/', $uid);

			$this->assertEquals(4096, $traffic);
			$this->assertEquals(['.', '..', 'dir'], scandir($this->basedir . 'outside'));
			$this->assertEquals(['.', '..'], scandir($this->basedir . 'outside/dir'));
			foreach (['index.html', 'nav.html', $month_dir . '/awstats.' . $domain . '.html'] as $file) {
				$this->assertFalse(is_link($outputdir . $domain . '/' . $file), $file);
				$this->assertFileExists($outputdir . $domain . '/' . $file);
			}
			$this->assertStringContainsString('GENERATED BY FROXLOR', file_get_contents($outputdir . $domain . '/index.html'));
			$this->assertStringContainsString($month_dir, file_get_contents($outputdir . $domain . '/nav.html'));
			$this->assertEquals("AWSTATS-HTML\n", file_get_contents($outputdir . $domain . '/' . $month_dir . '/awstats.' . $domain . '.html'));
			$this->assertEquals($month_dir, readlink($outputdir . $domain . '/current'));
		} finally {
			foreach ($old as $setting => $value) {
				Settings::Set($setting, $value, false);
			}
		}
	}
}
