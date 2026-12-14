<?php
use PHPUnit\Framework\TestCase;

use Froxlor\FileDir;

/**
 * Regression tests for the symlink-escape validation in FileDir::makeCorrectDir()
 * and FileDir::makeCorrectFile(). These are pure filesystem/string checks and do
 * not require the database, so they run against real temp directories/symlinks.
 *
 * @covers \Froxlor\FileDir
 */
class FileDirTest extends TestCase
{
	private $workdir;

	// a directory *outside* $workdir, standing in for a target a malicious symlink
	// could escape to (e.g. another customer's webspace, or a system directory)
	private $outsidedir;

	protected function setUp(): void
	{
		$id = uniqid();
		$this->workdir = sys_get_temp_dir() . '/frx_filedirtest_' . $id . '/';
		$this->outsidedir = sys_get_temp_dir() . '/frx_filedirtest_outside_' . $id . '/';
		mkdir($this->workdir, 0777, true);
		mkdir($this->outsidedir, 0777, true);
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->workdir) . ' ' . escapeshellarg($this->outsidedir));
	}

	/**
	 * baseline: a genuine nested directory, no symlink involved, must be accepted
	 * regardless of whether $fixed_homedir carries a trailing slash or not.
	 */
	public function testLegitimateNestedPathIsAccepted()
	{
		mkdir($this->workdir . 'a/etc', 0777, true);

		$result = FileDir::makeCorrectDir($this->workdir . 'a/etc/', $this->workdir);
		$this->assertEquals($this->workdir . 'a/etc/', $result);

		// same check, homedir passed without its trailing slash
		$result = FileDir::makeCorrectDir($this->workdir . 'a/etc/', rtrim($this->workdir, '/'));
		$this->assertEquals($this->workdir . 'a/etc/', $result);
	}

	/**
	 * path == homedir itself must be accepted
	 */
	public function testHomedirItselfIsAccepted()
	{
		$result = FileDir::makeCorrectDir($this->workdir, $this->workdir);
		$this->assertEquals($this->workdir, $result);
	}

	/**
	 * regression test for the off-by-one that allowed a symlinked intermediate path
	 * component to slip through when the checked path is already a clean, normalized,
	 * single-slash path (e.g. re-validating a previously stored destination, as
	 * ExportCron does at cron-time). Before the fix this call did NOT throw and
	 * resolved straight through the symlink.
	 */
	public function testSymlinkedIntermediateComponentIsRejectedOnCleanPath()
	{
		mkdir($this->workdir . 'a/etc', 0777, true);
		mkdir($this->outsidedir . 'etc', 0777, true);

		exec('rm -rf ' . escapeshellarg($this->workdir . 'a'));
		symlink($this->outsidedir, $this->workdir . 'a');

		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a');
		FileDir::makeCorrectDir($this->workdir . 'a/etc/', $this->workdir);
	}

	/**
	 * same attack, but built the way most API commands construct the path
	 * ($homedir . '/' . $path), which produces a double slash at the boundary.
	 * This must be rejected as well - this is the pattern already covered indirectly
	 * by FtpsTest::testCustomerFtpsAddSymlinkOutsideHomedir(), asserted here directly
	 * against FileDir so a future change to that concatenation pattern can't silently
	 * reopen the gap.
	 */
	public function testSymlinkedIntermediateComponentIsRejectedOnConcatenatedPath()
	{
		mkdir($this->workdir . 'a/etc', 0777, true);
		mkdir($this->outsidedir . 'etc', 0777, true);

		exec('rm -rf ' . escapeshellarg($this->workdir . 'a'));
		symlink($this->outsidedir, $this->workdir . 'a');

		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a');
		FileDir::makeCorrectDir($this->workdir . '/' . 'a/etc', $this->workdir);
	}

	/**
	 * original GHSA-75h4 case: symlink as the final path component
	 */
	public function testSymlinkedFinalComponentIsRejected()
	{
		symlink($this->outsidedir, $this->workdir . 'a');

		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a');
		FileDir::makeCorrectDir($this->workdir . 'a/', $this->workdir);
	}

	/**
	 * a symlink is fine as long as it still resolves within the customer homedir
	 */
	public function testSymlinkStayingWithinHomedirIsAccepted()
	{
		mkdir($this->workdir . 'real', 0777, true);
		symlink($this->workdir . 'real', $this->workdir . 'a');

		$result = FileDir::makeCorrectDir($this->workdir . 'a/', $this->workdir);
		$this->assertEquals($this->workdir . 'a/', $result);
	}

	/**
	 * relative symlink targets must be resolved relative to the link's own directory
	 * and are rejected the same way if they escape the homedir
	 */
	public function testRelativeSymlinkEscapingHomedirIsRejected()
	{
		mkdir($this->workdir . 'a', 0777, true);
		symlink('../../', $this->workdir . 'a/escape');

		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a/escape');
		FileDir::makeCorrectDir($this->workdir . 'a/escape/etc/', $this->workdir);
	}

	/**
	 * regression test: a relative symlink target using '..' must be resolved lexically
	 * before the homedir-prefix check, otherwise it can lexically "start with" the
	 * homedir while actually escaping to a sibling directory - e.g. another customer's
	 * webspace one level up from the customer's own homedir.
	 */
	public function testRelativeSymlinkEscapingToSiblingIsRejected()
	{
		mkdir($this->workdir . 'a', 0777, true);
		mkdir($this->outsidedir . 'secret', 0777, true);
		file_put_contents($this->outsidedir . 'secret/data.txt', 'top secret');

		// relative target, resolves (lexically) to $this->outsidedir/secret:
		// one '..' to leave 'a', one more to leave $workdir itself, then into the sibling
		$relative_target = '../../' . basename(rtrim($this->outsidedir, '/')) . '/secret';
		symlink($relative_target, $this->workdir . 'a/escape');

		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a/escape');
		FileDir::makeCorrectDir($this->workdir . 'a/escape/', $this->workdir);
	}

	/**
	 * a relative symlink that still resolves within the homedir must be accepted
	 */
	public function testRelativeSymlinkStayingWithinHomedirIsAccepted()
	{
		mkdir($this->workdir . 'a/real', 0777, true);
		mkdir($this->workdir . 'sub', 0777, true);
		// one '..' leaves 'sub', landing back in $workdir, then into 'a/real'
		symlink('../a/real', $this->workdir . 'sub/link');

		$result = FileDir::makeCorrectDir($this->workdir . 'sub/link/', $this->workdir);
		$this->assertEquals($this->workdir . 'sub/link/', $result);
	}

	/**
	 * a sibling directory whose name merely starts with the same characters as the
	 * homedir (e.g. "foo" vs "foobar") must not be treated as being inside it - this
	 * guards against a naive string-prefix comparison.
	 */
	public function testSiblingDirectoryWithSimilarNameIsRejected()
	{
		$homedir = rtrim($this->workdir, '/') . '_foo/';
		$sibling = rtrim($this->workdir, '/') . '_foobar/';
		mkdir($homedir, 0777, true);
		mkdir($sibling, 0777, true);

		$this->expectExceptionMessage('Target path not within the required customer home directory');
		FileDir::makeCorrectDir($sibling, $homedir);
	}

	/**
	 * without a $fixed_homedir, no symlink validation is performed at all - this is
	 * intentional/opt-in behaviour, asserted here so it stays a conscious choice
	 */
	public function testNoValidationWithoutFixedHomedir()
	{
		$target = $this->workdir . 'target';
		mkdir($target, 0777, true);
		symlink($target, $this->workdir . 'a');

		$result = FileDir::makeCorrectDir($this->workdir . 'a/');
		$this->assertEquals($this->workdir . 'a/', $result);
	}

	/**
	 * makeCorrectDir() always returns a path with leading and trailing slash
	 */
	public function testReturnValueHasLeadingAndTrailingSlash()
	{
		$result = FileDir::makeCorrectDir('some/relative/path');
		$this->assertStringStartsWith('/', $result);
		$this->assertStringEndsWith('/', $result);
	}

	/**
	 * makeCorrectFile() is the sibling of makeCorrectDir() and already normalizes
	 * $fixed_homedir correctly - kept under test so it can't regress independently
	 */
	public function testMakeCorrectFileRejectsSymlinkedIntermediateComponent()
	{
		mkdir($this->workdir . 'a', 0777, true);

		exec('rm -rf ' . escapeshellarg($this->workdir . 'a'));
		symlink($this->outsidedir, $this->workdir . 'a');

		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a');
		FileDir::makeCorrectFile($this->workdir . 'a/export.tar.gz', $this->workdir);
	}

	public function testMakeCorrectFileAcceptsLegitimateNestedFile()
	{
		mkdir($this->workdir . 'a', 0777, true);

		$result = FileDir::makeCorrectFile($this->workdir . 'a/export.tar.gz', $this->workdir);
		$this->assertEquals($this->workdir . 'a/export.tar.gz', $result);
	}

	/**
	 * mkDirWithCorrectOwnership() (used e.g. by TasksCron for FTP homedirs, and by the
	 * vhost generators) builds on makeCorrectDir() for its own containment check before
	 * running mkdir -p / chown -R as root. The legitimate, no-symlink case must keep
	 * working exactly as before.
	 */
	public function testMkDirWithCorrectOwnershipCreatesLegitimateNestedDir()
	{
		$target = $this->workdir . 'ftpuser/';
		$ok = FileDir::mkDirWithCorrectOwnership($this->workdir, $target, posix_getuid(), posix_getgid());
		$this->assertTrue($ok);
		$this->assertDirectoryExists($target);
	}

	/**
	 * regression test: a symlinked intermediate path component must not be traversed by
	 * the mkdir -p / chown -R that mkDirWithCorrectOwnership() runs as root. This is the
	 * write-time consumer of the fixed containment check, exercised directly rather than
	 * through the cron that calls it (e.g. TasksCron::createNewFtpHome()).
	 *
	 * Note: this hits the error-logging branch (FroxlorLogger -> Settings -> DB), so it
	 * only runs meaningfully under the project's normal DB-backed test bootstrap.
	 */
	public function testMkDirWithCorrectOwnershipDoesNotTraverseSymlinkedComponent()
	{
		symlink($this->outsidedir, $this->workdir . 'evil');
		$before = scandir($this->outsidedir);

		$target = $this->workdir . 'evil/newsubdir/';
		FileDir::mkDirWithCorrectOwnership($this->workdir, $target, posix_getuid(), posix_getgid());

		$this->assertEquals($before, scandir($this->outsidedir));
		$this->assertDirectoryDoesNotExist($this->outsidedir . 'newsubdir');
	}

	/**
	 * regression test for froxlor/froxlor#1416: makeCorrectFile() used the *normalized*
	 * length of $fixed_homedir to compute the offset into $filename, but compared against
	 * the *raw* $fixed_homedir everywhere else. A $fixed_homedir with a legacy double
	 * slash (e.g. a homedir value stored before some cleanup) made those two disagree,
	 * so an entirely legitimate path was rejected as "not within the required customer
	 * home directory" - a false positive that could abort an entire cron run.
	 */
	public function testMakeCorrectFileAcceptsLegitimatePathWithDoubleSlashHomedir()
	{
		$homedir = rtrim($this->workdir, '/') . '//';
		mkdir($this->workdir . '.ssh', 0777, true);

		$result = FileDir::makeCorrectFile($this->workdir . '.ssh/authorized_keys', $homedir);
		$this->assertEquals($this->workdir . '.ssh/authorized_keys', $result);
	}

	/**
	 * companion to the double-slash regression above: the symlink containment check
	 * itself must keep working correctly even when $fixed_homedir has a double slash.
	 */
	public function testMakeCorrectFileRejectsSymlinkEscapeWithDoubleSlashHomedir()
	{
		$homedir = rtrim($this->workdir, '/') . '//';
		symlink($this->outsidedir, $this->workdir . 'evil');

		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: evil');
		FileDir::makeCorrectFile($this->workdir . 'evil/secret.txt', $homedir);
	}

	/**
	 * regression test: when the file itself is a symlink pointing within $fixed_homedir
	 * (e.g. awstats' "current" -> "2026-10"), makeCorrectFile() has to return the path of
	 * the link and not its target - 'ln -fTs <target> <link>' and unlink() act on the
	 * returned path and would otherwise operate on the target directory
	 */
	public function testMakeCorrectFileReturnsLinkPathNotTargetForSymlinkWithinHomedir()
	{
		mkdir($this->workdir . 'stats/2026-10', 0777, true);
		symlink($this->workdir . 'stats/2026-10/', $this->workdir . 'stats/current');
		symlink('2026-10', $this->workdir . 'stats/current_rel');

		$this->assertEquals($this->workdir . 'stats/current', FileDir::makeCorrectFile($this->workdir . 'stats/current', $this->workdir));
		$this->assertEquals($this->workdir . 'stats/current_rel', FileDir::makeCorrectFile($this->workdir . 'stats/current_rel', $this->workdir));
	}

	public function testMakeCorrectFileRejectsFinalSymlinkPointingOutsideHomedir()
	{
		mkdir($this->workdir . 'stats', 0777, true);
		symlink($this->outsidedir, $this->workdir . 'stats/current');

		$this->expectException(Exception::class);
		FileDir::makeCorrectFile($this->workdir . 'stats/current', $this->workdir);
	}

	/**
	 * GHSA-jpg6-j246-v2jh: the first link stays within the homedir, its target is another
	 * link pointing outside
	 */
	public function testSymlinkChainEscapingHomedirIsRejected()
	{
		symlink($this->workdir . 'step2', $this->workdir . 'step1');
		symlink($this->outsidedir, $this->workdir . 'step2');

		$this->expectException(Exception::class);
		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: step1');
		FileDir::makeCorrectDir($this->workdir . 'step1/', $this->workdir);
	}

	public function testSymlinkChainEscapingHomedirIsRejectedWithSubdirectory()
	{
		symlink($this->workdir . 'step2', $this->workdir . 'step1');
		symlink($this->outsidedir, $this->workdir . 'step2');

		$this->expectException(Exception::class);
		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: step1');
		FileDir::makeCorrectDir($this->workdir . 'step1/sub/', $this->workdir);
	}

	/**
	 * the target of the link is lexically within the homedir but leads through another link
	 */
	public function testSymlinkTargetThroughOtherSymlinkIsRejected()
	{
		symlink($this->outsidedir, $this->workdir . 'x');
		symlink($this->workdir . 'x/y', $this->workdir . 'a');

		$this->expectException(Exception::class);
		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a');
		FileDir::makeCorrectDir($this->workdir . 'a/', $this->workdir);
	}

	/**
	 * '..' in a target applies to where the link before it really points to,
	 * not to what the path looks like
	 */
	public function testDotDotAfterSymlinkInTargetIsRejected()
	{
		mkdir($this->outsidedir . 'deep/er', 0777, true);
		symlink($this->outsidedir . 'deep/er', $this->workdir . 'x');
		symlink('x/..', $this->workdir . 'a');

		$this->expectException(Exception::class);
		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: a');
		FileDir::makeCorrectDir($this->workdir . 'a/', $this->workdir);
	}

	/**
	 * characters stripped by makeSecurePath() must not hide a link from the check
	 */
	public function testBadCharacterCannotHideSymlink()
	{
		symlink($this->outsidedir, $this->workdir . 'step');

		$this->expectException(Exception::class);
		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: step');
		FileDir::makeCorrectDir($this->workdir . 'st:ep/', $this->workdir);
	}

	public function testDanglingSymlinkChainIsRejected()
	{
		symlink($this->workdir . 'step2', $this->workdir . 'step1');
		symlink($this->outsidedir . 'does-not-exist', $this->workdir . 'step2');

		$this->expectException(Exception::class);
		FileDir::makeCorrectDir($this->workdir . 'step1/', $this->workdir);
	}

	public function testSymlinkLoopIsRejected()
	{
		symlink($this->workdir . 'b', $this->workdir . 'a');
		symlink($this->workdir . 'a', $this->workdir . 'b');

		$this->expectException(Exception::class);
		FileDir::makeCorrectDir($this->workdir . 'a/', $this->workdir);
	}

	public function testMakeCorrectFileRejectsSymlinkChain()
	{
		touch($this->outsidedir . 'secret');
		symlink($this->workdir . 'f2', $this->workdir . 'f1');
		symlink($this->outsidedir . 'secret', $this->workdir . 'f2');

		$this->expectException(Exception::class);
		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: f1');
		FileDir::makeCorrectFile($this->workdir . 'f1', $this->workdir);
	}

	public function testSymlinkChainStayingWithinHomedirIsAccepted()
	{
		mkdir($this->workdir . 'real');
		symlink($this->workdir . 'real', $this->workdir . 'step2');
		symlink('step2', $this->workdir . 'step1');

		$this->assertEquals($this->workdir . 'step1/', FileDir::makeCorrectDir($this->workdir . 'step1/', $this->workdir));
	}

	/**
	 * the homedir itself may be a symlink (e.g. documentroot-prefix on a data-disk) and
	 * customer links may point to it using either of the two paths
	 */
	public function testSymlinkedHomedirKeepsWorking()
	{
		mkdir($this->outsidedir . 'real');
		symlink(rtrim($this->outsidedir, '/'), $this->workdir . 'home');
		$homedir = $this->workdir . 'home/';
		symlink($homedir . 'real', $this->outsidedir . 'viahome');
		symlink($this->outsidedir . 'real', $this->outsidedir . 'viareal');

		$this->assertEquals($homedir . 'viahome/', FileDir::makeCorrectDir($homedir . 'viahome/', $homedir));
		$this->assertEquals($homedir . 'viareal/', FileDir::makeCorrectDir($homedir . 'viareal/', $homedir));
	}

	/**
	 * spaces are returned escaped, a link has to be found using either of the two names
	 */
	public function testSymlinkWithSpaceInNameIsRejected()
	{
		symlink($this->outsidedir, $this->workdir . 'my dir');

		$this->expectException(Exception::class);
		$this->expectExceptionMessage('Found symlink pointing outside of customer home directory: my dir');
		FileDir::makeCorrectDir($this->workdir . 'my dir/', $this->workdir);
	}

	public function testSymlinkWithLiteralBackslashInNameIsRejected()
	{
		symlink($this->outsidedir, $this->workdir . 'my\\ dir');

		$this->expectException(Exception::class);
		FileDir::makeCorrectDir($this->workdir . 'my dir/', $this->workdir);
	}

	/**
	 * GHSA-w97r-9wqf-797r: whatever is written into a folder of the customer must not
	 * follow a symlink the customer placed there
	 */
	public function testPublishFileReplacesSymlinkInsteadOfFollowingIt()
	{
		$uid = function_exists('posix_geteuid') ? posix_geteuid() : 0;
		$source = $this->outsidedir . 'report.html';
		file_put_contents($source, 'REPORT');
		$target = $this->outsidedir . 'target.php';
		file_put_contents($target, 'KEEP');

		// link to an existing file
		symlink($target, $this->workdir . 'index.html');
		$this->assertTrue(FileDir::publishFile($source, $this->workdir . 'index.html', $uid, $uid));
		$this->assertFalse(is_link($this->workdir . 'index.html'));
		$this->assertEquals('REPORT', file_get_contents($this->workdir . 'index.html'));
		$this->assertEquals('KEEP', file_get_contents($target));

		// dangling link, nothing must get created at the place it points to
		unlink($this->workdir . 'index.html');
		symlink($this->outsidedir . 'new.php', $this->workdir . 'index.html');
		$this->assertTrue(FileDir::publishFile($source, $this->workdir . 'index.html', $uid, $uid));
		$this->assertFalse(is_link($this->workdir . 'index.html'));
		$this->assertFileDoesNotExist($this->outsidedir . 'new.php');

		// no leftovers of temporary files
		$this->assertEquals(['.', '..', 'index.html'], scandir($this->workdir));
	}

	/**
	 * as root, the file is written with the rights of the customer: a folder of the customer
	 * which was swapped for a link to a place the customer cannot write to stays untouched
	 */
	public function testPublishFileWritesWithRightsOfGivenUser()
	{
		if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
			$this->markTestSkipped('needs to run as root');
		}
		$source = $this->outsidedir . 'report.html';
		file_put_contents($source, 'REPORT');
		chmod($this->outsidedir, 0755);
		mkdir($this->workdir . 'stats');
		chown($this->workdir . 'stats', 54321);

		$this->assertTrue(FileDir::publishFile($source, $this->workdir . 'stats/index.html', 54321, 54321));
		$this->assertEquals(54321, fileowner($this->workdir . 'stats/index.html'));
		$this->assertEquals(0, posix_geteuid());
		$this->assertEquals(0, posix_getegid());

		// folder gets swapped for a link to a directory of root
		symlink($this->outsidedir, $this->workdir . 'goaccess');
		$this->assertFalse(FileDir::publishFile($source, $this->workdir . 'goaccess/index.html', 54321, 54321));
		$this->assertFileDoesNotExist($this->outsidedir . 'index.html');
		$this->assertEquals(0, posix_geteuid());
	}

	/**
	 * GHSA-c2w8-x85f-wqpc: files root has to write into a folder of the customer (.ftpquota,
	 * fcgid-starter) get their owner and mode without a chown/chmod by name afterwards
	 */
	public function testWriteFileAsReplacesSymlinkAndSetsOwnerAndMode()
	{
		if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
			$this->markTestSkipped('needs to run as root');
		}
		$target = $this->outsidedir . 'target';
		file_put_contents($target, 'KEEP');
		chmod($target, 0600);
		chown($this->workdir, 54321);

		symlink($target, $this->workdir . '.ftpquota');
		$this->assertTrue(FileDir::writeFileAs($this->workdir . '.ftpquota', '0 1024', 0644, 54321, 54321));
		clearstatcache(true);
		$this->assertFalse(is_link($this->workdir . '.ftpquota'));
		$this->assertEquals('0 1024', file_get_contents($this->workdir . '.ftpquota'));
		$this->assertEquals(54321, fileowner($this->workdir . '.ftpquota'));
		$this->assertEquals(0644, fileperms($this->workdir . '.ftpquota') & 0777);

		$this->assertTrue(FileDir::writeFileAs($this->workdir . 'starter', 'x', 0750, 54321, 54321));
		$this->assertEquals(0750, fileperms($this->workdir . 'starter') & 0777);

		// as root: owner root, mode on creation - and never anything executable
		$this->assertTrue(FileDir::writeFileAs($this->workdir . 'php.ini', 'x', 0644));
		$this->assertEquals(0, fileowner($this->workdir . 'php.ini'));
		$this->assertEquals(0644, fileperms($this->workdir . 'php.ini') & 0777);
		$this->assertFalse(FileDir::writeFileAs($this->workdir . 'rootstarter', 'x', 0750));

		$this->assertEquals('KEEP', file_get_contents($target));
		$this->assertEquals(0, fileowner($target));
		$this->assertEquals(0600, fileperms($target) & 0777);
		$this->assertEquals(['.', '..', '.ftpquota', 'php.ini', 'starter'], scandir($this->workdir));
		$this->assertEquals(0, posix_geteuid());
	}

	public function testPublishDirCopiesOnlyRegularFilesMatchingFilter()
	{
		$uid = function_exists('posix_geteuid') ? posix_geteuid() : 0;
		mkdir($this->outsidedir . 'state/2026-11', 0700, true);
		file_put_contents($this->outsidedir . 'state/index.html', 'A');
		file_put_contents($this->outsidedir . 'state/webalizer.hist', 'B');
		file_put_contents($this->outsidedir . 'state/2026-11/page.html', 'C');
		symlink('/etc/passwd', $this->outsidedir . 'state/link.html');
		chmod($this->workdir, 0777);
		// planted by the customer
		symlink($this->outsidedir . 'new.php', $this->workdir . 'index.html');

		FileDir::publishDir($this->outsidedir . 'state/', $this->workdir, $uid, $uid, 0, function ($filename) {
			return substr($filename, -5) == '.html';
		});

		$this->assertEquals('A', file_get_contents($this->workdir . 'index.html'));
		$this->assertEquals('C', file_get_contents($this->workdir . '2026-11/page.html'));
		$this->assertFileDoesNotExist($this->workdir . 'webalizer.hist');
		$this->assertFileDoesNotExist($this->workdir . 'link.html');
		$this->assertFileDoesNotExist($this->outsidedir . 'new.php');
	}

	/**
	 * the default index-file for a new directory below the customers home must not be
	 * written as root: the directory can be replaced by the customer at any time
	 */
	public function testStoreDefaultIndexAsUserDoesNotFollowSymlink()
	{
		if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
			$this->markTestSkipped('needs to run as root');
		}
		$target = $this->outsidedir . 'index.html';
		file_put_contents($target, 'KEEP');
		chown($this->workdir, 54321);

		// a link as index-file gets replaced
		symlink($target, $this->workdir . 'index.html');
		FileDir::storeDefaultIndex('no-such-customer', $this->workdir, null, true, 54321, 54321);
		clearstatcache(true);
		$this->assertFalse(is_link($this->workdir . 'index.html'));
		$this->assertEquals(54321, fileowner($this->workdir . 'index.html'));
		$this->assertFileEquals(\Froxlor\Froxlor::getInstallDir() . '/templates/misc/standardcustomer/index.html', $this->workdir . 'index.html');
		$this->assertEquals('KEEP', file_get_contents($target));
		$this->assertEquals(0, fileowner($target));

		// the directory itself swapped for a link to a folder of root: nothing is written there
		mkdir($this->workdir . 'home');
		chown($this->workdir . 'home', 54321);
		symlink(rtrim($this->outsidedir, '/'), $this->workdir . 'home/sub');
		FileDir::storeDefaultIndex('no-such-customer', $this->workdir . 'home/sub/', null, true, 54321, 54321);
		clearstatcache(true);
		$this->assertEquals('KEEP', file_get_contents($target));
		$this->assertEquals(0, fileowner($target));
		$this->assertEquals(0, posix_geteuid());
	}
}
