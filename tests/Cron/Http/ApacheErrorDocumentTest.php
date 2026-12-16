<?php

use Froxlor\Api\Commands\Customers;
use Froxlor\Cron\Http\Apache;
use Froxlor\Database\Database;
use PHPUnit\Framework\TestCase;

/**
 * GHSA-36qp-7whx-c3qh: apache evaluates expressions in ErrorDocument strings, values which
 * were stored before the validation got stricter must not be written to the configuration
 *
 * @covers \Froxlor\Cron\Http\Apache
 */
class ApacheErrorDocumentTest extends TestCase
{
	public function testStoredExpressionsAreNotWrittenToTheConfiguration()
	{
		global $admin_userdata;

		$customer = json_decode(Customers::getLocal($admin_userdata, ['loginname' => 'test1'])->get(), true)['data'];
		// use an existing home, /var/customers/ can only be created by root
		$homedir = sys_get_temp_dir() . '/frx_errdoctest_' . uniqid() . '/';
		$path = $homedir . 'errdoctest/';
		mkdir($path, 0755, true);
		$upd_stmt = Database::prepare("UPDATE `" . TABLE_PANEL_CUSTOMERS . "` SET `documentroot` = :docroot WHERE `customerid` = :cid");
		Database::pexecute($upd_stmt, ['docroot' => $homedir, 'cid' => $customer['customerid']]);
		$stmt = Database::prepare("
			INSERT INTO `" . TABLE_PANEL_HTACCESS . "` SET `customerid` = :cid, `path` = :path,
			`error404path` = :e404, `error403path` = :e403, `error500path` = :e500
		");
		Database::pexecute($stmt, [
			'cid' => $customer['customerid'],
			'path' => $path,
			'e404' => '"%{file:/var/customers/webs/other/wp-config.php}"',
			'e403' => '"100% forbidden"',
			'e500' => '/weird\ 500.html'
		]);
		$id = Database::lastInsertId();

		try {
			$apache = $this->getMockBuilder(Apache::class)->disableOriginalConstructor()->onlyMethods([])->getMock();
			$apache->createFileDirOptions();
			$property = new ReflectionProperty(Apache::class, 'diroptions_data');
			if (PHP_VERSION_ID < 80100) {
				$property->setAccessible(true);
			}
			$config = implode("\n", $property->getValue($apache));
		} finally {
			Database::query("DELETE FROM `" . TABLE_PANEL_HTACCESS . "` WHERE `id` = '" . (int)$id . "'");
			Database::pexecute($upd_stmt, ['docroot' => $customer['documentroot'], 'cid' => $customer['customerid']]);
			exec('rm -rf ' . escapeshellarg($homedir));
		}

		$this->assertStringContainsString('<Directory "' . $path . '">', $config);
		$this->assertStringNotContainsString('%{', $config);
		$this->assertStringNotContainsString('ErrorDocument 404 "%', $config);
		$this->assertStringContainsString('ErrorDocument 403 "100% forbidden"' . "\n", $config);
		$this->assertMatchesRegularExpression('#ErrorDocument 500 "/weird\\\\+ 500\.html"#', $config);
	}

	/**
	 * @dataProvider values
	 */
	public function testGetErrorDocumentValue(string $value, ?string $expected)
	{
		$method = new ReflectionMethod(Apache::class, 'getErrorDocumentValue');
		if (PHP_VERSION_ID < 80100) {
			$method->setAccessible(true);
		}
		$this->assertSame($expected, $method->invoke(null, $value));
	}

	public function values(): array
	{
		return [
			['/404.html', '"/404.html"'],
			['https://www.froxlor.org/404.html', 'https://www.froxlor.org/404.html'],
			['"not found"', '"not found"'],
			['"%{file:/etc/passwd}"', null],
			['"%%{file:/etc/passwd}"', null],
			['"unterminated', null],
			['"a" "b"', null],
			['/%{file:/etc/passwd}', null],
			['/${PATH}', null]
		];
	}
}
