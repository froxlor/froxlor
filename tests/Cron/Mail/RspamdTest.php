<?php

use Froxlor\Cron\Mail\Rspamd;
use Froxlor\FroxlorLogger;
use PHPUnit\Framework\TestCase;

/**
 * GHSA-6vg8-hpgg-hg7r: e-mail addresses are written into the server-wide settings of
 * rspamd, an address must not be able to end its string and add own configuration
 *
 * @covers \Froxlor\Cron\Mail\Rspamd
 */
class RspamdTest extends TestCase
{

	private static function generate(array $email): string
	{
		$email = array_merge([
			'spam_tag_level' => 7,
			'rewrite_subject' => 1,
			'spam_kill_level' => 14,
			'bypass_spam' => 0,
			'policy_greylist' => 1,
			'iscatchall' => 0
		], $email);

		$rspamd = new Rspamd(FroxlorLogger::getInstanceOf());
		$method = new ReflectionMethod(Rspamd::class, 'generateEmailAddrConfig');
		$method->setAccessible(true);
		$method->invoke($rspamd, $email);
		$property = new ReflectionProperty(Rspamd::class, 'frx_settings_file');
		$property->setAccessible(true);
		return $property->getValue($rspamd);
	}

	public function testUclString()
	{
		$this->assertSame('"info@froxlor.org"', Rspamd::uclString('info@froxlor.org'));
		$this->assertSame('"a\\";b=\\\\\\"c"', Rspamd::uclString('a";b=\\"c'));
		$this->assertSame('"ab;c"', Rspamd::uclString("a\nb;\r\tc\0"));
	}

	public function testRegularAddress()
	{
		$config = self::generate(['email' => "o'neil+tag@froxlor.org"]);
		$this->assertStringContainsString("\trcpt = \"o'neil+tag@froxlor.org\";\n", $config);
		$this->assertStringContainsString("\tfrom = \"o'neil+tag@froxlor.org\";\n", $config);
	}

	public function testCatchallAddress()
	{
		$config = self::generate(['email' => '@froxlor.org', 'iscatchall' => 1]);
		$this->assertStringContainsString("\trcpt = \"@froxlor.org\";\n", $config);
	}

	public function testAddressCannotAddConfiguration()
	{
		// such an address cannot be created anymore, but might exist already
		$address = 'a72.";rcpt=\'@victim.test\';#"@attacker.test';
		$config = self::generate(['email' => $address]);

		$this->assertStringContainsString("\trcpt = \"a72.\\\";rcpt='@victim.test';#\\\"@attacker.test\";\n", $config);
		// every double quote of the address is escaped (the comment-line does not matter)
		$rules = preg_replace('/^#.*$/m', '', $config);
		$this->assertSame(0, preg_match('/(?<!\\\\)";rcpt=/', $rules));
		// nothing but the two rules with one condition each
		$this->assertSame(2, preg_match_all('/^\t(rcpt|from) = "/m', $config));
		$this->assertSame(2, preg_match_all('/^frx_[0-9a-f]{32}_(rcpt|from) \{$/m', $config));
	}

	public function testAddressCannotAddLines()
	{
		$config = self::generate(['email' => "a\n}\nevil { rcpt = \"/.*/\"; }\n@attacker.test"]);
		$this->assertSame(0, preg_match('/^evil/m', $config));
		$this->assertSame(2, preg_match_all('/^frx_[0-9a-f]{32}_(rcpt|from) \{$/m', $config));
	}
}
