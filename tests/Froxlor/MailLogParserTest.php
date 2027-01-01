<?php

use Froxlor\MailLogParser;
use PHPUnit\Framework\TestCase;

/**
 * @covers \Froxlor\MailLogParser
 */
class MailLogParserTest extends TestCase
{
	private function createParser(int $startTime, array $domains = []): MailLogParser
	{
		$ref = new ReflectionClass(MailLogParser::class);
		/** @var MailLogParser $parser */
		$parser = $ref->newInstanceWithoutConstructor();

		$startProp = $ref->getProperty('startTime');
		if (PHP_VERSION_ID < 80100) {
			$startProp->setAccessible(true);
		}
		$startProp->setValue($parser, $startTime);

		$domainsProp = $ref->getProperty('myDomains');
		if (PHP_VERSION_ID < 80100) {
			$domainsProp->setAccessible(true);
		}
		$domainsProp->setValue($parser, $domains);

		return $parser;
	}

	private function invokePrivate(MailLogParser $parser, string $methodName, array $args)
	{
		$method = new ReflectionMethod(MailLogParser::class, $methodName);
		if (PHP_VERSION_ID < 80100) {
			$method->setAccessible(true);
		}
		return $method->invokeArgs($parser, $args);
	}

	public function testGetLogTimestampYearRollover()
	{
		$now = strtotime('2027-01-01 00:05:00');
		$parser = $this->createParser(strtotime('2026-12-31 00:00:00'));

		$decLine = 'Dec 31 23:55:00 mail postfix/qmgr[123]: ABC123: from=<a@example.test>, size=100, nrcpt=1';
		$this->assertSame(
			strtotime('2026-12-31 23:55:00'),
			$this->invokePrivate($parser, 'getLogTimestamp', [$decLine, $now])
		);

		$janLine = 'Jan  1 00:02:00 mail postfix/qmgr[123]: ABC124: from=<a@example.test>, size=100, nrcpt=1';
		$this->assertSame(
			strtotime('2027-01-01 00:02:00'),
			$this->invokePrivate($parser, 'getLogTimestamp', [$janLine, $now])
		);
	}

	public function testGetLogTimestampWithStaleStartTime()
	{
		$now = strtotime('2027-01-01 22:00:00');
		// last_traffic_run was more than 24h ago (e.g. missed cron runs)
		$parser = $this->createParser(strtotime('2026-11-19 00:00:00'));

		$janLine = 'Jan  1 21:00:00 mail dovecot[123]: imap(user@example.test)<1><abc>: Disconnected: Logged out in=100 out=200';
		$this->assertSame(
			strtotime('2027-01-01 21:00:00'),
			$this->invokePrivate($parser, 'getLogTimestamp', [$janLine, $now])
		);

		$midYearNow = strtotime('2026-06-15 00:05:00');
		$midYearParser = $this->createParser(strtotime('2026-06-01 00:00:00'));
		$junLine = 'Jun 14 12:00:00 mail dovecot[123]: imap(user@example.test)<1><abc>: Disconnected: Logged out in=100 out=200';
		$this->assertSame(
			strtotime('2026-06-14 12:00:00'),
			$this->invokePrivate($midYearParser, 'getLogTimestamp', [$junLine, $midYearNow])
		);
	}

	public function testGetLogTimestampIsoAndInvalidLines()
	{
		$now = strtotime('2027-01-01 00:05:00');
		$parser = $this->createParser(strtotime('2026-12-31 00:00:00'));

		$isoDec = '2026-12-31T23:55:00 mail postfix/qmgr[123]: ABC123: from=<a@example.test>, size=100, nrcpt=1';
		$this->assertSame(
			strtotime('2026-12-31T23:55:00'),
			$this->invokePrivate($parser, 'getLogTimestamp', [$isoDec, $now])
		);

		$isoFuture = '2027-06-01 12:00:00 mail postfix/qmgr[123]: ABC125: from=<a@example.test>, size=100, nrcpt=1';
		$this->assertSame(
			strtotime('2027-06-01 12:00:00'),
			$this->invokePrivate($parser, 'getLogTimestamp', [$isoFuture, $now])
		);

		$this->assertSame(
			0,
			$this->invokePrivate($parser, 'getLogTimestamp', ['no timestamp here', $now])
		);
	}

	public function testParseLogsWithStaleStartTime()
	{
		$logTs = time() - 300;
		$syslogDate = date('M', $logTs) . sprintf('%3d', (int)date('j', $logTs)) . ' ' . date('H:i:s', $logTs);
		$expectedDay = date('Y-m-d', $logTs);

		$tmpFile = tempnam(sys_get_temp_dir(), 'froxlor_maillog_');
		$this->assertNotFalse($tmpFile);

		try {
			$lines = [
				"{$syslogDate} mail postfix/qmgr[100]: 0F1CA20184: from=<sender@external.test>, size=2048, nrcpt=1 (queue active)",
				"{$syslogDate} mail postfix/pipe[101]: 0F1CA20184: to=<user@example.test>, relay=dovecot, status=sent",
				"{$syslogDate} mail dovecot[200]: imap(user@example.test)<201><abc+1/2=>: Disconnected: Logged out in=100 out=900",
			];
			file_put_contents($tmpFile, implode("\n", $lines) . "\n");

			// startTime 5 days ago must still parse today's entries
			$parser = $this->createParser(time() - 5 * 86400, ['example.test']);
			$this->assertTrue($this->invokePrivate($parser, 'parsePostfixLog', [$tmpFile]));
			$this->assertTrue($this->invokePrivate($parser, 'parseDovecotLog', [$tmpFile]));

			$this->assertSame(
				[$expectedDay => 2048 + 100 + 900],
				$parser->getDomainTraffic('example.test')
			);
		} finally {
			@unlink($tmpFile);
		}
	}
}
