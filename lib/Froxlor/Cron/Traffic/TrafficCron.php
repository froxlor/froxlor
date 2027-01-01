<?php

/**
 * This file is part of the froxlor project.
 * Copyright (c) 2010 the froxlor Team (see authors).
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, you can also view it online at
 * https://files.froxlor.org/misc/COPYING.txt
 *
 * @copyright  the authors
 * @author     froxlor team <team@froxlor.org>
 * @license    https://files.froxlor.org/misc/COPYING.txt GPLv2
 */

namespace Froxlor\Cron\Traffic;

/**
 * @author        Florian Lippert <flo@syscp.org> (2003-2009)
 * @author        Froxlor team <team@froxlor.org> (2010-)
 */

use Exception;
use Froxlor\Cron\Forkable;
use Froxlor\Cron\FroxlorCron;
use Froxlor\Database\Database;
use Froxlor\FileDir;
use Froxlor\Froxlor;
use Froxlor\FroxlorLogger;
use Froxlor\Http\Statistics;
use Froxlor\MailLogParser;
use Froxlor\Settings;
use PDO;

class TrafficCron extends FroxlorCron
{
	use Forkable;

	public static function run()
	{
		self::runFork([self::class, 'handle'], [true]);
	}

	public static function handle()
	{
		/**
		 * TRAFFIC AND DISKUSAGE MEASURE
		 */
		FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'Traffic run started...');
		$admin_traffic = [];
		$domainlist = [];
		$speciallogfile_domainlist = [];
		$result_domainlist_stmt = Database::query("
			SELECT `id`, `domain`, `customerid`, `parentdomainid`, `speciallogfile`
			FROM `" . TABLE_PANEL_DOMAINS . "` WHERE `aliasdomain` IS NULL AND `email_only` <> '1';
		");

		while ($row_domainlist = $result_domainlist_stmt->fetch(PDO::FETCH_ASSOC)) {
			if (!isset($domainlist[$row_domainlist['customerid']])) {
				$domainlist[$row_domainlist['customerid']] = [];
			}

			$domainlist[$row_domainlist['customerid']][$row_domainlist['id']] = $row_domainlist['domain'];

			if ($row_domainlist['parentdomainid'] == '0' && $row_domainlist['speciallogfile'] == '1') {
				if (!isset($speciallogfile_domainlist[$row_domainlist['customerid']])) {
					$speciallogfile_domainlist[$row_domainlist['customerid']] = [];
				}
				$speciallogfile_domainlist[$row_domainlist['customerid']][$row_domainlist['id']] = $row_domainlist['domain'];
			}
		}

		$mysqlusage_all = [];
		$databases_stmt = Database::query("SELECT * FROM " . TABLE_PANEL_DATABASES . " ORDER BY `dbserver`");
		$last_dbserver = 0;

		$databases_list = [];
		Database::needRoot(true);
		$databases_list_result_stmt = Database::query("SHOW DATABASES");
		while ($databases_list_row = $databases_list_result_stmt->fetch(PDO::FETCH_ASSOC)) {
			$databases_list[] = strtolower($databases_list_row['Database']);
		}

		while ($row_database = $databases_stmt->fetch(PDO::FETCH_ASSOC)) {
			if ($last_dbserver != $row_database['dbserver']) {
				Database::needRoot(true, $row_database['dbserver'], true);
				$last_dbserver = $row_database['dbserver'];

				$databases_list = [];
				$databases_list_result_stmt = Database::query("SHOW DATABASES");
				while ($databases_list_row = $databases_list_result_stmt->fetch(PDO::FETCH_ASSOC)) {
					$databases_list[] = strtolower($databases_list_row['Database']);
				}
			}

			if (in_array(strtolower($row_database['databasename']), $databases_list)) {
				// sum up data_length and index_length
				$mysql_usage_result_stmt = Database::prepare("
					SELECT SUM(data_length + index_length) AS customerusage
					FROM information_schema.TABLES
					WHERE table_schema = :database
					GROUP BY table_schema;
				");
				// get the result
				$mysql_usage_row = Database::pexecute_first($mysql_usage_result_stmt, [
					'database' => $row_database['databasename']
				]);
				// initialize counter for customer
				if (!isset($mysqlusage_all[$row_database['customerid']])) {
					$mysqlusage_all[$row_database['customerid']] = 0;
				}
				// sum up result
				if ($mysql_usage_row) {
					$mysqlusage_all[$row_database['customerid']] += floatval($mysql_usage_row['customerusage']);
				} else {
					FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_NOTICE, "Cannot get usage for database " . $row_database['databasename'] . ".");
				}
			} else {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, "Seems like the database " . $row_database['databasename'] . " had been removed manually.");
			}
		}

		Database::needRoot(false);

		// We are using the file-system quota, this will speed up the diskusage - collection
		if (Settings::Get('system.diskquota_enabled')) {
			$usedquota = FileDir::getFilesystemQuota();
		}

		/**
		 * MAIL-Traffic
		 */
		if (Settings::Get("system.mailtraffic_enabled")) {
			$mailTrafficCalc = new MailLogParser(Settings::Get("system.last_traffic_run"));
		}

		$result_stmt = Database::query("SELECT * FROM `" . TABLE_PANEL_CUSTOMERS . "` ORDER BY `customerid` ASC");

		$currentDate = date("Y-m-d");

		$current_stamp = time();
		$current_year = date('Y', $current_stamp);
		$current_month = date('m', $current_stamp);
		// @todo locale?
		$current_month_short = date('M', $current_stamp);
		$current_day = date('d', $current_stamp);

		while ($row = $result_stmt->fetch(PDO::FETCH_ASSOC)) {
			/**
			 * HTTP-Traffic
			 */
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'http traffic for ' . $row['loginname'] . ' started...');
			$httptraffic = 0;

			if (isset($domainlist[$row['customerid']]) && is_array($domainlist[$row['customerid']]) && count($domainlist[$row['customerid']]) != 0) {
				// Examining which caption to use for default webalizer stats...
				if ($row['standardsubdomain'] != '0' && isset($domainlist[$row['customerid']][$row['standardsubdomain']])) {
					// ... of course we'd prefer to use the standardsubdomain ...
					$caption = $domainlist[$row['customerid']][$row['standardsubdomain']];
				} else {
					// ... but if there is no standardsubdomain, we have to use the loginname ...
					$caption = $row['loginname'];

					// ... which results in non-usable links to files in the stats, so let's have a look if we find a domain which is not speciallogfiledomain
					foreach ($domainlist[$row['customerid']] as $domainid => $domain) {
						if (!isset($speciallogfile_domainlist[$row['customerid']]) || !isset($speciallogfile_domainlist[$row['customerid']][$domainid])) {
							$caption = $domain;
							break;
						}
					}
				}

				$httptraffic = 0;
				reset($domainlist[$row['customerid']]);

				$statsTool = Settings::Get('system.traffictool');

				if (isset($speciallogfile_domainlist[$row['customerid']]) && is_array($speciallogfile_domainlist[$row['customerid']]) && count($speciallogfile_domainlist[$row['customerid']]) != 0) {
					reset($speciallogfile_domainlist[$row['customerid']]);
					if ($statsTool != 'awstats') {
						foreach ($speciallogfile_domainlist[$row['customerid']] as $domainid => $domain) {
							if ($statsTool == 'goaccess') {
								$httptraffic += floatval(self::callGoaccessGetTraffic($row['customerid'], $row['loginname'] . '-' . $domain, $row['documentroot'] . '/goaccess/' . $domain . '/', $domain, ['month' => $current_month_short, 'year' => $current_year], $current_stamp, $row['documentroot'], (int)$row['guid']));
							} else {
								$httptraffic += floatval(self::callWebalizerGetTraffic($row['loginname'] . '-' . $domain, $row['documentroot'] . '/webalizer/' . $domain . '/', $domain, $domainlist[$row['customerid']], $row['documentroot'], (int)$row['guid']));
							}
							// kind of a keep-alive-call as this unsets the link which leads to a new connection to the database
							Database::needRoot();
						}
					}
				}

				reset($domainlist[$row['customerid']]);

				// callAwstatsGetTraffic is called ONLY HERE and
				// *not* also in the special-logfiles-loop, because the function
				// will iterate through all customer-domains and the awstats-configs
				// know the logfile-name, #246
				if ($statsTool == 'awstats') {
					$httptraffic += floatval(self::callAwstatsGetTraffic($row['customerid'], $row['documentroot'] . '/awstats/', $domainlist[$row['customerid']], $current_stamp, $row['documentroot'], (int)$row['guid']));
				} elseif ($statsTool == 'goaccess') {
					$httptraffic += floatval(self::callGoaccessGetTraffic($row['customerid'], $row['loginname'], $row['documentroot'] . '/goaccess/', $caption, ['month' => $current_month_short, 'year' => $current_year], $current_stamp, $row['documentroot'], (int)$row['guid']));
				} else {
					$httptraffic += floatval(self::callWebalizerGetTraffic($row['loginname'], $row['documentroot'] . '/webalizer/', $caption, $domainlist[$row['customerid']], $row['documentroot'], (int)$row['guid']));
				}
				// kind of a keep-alive-call as this unsets the link which leads to a new connection to the database
				Database::needRoot();

				// make the stuff readable for the customer, #258
				Statistics::makeChownWithNewStats($row);
			}

			/**
			 * FTP-Traffic
			 */
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'ftp traffic for ' . $row['loginname'] . ' started...');
			$ftptraffic_stmt = Database::prepare("
				SELECT SUM(`up_bytes`) AS `up_bytes_sum`, SUM(`down_bytes`) AS `down_bytes_sum`
				FROM `" . TABLE_FTP_USERS . "` WHERE `customerid` = :customerid
			");
			$ftptraffic = Database::pexecute_first($ftptraffic_stmt, [
				'customerid' => $row['customerid']
			]);

			if (!is_array($ftptraffic)) {
				$ftptraffic = [
					'up_bytes_sum' => 0,
					'down_bytes_sum' => 0
				];
			}

			$upd_stmt = Database::prepare("
				UPDATE `" . TABLE_FTP_USERS . "` SET `up_bytes` = '0', `down_bytes` = '0' WHERE `customerid` = :customerid
			");
			Database::pexecute($upd_stmt, [
				'customerid' => $row['customerid']
			]);

			/**
			 * Mail-Traffic
			 */
			$mailtraffic = 0;
			if (Settings::Get("system.mailtraffic_enabled")) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'mail traffic usage for ' . $row['loginname'] . " started...");

				$domains_stmt = Database::prepare("SELECT domain FROM `" . TABLE_PANEL_DOMAINS . "` WHERE `customerid` = :cid");
				Database::pexecute($domains_stmt, [
					"cid" => $row['customerid']
				]);
				while ($domainRow = $domains_stmt->fetch(PDO::FETCH_ASSOC)) {
					$domainMailTraffic = $mailTrafficCalc->getDomainTraffic($domainRow["domain"]);
					if (!is_array($domainMailTraffic)) {
						continue;
					}

					foreach ($domainMailTraffic as $dateTraffic => $dayTraffic) {
						$dayTraffic = floatval($dayTraffic / 1024);

						[$year, $month, $day] = explode("-", $dateTraffic);
						if ($dateTraffic == $currentDate) {
							$mailtraffic += $dayTraffic;
						} else {
							// Check if an entry for the given day exists
							$stmt = Database::prepare("SELECT * FROM `" . TABLE_PANEL_TRAFFIC . "`
								WHERE `customerid` = :cid
								AND `year` = :year
								AND `month` = :month
								AND `day` = :day
							");
							$params = [
								"cid" => $row['customerid'],
								"year" => $year,
								"month" => $month,
								"day" => $day
							];
							Database::pexecute($stmt, $params);
							if ($stmt->rowCount() > 0) {
								$updRow = $stmt->fetch(PDO::FETCH_ASSOC);
								$upd_stmt = Database::prepare("UPDATE `" . TABLE_PANEL_TRAFFIC . "` SET
									`mail` = :mail
									WHERE `id` = :id
								");
								Database::pexecute($upd_stmt, [
									"mail" => $updRow['mail'] + $dayTraffic,
									"id" => $updRow['id']
								]);

								$adm_stmt = Database::prepare("SELECT `id`, `mail` FROM `" . TABLE_PANEL_TRAFFIC_ADMINS . "`
									WHERE `adminid` = :adminid
									AND `year` = :year
									AND `month` = :month
									AND `day` = :day
									LIMIT 1
								");
								Database::pexecute($adm_stmt, [
									"adminid" => $row['adminid'],
									"year" => $year,
									"month" => $month,
									"day" => $day
								]);
								if ($adm_stmt->rowCount() > 0) {
									$admRow = $adm_stmt->fetch(PDO::FETCH_ASSOC);
									$adm_upd_stmt = Database::prepare("UPDATE `" . TABLE_PANEL_TRAFFIC_ADMINS . "` SET
										`mail` = :mail
										WHERE `id` = :id
									");
									Database::pexecute($adm_upd_stmt, [
										"mail" => $admRow['mail'] + $dayTraffic,
										"id" => $admRow['id']
									]);
								}
							}
						}
					}
				}
			}

			/**
			 * Total Traffic
			 */
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'total traffic for ' . $row['loginname'] . ' started');
			$current_traffic = [];
			$current_traffic['http'] = floatval($httptraffic);
			$current_traffic['ftp_up'] = floatval(($ftptraffic['up_bytes_sum'] / 1024));
			$current_traffic['ftp_down'] = floatval(($ftptraffic['down_bytes_sum'] / 1024));
			$current_traffic['mail'] = floatval($mailtraffic);
			$current_traffic['all'] = $current_traffic['http'] + $current_traffic['ftp_up'] + $current_traffic['ftp_down'] + $current_traffic['mail'];

			$ins_data = [
				'customerid' => $row['customerid'],
				'year' => $current_year,
				'month' => $current_month,
				'day' => $current_day,
				'stamp' => $current_stamp,
				'http' => $current_traffic['http'],
				'ftp_up' => $current_traffic['ftp_up'],
				'ftp_down' => $current_traffic['ftp_down'],
				'mail' => $current_traffic['mail']
			];
			$ins_stmt = Database::prepare("
				INSERT INTO `" . TABLE_PANEL_TRAFFIC . "` SET
				`customerid` = :customerid,
				`year` = :year,
				`month` = :month,
				`day` = :day,
				`stamp` = :stamp,
				`http` = :http,
				`ftp_up` = :ftp_up,
				`ftp_down` = :ftp_down,
				`mail` = :mail
			");
			Database::pexecute($ins_stmt, $ins_data);

			$sum_month_traffic_stmt = Database::prepare("
				SELECT SUM(`http`) AS `http`, SUM(`ftp_up`) AS `ftp_up`, SUM(`ftp_down`) AS `ftp_down`, SUM(`mail`) AS `mail`
				FROM `" . TABLE_PANEL_TRAFFIC . "` WHERE `year` = :year AND `month` = :month AND `customerid` = :customerid
			");
			$sum_month_traffic = Database::pexecute_first($sum_month_traffic_stmt, [
				'year' => $current_year,
				'month' => $current_month,
				'customerid' => $row['customerid']
			]);
			$sum_month_traffic['all'] = $sum_month_traffic['http'] + $sum_month_traffic['ftp_up'] + $sum_month_traffic['ftp_down'] + $sum_month_traffic['mail'];

			if (!isset($admin_traffic[$row['adminid']]) || !is_array($admin_traffic[$row['adminid']])) {
				$admin_traffic[$row['adminid']]['http'] = 0;
				$admin_traffic[$row['adminid']]['ftp_up'] = 0;
				$admin_traffic[$row['adminid']]['ftp_down'] = 0;
				$admin_traffic[$row['adminid']]['mail'] = 0;
				$admin_traffic[$row['adminid']]['all'] = 0;
				$admin_traffic[$row['adminid']]['sum_month'] = 0;
			}

			$admin_traffic[$row['adminid']]['http'] += $current_traffic['http'];
			$admin_traffic[$row['adminid']]['ftp_up'] += $current_traffic['ftp_up'];
			$admin_traffic[$row['adminid']]['ftp_down'] += $current_traffic['ftp_down'];
			$admin_traffic[$row['adminid']]['mail'] += $current_traffic['mail'];
			$admin_traffic[$row['adminid']]['all'] += $current_traffic['all'];
			$admin_traffic[$row['adminid']]['sum_month'] += $sum_month_traffic['all'];

			/**
			 * WebSpace-Usage
			 */
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'calculating webspace usage for ' . $row['loginname']);
			$webspaceusage = 0;

			// Using repquota, it's faster using this tool than using du traversing the complete directory
			if (Settings::Get('system.diskquota_enabled') && isset($usedquota[$row['guid']]['block']['used']) && $usedquota[$row['guid']]['block']['used'] >= 1) {
				// We may use the array we created earlier, the used diskspace is stored in [<guid>][block][used]
				$webspaceusage = floatval($usedquota[$row['guid']]['block']['used']);
			} else {
				// Use the old fashioned way with "du"
				if (file_exists($row['documentroot']) && is_dir($row['documentroot'])) {
					$back = FileDir::safe_exec('du -sk ' . escapeshellarg($row['documentroot']));
					foreach ($back as $backrow) {
						$webspaceusage = explode(' ', $backrow);
					}

					$webspaceusage = floatval($webspaceusage['0']);
					unset($back);
				} else {
					FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, 'documentroot ' . $row['documentroot'] . ' does not exist');
				}
			}

			/**
			 * MailSpace-Usage
			 */
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'calculating mailspace usage for ' . $row['loginname']);
			$emailusage = 0;

			$maildir = FileDir::makeCorrectDir(Settings::Get('system.vmail_homedir') . $row['loginname']);
			if (file_exists($maildir) && is_dir($maildir)) {
				$back = FileDir::safe_exec('du -sk ' . escapeshellarg($maildir));
				foreach ($back as $backrow) {
					$emailusage = explode(' ', $backrow);
				}

				$emailusage = floatval($emailusage['0']);
				unset($back);
			} else {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, 'maildir ' . $maildir . ' does not exist');
			}

			/**
			 * MySQLSpace-Usage
			 */
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, 'calculating mysqlspace usage for ' . $row['loginname']);
			$mysqlusage = 0;

			if (isset($mysqlusage_all[$row['customerid']])) {
				$mysqlusage = floatval($mysqlusage_all[$row['customerid']] / 1024);
			}

			$current_diskspace = [];
			$current_diskspace['webspace'] = floatval($webspaceusage);
			$current_diskspace['mail'] = floatval($emailusage);
			$current_diskspace['mysql'] = floatval($mysqlusage);
			$current_diskspace['all'] = $current_diskspace['webspace'] + $current_diskspace['mail'] + $current_diskspace['mysql'];

			$ins_data = [
				'customerid' => $row['customerid'],
				'year' => $current_year,
				'month' => $current_month,
				'day' => $current_day,
				'stamp' => $current_stamp,
				'webspace' => $current_diskspace['webspace'],
				'mail' => $current_diskspace['mail'],
				'mysql' => $current_diskspace['mysql']
			];
			$ins_stmt = Database::prepare("
				INSERT INTO `" . TABLE_PANEL_DISKSPACE . "` SET
				`customerid` = :customerid,
				`year` = :year,
				`month` = :month,
				`day` = :day,
				`stamp` = :stamp,
				`webspace` = :webspace,
				`mail` = :mail,
				`mysql` = :mysql
			");
			Database::pexecute($ins_stmt, $ins_data);

			if (!isset($admin_diskspace[$row['adminid']]) || !is_array($admin_diskspace[$row['adminid']])) {
				$admin_diskspace[$row['adminid']] = [];
				$admin_diskspace[$row['adminid']]['webspace'] = 0;
				$admin_diskspace[$row['adminid']]['mail'] = 0;
				$admin_diskspace[$row['adminid']]['mysql'] = 0;
				$admin_diskspace[$row['adminid']]['all'] = 0;
			}

			$admin_diskspace[$row['adminid']]['webspace'] += $current_diskspace['webspace'];
			$admin_diskspace[$row['adminid']]['mail'] += $current_diskspace['mail'];
			$admin_diskspace[$row['adminid']]['mysql'] += $current_diskspace['mysql'];
			$admin_diskspace[$row['adminid']]['all'] += $current_diskspace['all'];

			/**
			 * Total Usage
			 */
			$diskusage = floatval($webspaceusage + $emailusage + $mysqlusage);

			$upd_data = [
				'diskspace' => $current_diskspace['all'],
				'traffic' => $sum_month_traffic['all'],
				'customerid' => $row['customerid']
			];
			$upd_stmt = Database::prepare("
				UPDATE `" . TABLE_PANEL_CUSTOMERS . "` SET
				`diskspace_used` = :diskspace,
				`traffic_used` = :traffic
				WHERE `customerid` = :customerid
			");
			Database::pexecute($upd_stmt, $upd_data);

			/**
			 * Proftpd Quota
			 */
			$upd_data = [
				'biu' => ($current_diskspace['all'] * 1024),
				'loginname' => $row['loginname'],
				'loginnamelike' => $row['loginname'] . Settings::Get('customer.ftpprefix') . "%"
			];
			$upd_stmt = Database::prepare("
				UPDATE `" . TABLE_FTP_QUOTATALLIES . "` SET
				`bytes_in_used` = :biu WHERE `name` = :loginname OR `name` LIKE :loginnamelike
			");
			Database::pexecute($upd_stmt, $upd_data);

			/**
			 * Pureftpd Quota
			 */
			if (Settings::Get('system.ftpserver') == "pureftpd") {
				$result_quota_stmt = Database::prepare("
					SELECT homedir FROM `" . TABLE_FTP_USERS . "` WHERE customerid = :customerid
				");
				Database::pexecute($result_quota_stmt, [
					'customerid' => $row['customerid']
				]);

				while ($row_quota = $result_quota_stmt->fetch(PDO::FETCH_ASSOC)) {
					// re-validate: the ftp-users homedir was contained when it was set, but a
					// customer-controlled path component could have been swapped for a symlink
					// since then - fopen()+chown() below would otherwise follow it
					try {
						$quotafile = FileDir::makeCorrectFile($row_quota['homedir'] . '.ftpquota', $row['documentroot']);
					} catch (Exception $e) {
						FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::pureftpd-quota: homedir "' . $row_quota['homedir'] . '" is unsafe, skipping: ' . $e->getMessage());
						continue;
					}
					// the check above cannot prevent a link from being put there right after it, so
					// the file is written with the rights of the customer and moved into place
					$stringdata = "0 " . $current_diskspace['all'] * 1024 . "";
					if (!FileDir::writeFileAs($quotafile, $stringdata, 0644, (int)$row['guid'], (int)$row['guid'])) {
						FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, 'traffic::pureftpd-quota: unable to write "' . $quotafile . '"');
					}
				}
			}
		}

		/**
		 * Admin Usage
		 */
		$result_stmt = Database::query("SELECT `adminid` FROM `" . TABLE_PANEL_ADMINS . "` ORDER BY `adminid` ASC");

		while ($row = $result_stmt->fetch(PDO::FETCH_ASSOC)) {
			if (isset($admin_traffic[$row['adminid']])) {
				$ins_data = [
					'adminid' => $row['adminid'],
					'year' => $current_year,
					'month' => $current_month,
					'day' => $current_day,
					'stamp' => $current_stamp,
					'http' => $admin_traffic[$row['adminid']]['http'],
					'ftp_up' => $admin_traffic[$row['adminid']]['ftp_up'],
					'ftp_down' => $admin_traffic[$row['adminid']]['ftp_down'],
					'mail' => $admin_traffic[$row['adminid']]['mail']
				];
				$ins_stmt = Database::prepare("
					INSERT INTO `" . TABLE_PANEL_TRAFFIC_ADMINS . "` SET
					`adminid` = :adminid,
					`year` = :year,
					`month` = :month,
					`day` = :day,
					`stamp` = :stamp,
					`http` = :http,
					`ftp_up` = :ftp_up,
					`ftp_down` = :ftp_down,
					`mail` = :mail
				");
				Database::pexecute($ins_stmt, $ins_data);

				$upd_data = [
					'traffic' => $admin_traffic[$row['adminid']]['sum_month'],
					'adminid' => $row['adminid']
				];
				$upd_stmt = Database::prepare("
					UPDATE `" . TABLE_PANEL_ADMINS . "` SET
					`traffic_used` = :traffic
					WHERE `adminid` = :adminid
				");
				Database::pexecute($upd_stmt, $upd_data);
			}

			if (isset($admin_diskspace[$row['adminid']])) {
				$upd_data = [
					'diskspace' => $admin_diskspace[$row['adminid']]['all'],
					'adminid' => $row['adminid']
				];
				$upd_stmt = Database::prepare("
					UPDATE `" . TABLE_PANEL_ADMINS . "` SET
					`diskspace_used` = :diskspace
					WHERE `adminid` = :adminid
				");
				Database::pexecute($upd_stmt, $upd_data);
			}
		}

		Database::query("UPDATE `" . TABLE_PANEL_SETTINGS . "` SET `value` = UNIX_TIMESTAMP() WHERE `settinggroup` = 'system' AND `varname` = 'last_traffic_run'");
	}

	/**
	 * Run goaccess to create statistics and return used traffic since last run
	 *
	 * @param int $customerid
	 * @param string $logfile Name of logfile
	 * @param string $outputdir Place where stats should be build
	 * @param string $caption Caption for webalizer output
	 * @param array $monthyear_arr
	 * @param int $current_stamp
	 * @param string $fixed_homedir customer homedir, to re-validate $outputdir is still contained in it
	 * @param int $guid uid/gid of the customer, the report is written with its rights
	 *
	 * @return int Used traffic
	 */
	private static function callGoaccessGetTraffic($customerid, $logfile, $outputdir, $caption, array $monthyear_arr = [], int $current_stamp = 0, string $fixed_homedir = '', int $guid = 0)
	{
		$returnval = 0;

		$statsname = $logfile;
		$logfile = FileDir::makeCorrectFile(Settings::Get('system.logfiles_directory') . $logfile . '-access.log');
		if (file_exists($logfile)) {
			// re-validate: the customer-controlled 'goaccess' folder inside the documentroot
			// could have been swapped for a symlink since it was last checked - mkdir/goaccess
			// below would otherwise follow it and write as root outside the customer's homedir
			try {
				$outputdir = FileDir::makeCorrectDir($outputdir, $fixed_homedir);
			} catch (Exception $e) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::goaccess: outputdir "' . $outputdir . '" is unsafe, skipping: ' . $e->getMessage());
				return $returnval;
			}
			if (!file_exists($outputdir)) {
				// with the rights of the customer, never as root
				FileDir::runAsUser($guid, $guid, function () use ($outputdir) {
					@mkdir($outputdir, 0755, true);
				});
			}

			// goaccess runs as root and follows symlinks for everything it writes, so it must
			// only ever work in a directory the customer has no access to. The report gets
			// copied to the customer's folder afterwards with the rights of the customer.
			try {
				$statedir = self::getStatsStateDir('goaccess', $statsname);
			} catch (Exception $e) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::goaccess: ' . $e->getMessage());
				return $returnval;
			}
			// take over the database of previous versions which was kept in the customer's folder
			self::migrateStatsState($statedir, $outputdir, '/\.(db|tcb)$/', $guid);

			@unlink($statedir . '.tmp.json');

			// goaccess <1.4
			$keep_params = '--keep-db-files --load-from-disk';
			$res = FileDir::safe_exec('goaccess --version');
			$ver_str = array_shift($res);
			$cGoVer = substr($ver_str, strrpos($ver_str, " ") + 1, -1);
			if (version_compare($cGoVer, '1.4', '>=')) {
				// at least 1.4
				$keep_params = '--persist --restore';
			}

			$format = (Settings::Get('system.logfiles_type') == '2' && Settings::Get('system.webserver') == 'apache2') ? 'VCOMBINED' : 'COMBINED';
			$monthyear = $monthyear_arr['month'] . '/' . $monthyear_arr['year'];
			$return_value = false;
			FileDir::safe_exec("grep '" . $monthyear . "' " . escapeshellarg($logfile) . " | goaccess " . $keep_params . " --db-path=" . escapeshellarg($statedir) . " -o " . escapeshellarg($statedir . '.tmp.json') . " -o " . escapeshellarg($statedir . 'index.html') . " --html-report-title=" . escapeshellarg($caption) . " --log-format=" . $format . " --no-parsing-spinner --no-progress - ", $return_value, ['|']);

			if (file_exists($statedir . '.tmp.json')) {
				// need jq here because of potentially LARGE json files
				$returnval = FileDir::safe_exec("jq -c '.general.bandwidth' " . escapeshellarg($statedir . '.tmp.json'));
				$returnval = array_shift($returnval);
				// return KB as the others two do
				$returnval = floatval($returnval / 1024);
				@unlink($statedir . '.tmp.json');
			}

			if (file_exists($statedir . 'index.html') && !FileDir::publishFile($statedir . 'index.html', $outputdir . 'index.html', $guid, $guid)) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, 'traffic::goaccess: could not write report to "' . $outputdir . '"');
			}
		}

		if ($returnval > 0) {
			/**
			 * now, because this traffic is being saved daily, we have to
			 * subtract the values from all the month's values to return
			 * a sane value for our panel_traffic and to remain the whole stats
			 * (awstats overwrites the customers .html stats-files)
			 */
			if ($customerid !== false) {
				$result_stmt = Database::prepare("
					SELECT SUM(`http`) as `trafficmonth` FROM `" . TABLE_PANEL_TRAFFIC . "`
					WHERE `customerid` = :customerid
					AND `year` = :year AND `month` = :month
				");
				$result_data = [
					'customerid' => $customerid,
					'year' => date('Y', $current_stamp),
					'month' => date('m', $current_stamp)
				];
				$result = Database::pexecute_first($result_stmt, $result_data);

				if (is_array($result) && isset($result['trafficmonth'])) {
					$returnval = ($returnval - floatval($result['trafficmonth']));
				}
			}
		}
		return $returnval;
	}

	/**
	 * Returns (and creates) a directory only root has access to, in which a statistics-tool
	 * keeps its data and writes its output. These tools run as root and follow symlinks,
	 * hence they must not work in a folder the customer has write-access to.
	 *
	 * @param string $tool
	 * @param string $name name of the logfile the statistics are created from
	 *
	 * @return string
	 * @throws Exception
	 */
	public static function getStatsStateDir(string $tool, string $name): string
	{
		$basedir = FileDir::makeCorrectDir(Settings::Get('system.logfiles_directory') . '/.froxlor-stats/');
		$statedir = FileDir::makeCorrectDir($basedir . '/' . $tool . '/' . $name);
		if (!is_dir($statedir) && !@mkdir($statedir, 0700, true)) {
			throw new Exception('Unable to create directory "' . $statedir . '"');
		}
		clearstatcache(true);
		foreach ([$basedir, $statedir] as $dir) {
			// has to be a real directory which belongs to the user running the cronjob (root)
			if (is_link(rtrim($dir, '/')) || !is_dir($dir) || (function_exists('posix_geteuid') && fileowner($dir) !== posix_geteuid())) {
				throw new Exception('Directory "' . $dir . '" is not safe to use');
			}
			@chmod($dir, 0700);
		}
		return $statedir;
	}

	/**
	 * Moves the data-files a statistics-tool kept in the customer's folder (prior to 2.3.19)
	 * to the given state-directory. Only done once.
	 *
	 * @param string $statedir
	 * @param string $outputdir already validated folder of the customer
	 * @param string $pattern regular expression for the names of the data-files
	 * @param int $guid uid/gid of the customer, the files are read with its rights
	 *
	 * @return void
	 */
	private static function migrateStatsState(string $statedir, string $outputdir, string $pattern, int $guid): void
	{
		$marker = $statedir . '.migrated';
		if (file_exists($marker)) {
			return;
		}
		touch($marker);
		$entries = @scandir($outputdir);
		if ($entries === false) {
			return;
		}
		foreach ($entries as $entry) {
			if (!preg_match($pattern, $entry)) {
				continue;
			}
			$file = $outputdir . $entry;
			try {
				// read with the rights of the customer, a link to a file the customer itself
				// has no access to gives nothing
				$in = FileDir::runAsUser($guid, $guid, function () use ($file) {
					if (is_link($file) || !is_file($file)) {
						return false;
					}
					$handle = @fopen($file, 'rb');
					if ($handle !== false) {
						@unlink($file);
					}
					return $handle;
				});
			} catch (Exception $e) {
				$in = false;
			}
			if ($in === false) {
				continue;
			}
			// x = O_EXCL: creates a new file, nothing in the state-directory can ever be a link
			$out = @fopen($statedir . $entry, 'xb');
			if ($out !== false) {
				stream_copy_to_stream($in, $out);
				fclose($out);
			}
			fclose($in);
		}
	}

	/**
	 * Function which make webalizer statistics and returns used traffic since last run
	 *
	 * @param string $logfile Name of logfile
	 * @param string $outputdir Place where stats should be build
	 * @param string $caption Caption for webalizer output
	 * @param array $usersdomainlist
	 * @param string $fixed_homedir customer homedir, to re-validate $outputdir is still contained in it
	 * @param int $guid uid/gid of the customer, the reports are written with its rights
	 *
	 * @return float Used traffic
	 */
	private static function callWebalizerGetTraffic($logfile, $outputdir, $caption, array $usersdomainlist = [], string $fixed_homedir = '', int $guid = 0)
	{
		$returnval = 0;

		$statsname = $logfile;
		$logfile = FileDir::makeCorrectFile(Settings::Get('system.logfiles_directory') . $logfile . '-access.log');
		if (file_exists($logfile)) {
			$domainargs = '';
			foreach ($usersdomainlist as $domain) {
				// hide referer
				$domainargs .= ' -r ' . escapeshellarg($domain);
			}

			// re-validate: the customer-controlled 'webalizer' folder inside the documentroot
			// could have been swapped for a symlink since it was last checked - mkdir/webalizer
			// below would otherwise follow it and write as root outside the customer's homedir
			try {
				$outputdir = FileDir::makeCorrectDir($outputdir, $fixed_homedir);
			} catch (Exception $e) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::webalizer: outputdir "' . $outputdir . '" is unsafe, skipping: ' . $e->getMessage());
				return $returnval;
			}
			if (!file_exists($outputdir)) {
				// with the rights of the customer, never as root
				FileDir::runAsUser($guid, $guid, function () use ($outputdir) {
					@mkdir($outputdir, 0755, true);
				});
			}

			// webalizer runs as root and follows symlinks for everything it writes, so it must
			// only ever work in a directory the customer has no access to. The reports get
			// copied to the customer's folder afterwards with the rights of the customer.
			try {
				$statedir = self::getStatsStateDir('webalizer', $statsname);
			} catch (Exception $e) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::webalizer: ' . $e->getMessage());
				return $returnval;
			}
			// take over the history of previous versions which was kept in the customer's folder
			self::migrateStatsState($statedir, $outputdir, '/^webalizer\.(hist|current)$/', $guid);
			$run_started = time();

			@unlink($statedir . 'webalizer.hist.1');
			if (file_exists($statedir . 'webalizer.hist')) {
				@copy($statedir . 'webalizer.hist', $statedir . 'webalizer.hist.1');
			}

			$verbosity = '';
			if (Settings::Get('system.webalizer_quiet') == '1') {
				$verbosity = '-q';
			} elseif (Settings::Get('system.webalizer_quiet') == '2') {
				$verbosity = '-Q';
			}

			$we = '/usr/bin/webalizer';

			// FreeBSD uses other paths, #140
			if (!file_exists($we)) {
				$we = '/usr/local/bin/webalizer';
			}

			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, "Running webalizer for domain '" . $caption . "'");
			FileDir::safe_exec($we . ' ' . $verbosity . ' -p -o ' . escapeshellarg($statedir) . ' -n ' . escapeshellarg($caption) . $domainargs . ' ' . escapeshellarg($logfile));

			FileDir::publishDir($statedir, $outputdir, $guid, $guid, $run_started, function ($filename) {
				return (bool)preg_match('/\.(html|png)$/', $filename);
			});

			/**
			 * Format of webalizer.hist-files:
			 * Month: $webalizer_hist_row['0']
			 * Year: $webalizer_hist_row['1']
			 * KB: $webalizer_hist_row['5']
			 */
			$httptraffic = [];
			$webalizer_hist = @file_get_contents($statedir . 'webalizer.hist');
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, "Gathering traffic information from '" . $webalizer_hist . "'");

			$webalizer_hist_rows = explode("\n", $webalizer_hist);
			foreach ($webalizer_hist_rows as $webalizer_hist_row) {
				if ($webalizer_hist_row != '') {
					$webalizer_hist_row = explode(' ', $webalizer_hist_row);

					if (isset($webalizer_hist_row['0']) && isset($webalizer_hist_row['1']) && isset($webalizer_hist_row['5'])) {
						$month = intval($webalizer_hist_row['0']);
						$year = intval($webalizer_hist_row['1']);
						$traffic = floatval($webalizer_hist_row['5']);

						if (!isset($httptraffic[$year])) {
							$httptraffic[$year] = [];
						}

						$httptraffic[$year][$month] = $traffic;
					}
				}
			}

			reset($httptraffic);
			$httptrafficlast = [];
			$webalizer_lasthist = @file_get_contents($statedir . 'webalizer.hist.1');
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, "Gathering traffic information from '" . $webalizer_lasthist . "'");

			$webalizer_lasthist_rows = explode("\n", $webalizer_lasthist);
			foreach ($webalizer_lasthist_rows as $webalizer_lasthist_row) {
				if ($webalizer_lasthist_row != '') {
					$webalizer_lasthist_row = explode(' ', $webalizer_lasthist_row);

					if (isset($webalizer_lasthist_row['0']) && isset($webalizer_lasthist_row['1']) && isset($webalizer_lasthist_row['5'])) {
						$month = intval($webalizer_lasthist_row['0']);
						$year = intval($webalizer_lasthist_row['1']);
						$traffic = floatval($webalizer_lasthist_row['5']);

						if (!isset($httptrafficlast[$year])) {
							$httptrafficlast[$year] = [];
						}

						$httptrafficlast[$year][$month] = $traffic;
					}
				}
			}

			reset($httptrafficlast);
			foreach ($httptraffic as $year => $months) {
				foreach ($months as $month => $traffic) {
					if (!isset($httptrafficlast[$year][$month])) {
						$returnval += $traffic;
					} elseif ($httptrafficlast[$year][$month] < $traffic) {
						$returnval += ($traffic - $httptrafficlast[$year][$month]);
					}
				}
			}
		}

		return floatval($returnval);
	}

	private static function callAwstatsGetTraffic($customerid, $outputdir, $usersdomainlist, $current_stamp, string $fixed_homedir = '', int $guid = 0)
	{
		$returnval = 0;

		foreach ($usersdomainlist as $singledomain) {
			// as we check for the config-model awstats will only parse
			// 'real' domains and no subdomains which are aliases in the
			// model-config-file.
			$returnval += self::awstatsDoSingleDomain($singledomain, $outputdir, $current_stamp, $fixed_homedir, $guid);
			// kind of a keep-alive-call as this unsets the link which leads to a new connection to the database
			Database::needRoot();
		}

		/**
		 * as of #124, awstats traffic is saved in bytes instead
		 * of kilobytes (like webalizer does)
		 */
		$returnval = floatval($returnval / 1024);

		/**
		 * now, because this traffic is being saved daily, we have to
		 * subtract the values from all the month's values to return
		 * a sane value for our panel_traffic and to remain the whole stats
		 * (awstats overwrites the customers .html stats-files)
		 */
		if ($customerid !== false) {
			$result_stmt = Database::prepare("
				SELECT SUM(`http`) as `trafficmonth` FROM `" . TABLE_PANEL_TRAFFIC . "`
				WHERE `customerid` = :customerid
				AND `year` = :year AND `month` = :month
			");
			$result_data = [
				'customerid' => $customerid,
				'year' => date('Y', $current_stamp),
				'month' => date('m', $current_stamp)
			];
			$result = Database::pexecute_first($result_stmt, $result_data);

			if (is_array($result) && isset($result['trafficmonth'])) {
				$returnval = ($returnval - floatval($result['trafficmonth']));
			}
		}

		return floatval($returnval);
	}

	private static function awstatsDoSingleDomain($domain, $outputdir, $current_stamp, string $fixed_homedir = '', int $guid = 0)
	{
		$returnval = 0;

		$domainconfig = FileDir::makeCorrectFile(Settings::Get('system.awstats_conf') . '/awstats.' . $domain . '.conf');

		if (file_exists($domainconfig)) {
			// re-validate: the customer-controlled 'awstats' folder inside the documentroot could
			// have been swapped for a symlink since it was last checked - mkdir/awstats_buildstaticpages.pl
			// below would otherwise follow it and write as root outside the customer's homedir
			try {
				$outputdir = FileDir::makeCorrectDir($outputdir . '/' . $domain, $fixed_homedir);
				$staticOutputdir = FileDir::makeCorrectDir($outputdir . '/' . date('Y') . '-' . date('m'), $fixed_homedir);
			} catch (Exception $e) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::awstats: outputdir for domain "' . $domain . '" is unsafe, skipping: ' . $e->getMessage());
				return $returnval;
			}

			// awstats runs as root and follows symlinks for everything it writes, so it must
			// only ever work in a directory the customer has no access to. The reports get
			// copied to the customer's folder afterwards with the rights of the customer.
			try {
				$statedir = self::getStatsStateDir('awstats', $domain);
			} catch (Exception $e) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::awstats: ' . $e->getMessage());
				return $returnval;
			}
			// a config which was not (yet) generated by this version or was customized keeps
			// its data elsewhere, most likely in the customer's folder
			$dirdata = '';
			if (preg_match('/^\s*DirData\s*=\s*"?([^"\r\n]*)"?/m', (string)@file_get_contents($domainconfig), $dirdata_match)) {
				$dirdata = trim($dirdata_match[1]);
			}
			if ($dirdata == '' || FileDir::makeCorrectDir($dirdata) != $statedir) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, 'traffic::awstats: skipping domain "' . $domain . '", DirData in "' . $domainconfig . '" has to be "' . $statedir . '"');
				return $returnval;
			}
			// take over the data of previous versions which was kept in the customer's folder
			self::migrateStatsState($statedir, $outputdir, '/^awstats[0-9]{6}\..+\.txt$/', $guid);
			$run_started = time();
			$month_dir = date('Y') . '-' . date('m');
			$staticStatedir = FileDir::makeCorrectDir($statedir . '/' . $month_dir);
			if (!is_dir($staticStatedir)) {
				@mkdir($staticStatedir, 0700);
			}

			// check for correct path of awstats_buildstaticpages.pl
			$awbsp = FileDir::makeCorrectFile(Settings::Get('system.awstats_path') . '/awstats_buildstaticpages.pl');
			$awprog = FileDir::makeCorrectFile(Settings::Get('system.awstats_awstatspath') . '/awstats.pl');

			if (!file_exists($awbsp)) {
				echo "WANRING: Necessary awstats_buildstaticpages.pl script could not be found, no traffic is being calculated and no stats are generated. Please check your AWStats-Path setting";
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, "Necessary awstats_buildstaticpages.pl script could not be found, no traffic is being calculated and no stats are generated. Please check your AWStats-Path setting");
				exit();
			}

			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, "Running awstats_buildstaticpages.pl for domain '" . $domain . "' (Output: '" . $staticOutputdir . "')");
			FileDir::safe_exec($awbsp . ' -awstatsprog=' . escapeshellarg($awprog) . ' -update -month=' . date('m', $current_stamp) . ' -year=' . date('Y', $current_stamp) . ' -config=' . escapeshellarg($domain) . ' -dir=' . escapeshellarg($staticStatedir));

			FileDir::publishDir($staticStatedir, $staticOutputdir, $guid, $guid, $run_started, function ($filename) {
				return substr($filename, -5) == '.html';
			});

			try {
				// update our awstats index files
				self::awstatsGenerateIndex($domain, $outputdir, $fixed_homedir, $statedir, $guid);

				FileDir::runAsUser($guid, $guid, function () use ($outputdir, $month_dir) {
					// the default selection is 'current', so link the latest dir to it
					$new_current = rtrim($outputdir, '/') . '/current';
					if (is_link($new_current) || is_file($new_current)) {
						@unlink($new_current);
					}
					@symlink($month_dir, $new_current);
				});
			} catch (Exception $e) {
				FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'traffic::awstats: outputdir for domain "' . $domain . '" is unsafe, skipping: ' . $e->getMessage());
			}

			// statistics file looks like: 'awstats[month][year].[domain].txt'
			$file = FileDir::makeCorrectFile($statedir . '/awstats' . date('mY', time()) . '.' . $domain . '.txt');
			FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_INFO, "Gathering traffic information from '" . $file . "'");

			if (file_exists($file)) {
				$content = @file_get_contents($file);
				if ($content !== false) {
					$content_array = explode("\n", $content);

					$count_bdw = false;
					foreach ($content_array as $line) {
						// skip empty lines and comments
						if (trim($line) == '' || substr(trim($line), 0, 1) == '#') {
							continue;
						}

						$parts = explode(' ', $line);

						if (isset($parts[0]) && strtoupper($parts[0]) == 'BEGIN_DOMAIN') {
							$count_bdw = true;
						}

						if ($count_bdw) {
							if (isset($parts[0]) && strtoupper($parts[0]) == 'END_DOMAIN') {
								$count_bdw = false;
								break;
							} elseif (isset($parts[3])) {
								$returnval += floatval($parts[3]);
							}
						}
					}
				}
			}
		}
		return $returnval;
	}

	private static function awstatsGenerateIndex($domain, $outputdir, string $fixed_homedir = '', string $statedir = '', int $guid = 0)
	{
		// Generation header
		$header = "<!-- GENERATED BY FROXLOR -->\n";

		// Looking for {year}-{month} directories
		$entries = [];
		foreach (scandir($outputdir) as $a) {
			try {
				$is_valid_entry_dir = is_dir(FileDir::makeCorrectDir($outputdir . '/' . $a, $fixed_homedir));
			} catch (Exception $e) {
				continue;
			}
			if ($is_valid_entry_dir && preg_match('/^[0-9]{4}-[0-9]{2}$/', $a)) {
				array_push($entries, '<option value="' . $a . '">' . $a . '</option>');
			}
		}

		// These are the variables we will replace
		$regex = [
			'/\{SITE_DOMAIN\}/',
			'/\{SELECT_ENTRIES\}/'
		];

		$replace = [
			$domain,
			implode($entries)
		];

		// File names
		$index_file = Froxlor::getInstallDir() . '/templates/misc/awstats/index.html';
		$index_file = FileDir::makeCorrectFile($index_file);
		$nav_file = Froxlor::getInstallDir() . '/templates/misc/awstats/nav.html';
		$nav_file = FileDir::makeCorrectFile($nav_file);

		// the files are created in the state-directory of the domain and get copied
		// to the customer's folder with the rights of the customer
		foreach (['index.html' => $index_file, 'nav.html' => $nav_file] as $target => $template) {
			$content = $header;
			foreach (file($template) as $line) {
				if (!preg_match('/^#/', $line) && trim($line) != '') {
					$content .= preg_replace($regex, $replace, $line);
				}
			}
			$statefile = FileDir::makeCorrectFile($statedir . '/' . $target);
			@unlink($statefile);
			file_put_contents($statefile, $content);
			FileDir::publishFile($statefile, rtrim($outputdir, '/') . '/' . $target, $guid, $guid);
		}

		return;
	}
}
