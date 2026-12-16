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

use Froxlor\Database\Database;
use Froxlor\Database\DbManager;
use Froxlor\Froxlor;
use Froxlor\Install\Update;
use Froxlor\Settings;

if (!defined('_CRON_UPDATE')) {
	if (!defined('AREA') || (defined('AREA') && AREA != 'admin') || !isset($userinfo['loginname']) || (isset($userinfo['loginname']) && $userinfo['loginname'] == '') || !isset($userinfo['change_serversettings']) || $userinfo['change_serversettings'] != '1') {
		header('Location: ../../../../index.php');
		exit();
	}
}

if (Froxlor::isDatabaseVersion('202412030')) {
	Update::showUpdateStep("Enhancing customer table");
	Database::query("ALTER TABLE `" . TABLE_PANEL_CUSTOMERS . "` ADD `shell_allowed` tinyint(1) NOT NULL DEFAULT 0;");
	Update::lastStepStatus(0);

	if (Settings::Get('system.allow_customer_shell') == '1') {
		Update::showUpdateStep("Allowing shell-usage to current customers as setting is globally enabled");
		Database::query("UPDATE `" . TABLE_PANEL_CUSTOMERS . "` SET `shell_allowed` = '1';");
		Update::lastStepStatus(0);
	}

	Froxlor::updateToDbVersion('202508310');

	Update::showUpdateStep("Updating from 2.2.8 to 2.3.0-dev1", false);
	Froxlor::updateToVersion('2.3.0-dev1');
}

if (Froxlor::isDatabaseVersion('202508310')) {
	Update::showUpdateStep("Remove old settings");
	Database::query("DELETE FROM `" . TABLE_PANEL_SETTINGS . "` WHERE `settinggroup` = 'system' AND `varname` = 'perl_path'");
	Update::lastStepStatus(0);

	if (Settings::Get('system.webserver') == 'lighttpd') {
		$system_alt_webserver = $_POST['system_alt_webserver'] ?? 'apache2';
		Update::showUpdateStep("Switching from lighttpd to " . $system_alt_webserver);
		Settings::Set('system.webserver', $system_alt_webserver);
		Settings::Set('system.apache24', 1);
		Update::lastStepStatus(0);
	}

	Froxlor::updateToDbVersion('202509010');
}

if (Froxlor::isDatabaseVersion('202509010')) {
	Update::showUpdateStep("Adding new table for user ssh-keys");
	Database::query("DROP TABLE IF EXISTS `panel_sshkeys`;");
	$sql = "CREATE TABLE `panel_sshkeys` (
	  `id` int(11) NOT NULL auto_increment,
	  `customerid` int(11) NOT NULL,
	  `ftp_user_id` int(20) NOT NULL,
	  `ssh_pubkey` text NOT NULL,
	  `description` varchar(255) NOT NULL DEFAULT '',
	  PRIMARY KEY  (id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8 COLLATE=utf8_general_ci;";
	Database::query($sql);
	Update::lastStepStatus(0);

	Froxlor::updateToDbVersion('202509060');
}

if (Froxlor::isDatabaseVersion('202509060')) {
	Update::showUpdateStep("Disabling OCSP for Let's Encrypt enabled domains, as service is EOL");
	Database::query("UPDATE `" . TABLE_PANEL_DOMAINS . "` SET `ocsp_stapling` = '0' WHERE `letsencrypt` = '1';");
	Update::lastStepStatus(0);

	// clear templates cache
	Update::cleanOldFiles([
		'cache/*'
	]);

	Froxlor::updateToDbVersion('202509120');
}

if (Froxlor::isDatabaseVersion('202509120')) {
	Update::showUpdateStep("Adding new settings");
	Settings::AddNew("system.http3_support", "0");
	Update::lastStepStatus(0);

	Update::showUpdateStep("Adding http3 field to domain table");
	Database::query("ALTER TABLE `" . TABLE_PANEL_DOMAINS . "` ADD `http3` tinyint(1) NOT NULL default '0' AFTER `http2`;");
	Update::lastStepStatus(0);

	Froxlor::updateToDbVersion('202509210');
}

if (Froxlor::isDatabaseVersion('202509210')) {
	Update::showUpdateStep("Adding new table for email sender aliases");
	Database::query("DROP TABLE IF EXISTS `mail_sender_aliases`;");
	$sql = "CREATE TABLE `mail_sender_aliases` (
	  `id` int(11) NOT NULL auto_increment,
	  `email` varchar(255) NOT NULL,
	  `allowed_sender` varchar(255) NOT NULL,
	  PRIMARY KEY  (`id`),
	  UNIQUE KEY `email_sender` (`email`, `allowed_sender`)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8 COLLATE=utf8_general_ci;";
	Database::query($sql);
	$mail_enable_allow_sender = $_POST['mail_enable_allow_sender'] ?? 0;
	Settings::AddNew('mail.enable_allow_sender', $mail_enable_allow_sender);
	$mail_allow_external_domains = $_POST['mail_allow_external_domains'] ?? 0;
	Settings::AddNew('mail.allow_external_domains', $mail_allow_external_domains);
	Update::lastStepStatus(0);

	$to_clean = [
		'lib/configfiles/gentoo.xml',
	];
	Update::cleanOldFiles($to_clean);

	Froxlor::updateToDbVersion('202509270');
}

if (Froxlor::isDatabaseVersion('202509270')) {

	Settings::AddNew('system.distro_mismatch', '0');
	Froxlor::updateToDbVersion('202511020');
}

if (Froxlor::isFroxlorVersion('2.3.0-dev1')) {
	Update::showUpdateStep("Updating from 2.3.0-dev1 to 2.3.0-rc1", false);
	Froxlor::updateToVersion('2.3.0-rc1');
}

if (Froxlor::isFroxlorVersion('2.3.0-rc1')) {
	Update::showUpdateStep("Updating from 2.3.0-rc1 to 2.3.0", false);
	Froxlor::updateToVersion('2.3.0');
}

if (Froxlor::isDatabaseVersion('202511020')) {

	Settings::AddNew('system.report_web_bccadmin', '0');
	Froxlor::updateToDbVersion('202512090');
}

if (Froxlor::isDatabaseVersion('202512090')) {

	$to_clean = [
		'install/updates/froxlor/update_0.10.inc.php',
		'install/updates/preconfig/preconfig_0.10.inc.php',
		'lib/Froxlor/Cron/Http/Lighttpd.php',
		'lib/Froxlor/Cron/Http/LighttpdFcgi.php',
	];
	Update::cleanOldFiles($to_clean);

	Froxlor::updateToDbVersion('202512280');
}

if (Froxlor::isFroxlorVersion('2.3.0')) {
	Update::showUpdateStep("Updating from 2.3.0 to 2.3.1", false);
	Froxlor::updateToVersion('2.3.1');
}

if (Froxlor::isFroxlorVersion('2.3.1')) {
	Update::showUpdateStep("Updating from 2.3.1 to 2.3.2", false);
	Froxlor::updateToVersion('2.3.2');
}

if (Froxlor::isFroxlorVersion('2.3.2')) {
	Update::showUpdateStep("Updating from 2.3.2 to 2.3.3", false);
	Froxlor::updateToVersion('2.3.3');
}

if (Froxlor::isFroxlorVersion('2.3.3')) {
	Update::showUpdateStep("Updating from 2.3.3 to 2.3.4", false);
	Froxlor::updateToVersion('2.3.4');
}

if (Froxlor::isFroxlorVersion('2.3.4')) {
	Update::showUpdateStep("Updating from 2.3.4 to 2.3.5", false);
	Froxlor::updateToVersion('2.3.5');
}

if (Froxlor::isDatabaseVersion('202512280')) {

	Update::showUpdateStep("Adding new settings");
	$system_webserver_serveradmin = $_POST['system_webserver_serveradmin'] ?? 'customer';
	if (!in_array($system_webserver_serveradmin, ['customer', 'admin', 'global', 'none'])) {
		$system_webserver_serveradmin = 'customer';
	}
	Settings::AddNew("system.webserver_serveradmin", $system_webserver_serveradmin);
	Update::lastStepStatus(0);

	Froxlor::updateToDbVersion('202603100');
}

if (Froxlor::isFroxlorVersion('2.3.5')) {
	Update::showUpdateStep("Updating from 2.3.5 to 2.3.6", false);
	Froxlor::updateToVersion('2.3.6');
}

if (Froxlor::isFroxlorVersion('2.3.6')) {
	Update::showUpdateStep("Updating from 2.3.6 to 2.3.7", false);
	Froxlor::updateToVersion('2.3.7');
}

if (Froxlor::isFroxlorVersion('2.3.7')) {
	Update::showUpdateStep("Updating from 2.3.7 to 2.3.8", false);
	Froxlor::updateToVersion('2.3.8');
}

if (Froxlor::isFroxlorVersion('2.3.8')) {
	Update::showUpdateStep("Updating from 2.3.8 to 2.3.9", false);
	Froxlor::updateToVersion('2.3.9');
}

if (Froxlor::isFroxlorVersion('2.3.9')) {
	Update::showUpdateStep("Updating from 2.3.9 to 2.3.10", false);
	Froxlor::updateToVersion('2.3.10');
}

if (Froxlor::isDatabaseVersion('202603100')) {

	Update::showUpdateStep("Adding account-type namespace to 2fa remember-tokens");
	Database::query("ALTER TABLE `" . TABLE_PANEL_2FA_TOKENS . "` ADD `admin` tinyint(1) unsigned NOT NULL default '0' AFTER `userid`;");
	// admin- and customer-ids are separate namespaces that can collide (e.g. both id 1);
	// existing tokens can't be attributed to either after the fact, so purge them rather
	// than risk a stale token matching the wrong account type - affected users are just
	// prompted for 2fa again on their next login
	Database::query("DELETE FROM `" . TABLE_PANEL_2FA_TOKENS . "`;");
	Update::lastStepStatus(0);

	Froxlor::updateToDbVersion('202608210');
}

if (Froxlor::isFroxlorVersion('2.3.10')) {
	Update::showUpdateStep("Updating from 2.3.10 to 2.3.11", false);
	Froxlor::updateToVersion('2.3.11');
}

if (Froxlor::isFroxlorVersion('2.3.11')) {
	Update::showUpdateStep("Updating from 2.3.11 to 2.3.12", false);
	Froxlor::updateToVersion('2.3.12');
}

if (Froxlor::isFroxlorVersion('2.3.12')) {
	Update::showUpdateStep("Updating from 2.3.12 to 2.3.13", false);
	Froxlor::updateToVersion('2.3.13');
}

if (Froxlor::isFroxlorVersion('2.3.13')) {
	Update::showUpdateStep("Updating from 2.3.13 to 2.3.14", false);
	Froxlor::updateToVersion('2.3.14');
}

if (Froxlor::isFroxlorVersion('2.3.14')) {
	Update::showUpdateStep("Updating from 2.3.14 to 2.3.15", false);
	Froxlor::updateToVersion('2.3.15');
}

if (Froxlor::isFroxlorVersion('2.3.15')) {
	Update::showUpdateStep("Updating from 2.3.15 to 2.3.16", false);
	Froxlor::updateToVersion('2.3.16');
}

if (Froxlor::isFroxlorVersion('2.3.16')) {
	Update::showUpdateStep("Updating from 2.3.16 to 2.3.17", false);
	Froxlor::updateToVersion('2.3.17');
}

if (Froxlor::isDatabaseVersion('202608210')) {

	Update::showUpdateStep("Adding new table for customer global database-users");
	Database::query("DROP TABLE IF EXISTS `" . TABLE_PANEL_DATABASES_GLOBALUSERS . "`;");
	$sql = "CREATE TABLE `" . TABLE_PANEL_DATABASES_GLOBALUSERS . "` (
	  `id` int(11) unsigned NOT NULL auto_increment,
	  `customerid` int(11) NOT NULL default '0',
	  `dbserver` int(11) unsigned NOT NULL default '0',
	  PRIMARY KEY  (`id`),
	  UNIQUE KEY `customer_dbserver` (`customerid`, `dbserver`)
	) ENGINE=InnoDB CHARSET=utf8 COLLATE=utf8_general_ci;";
	Database::query($sql);
	Update::lastStepStatus(0);

	Froxlor::updateToDbVersion('202611200');
}

if (Froxlor::isDatabaseVersion('202611200')) {

	Update::showUpdateStep("Adopting existing customer global database-users and removing legacy wildcard privileges");
	// former versions did not keep track of the global database-users (named like the customer's loginname) and
	// granted them privileges on `<loginname>%`.* which also matches databases of other customers (e.g. web1%
	// matches web10sql1); adopt accounts which have been created by froxlor, revoke those grants and grant the
	// customer's own databases explicitly. Accounts which do not look like they have been created by froxlor
	// are not touched and cannot be managed by froxlor afterwards.
	set_time_limit(0);
	$skipped = [];
	$adopted = 0;
	$revoked = 0;
	$customers_stmt = Database::query("
		SELECT `customerid`, `loginname`, `deactivated`, `mysqls`, `allowed_mysqlserver` FROM `" . TABLE_PANEL_CUSTOMERS . "`
	");
	$customers = $customers_stmt->fetchAll(\PDO::FETCH_ASSOC);
	$databases = Database::query("SELECT `customerid`, `databasename`, `dbserver` FROM `" . TABLE_PANEL_DATABASES . "`")->fetchAll(\PDO::FETCH_ASSOC);
	$dbserver_ids = DbManager::getDbServerIds();
	$unreachable = [];
	foreach ($dbserver_ids as $dbserver) {
		if (!Database::canConnect($dbserver)) {
			$unreachable[] = $dbserver;
			$skipped[] = 'database server #' . $dbserver . ' (not reachable, global database-users on that server have not been checked and cannot be managed by froxlor)';
		}
	}
	foreach ($customers as $customer) {
		$allowed_mysqlserver = !empty($customer['allowed_mysqlserver']) ? json_decode($customer['allowed_mysqlserver'], true) : [];
		$allowed_mysqlserver = array_map('intval', is_array($allowed_mysqlserver) ? $allowed_mysqlserver : []);
		// check every server, the customer might have been allowed to use a server earlier
		foreach (array_diff($dbserver_ids, $unreachable) as $dbserver) {
			try {
				$result = DbManager::migrateGlobalUser($customer, (int)$dbserver, in_array((int)$dbserver, $allowed_mysqlserver, true), $databases);
			} catch (Exception $e) {
				$result = ['result' => 'skipped', 'revoked' => 0, 'reason' => $e->getMessage()];
			}
			if ($result['result'] == 'skipped') {
				$skipped[] = $customer['loginname'] . ' (#' . (int)$dbserver . ': ' . $result['reason'] . ')';
			} elseif ($result['result'] == 'tracked') {
				$adopted++;
				$revoked += $result['revoked'];
			}
		}
	}
	Database::needRoot(false);
	$status_msg = 'adopted ' . $adopted . ' user(s), revoked ' . $revoked . ' grant(s)';
	if (!empty($skipped)) {
		Update::lastStepStatus(1, $status_msg, 'Not touched (not created by froxlor or cannot be checked), please check manually: ' . implode(', ', $skipped) . '. If such an account is the global database-user of the customer, either remove it from the database server (it will be created again when the customer sets the password of the global database-user) or let froxlor manage it by adding the customer-id and the database server index to the table `' . TABLE_PANEL_DATABASES_GLOBALUSERS . '`.');
	} else {
		Update::lastStepStatus(0, $status_msg);
	}

	Froxlor::updateToDbVersion('202611210');
}

if (Froxlor::isDatabaseVersion('202611210')) {

	Update::showUpdateStep("Checking for domains and email-addresses used by more than one customer");
	// former versions allowed customers to add a subdomain with the name of an existing domain of another
	// customer; the mail-system resolves domains/addresses by name only, so these need to be resolved by the admin
	$duplicates = [];
	$dup_stmt = Database::query("
		SELECT `domain`, GROUP_CONCAT(DISTINCT `customerid` ORDER BY `customerid` SEPARATOR ', ') AS `customers`
		FROM `" . TABLE_PANEL_DOMAINS . "`
		GROUP BY `domain`
		HAVING COUNT(DISTINCT `customerid`) > 1
	");
	while ($dup = $dup_stmt->fetch(\PDO::FETCH_ASSOC)) {
		$duplicates[] = 'domain ' . $dup['domain'] . ' (customer-ids ' . $dup['customers'] . ')';
	}
	$dup_stmt = Database::query("
		SELECT `email`, GROUP_CONCAT(DISTINCT `customerid` ORDER BY `customerid` SEPARATOR ', ') AS `customers`
		FROM `" . TABLE_MAIL_VIRTUAL . "`
		GROUP BY `email`
		HAVING COUNT(DISTINCT `customerid`) > 1
	");
	while ($dup = $dup_stmt->fetch(\PDO::FETCH_ASSOC)) {
		$duplicates[] = 'email-address ' . $dup['email'] . ' (customer-ids ' . $dup['customers'] . ')';
	}
	if (!empty($duplicates)) {
		Update::lastStepStatus(1, 'found ' . count($duplicates) . ' duplicate(s)', 'The following names are used by more than one customer, mails to these addresses are delivered to all of them. Please remove the entries which do not belong to the respective customer: ' . implode(', ', $duplicates));
	} else {
		Update::lastStepStatus(0);
	}

	Froxlor::updateToDbVersion('202611220');
}

if (Froxlor::isFroxlorVersion('2.3.17')) {
	Update::showUpdateStep("Assigning api-keys of moved customers to their current admin");
	Database::query("
		UPDATE `" . TABLE_API_KEYS . "` ak
		JOIN `" . TABLE_PANEL_CUSTOMERS . "` c ON c.`customerid` = ak.`customerid`
		SET ak.`adminid` = c.`adminid`
		WHERE ak.`customerid` > 0 AND ak.`adminid` <> c.`adminid`
	");
	Update::lastStepStatus(0);

	Update::showUpdateStep("Updating from 2.3.17 to 2.3.18", false);
	Froxlor::updateToVersion('2.3.18');
}

if (Froxlor::isDatabaseVersion('202611220')) {

	Update::showUpdateStep("Checking for domains which are assigned to a reseller who does not manage their customer");
	$foreign = [];
	$foreign_stmt = Database::query("
		SELECT d.`domain`, c.`loginname` FROM `" . TABLE_PANEL_DOMAINS . "` d
		JOIN `" . TABLE_PANEL_CUSTOMERS . "` c ON c.`customerid` = d.`customerid`
		LEFT JOIN `" . TABLE_PANEL_ADMINS . "` a ON a.`adminid` = d.`adminid`
		WHERE d.`adminid` <> c.`adminid` AND d.`parentdomainid` = '0'
		AND (a.`adminid` IS NULL OR a.`customers_see_all` = '0')
	");
	while ($row = $foreign_stmt->fetch(\PDO::FETCH_ASSOC)) {
		$foreign[] = $row['domain'] . ' (customer ' . $row['loginname'] . ')';
	}
	if (empty($foreign)) {
		Update::lastStepStatus(0);
	} elseif (Settings::Get('panel.allow_domain_change_admin') == '1') {
		// can be intended if the domain-admin has been set explicitly
		Update::lastStepStatus(1, 'found ' . count($foreign) . ' domain(s)', 'The following domains are assigned to another admin than the one of their customer, that admin has full access to them. Please check whether this is intended: ' . implode(', ', $foreign));
	} else {
		// domains which were moved to a customer of another admin remained with the previous admin
		Database::query("
			UPDATE `" . TABLE_PANEL_DOMAINS . "` d
			JOIN `" . TABLE_PANEL_CUSTOMERS . "` c ON c.`customerid` = d.`customerid`
			LEFT JOIN `" . TABLE_PANEL_ADMINS . "` a ON a.`adminid` = d.`adminid`
			SET d.`adminid` = c.`adminid`
			WHERE d.`adminid` <> c.`adminid`
			AND (a.`adminid` IS NULL OR a.`customers_see_all` = '0')
		");
		\Froxlor\User::updateCounters();
		Update::lastStepStatus(1, 'corrected ' . count($foreign) . ' domain(s)', 'The following domains were still assigned to a previous admin and are now assigned to the admin of their customer: ' . implode(', ', $foreign));
	}

	Froxlor::updateToDbVersion('202611280');
}

if (Froxlor::isDatabaseVersion('202611280')) {

	Update::showUpdateStep("Removing allowed-senders of deleted email-accounts and of domains of other customers");
	\Froxlor\Domain\Domain::removeInvalidAllowedSenders();
	Update::lastStepStatus(0);

	Update::showUpdateStep("Assigning email-addresses to the customer of their domain");
	// addresses of subdomains remained with the previous customer when a domain was moved
	$moved_stmt = Database::query("
		SELECT COUNT(*) AS `cnt` FROM `" . TABLE_MAIL_VIRTUAL . "` v
		JOIN `" . TABLE_PANEL_DOMAINS . "` d ON d.`id` = v.`domainid`
		WHERE v.`customerid` <> d.`customerid`
	");
	$moved = $moved_stmt->fetch(\PDO::FETCH_ASSOC);
	if ((int)$moved['cnt'] > 0) {
		Database::query("
			UPDATE `" . TABLE_MAIL_VIRTUAL . "` v
			JOIN `" . TABLE_PANEL_DOMAINS . "` d ON d.`id` = v.`domainid`
			SET v.`customerid` = d.`customerid`
			WHERE v.`customerid` <> d.`customerid`
		");
		Database::query("
			UPDATE `" . TABLE_MAIL_USERS . "` u
			JOIN `" . TABLE_PANEL_DOMAINS . "` d ON d.`id` = u.`domainid`
			SET u.`customerid` = d.`customerid`
			WHERE u.`customerid` <> d.`customerid`
		");
		\Froxlor\User::updateCounters();
		\Froxlor\Domain\Domain::removeInvalidAllowedSenders();
		Update::lastStepStatus(1, 'corrected ' . (int)$moved['cnt'] . ' address(es)', 'These email-addresses belonged to a domain which was moved to another customer, they are now assigned to the customer of the domain.');
	} else {
		Update::lastStepStatus(0);
	}

	Update::showUpdateStep("Checking for email-addresses without a domain");
	$orphaned = [];
	$orphaned_stmt = Database::query("
		SELECT v.`email_full`, c.`loginname` FROM `" . TABLE_MAIL_VIRTUAL . "` v
		LEFT JOIN `" . TABLE_PANEL_DOMAINS . "` d ON d.`id` = v.`domainid`
		LEFT JOIN `" . TABLE_PANEL_CUSTOMERS . "` c ON c.`customerid` = v.`customerid`
		WHERE d.`id` IS NULL
	");
	while ($row = $orphaned_stmt->fetch(\PDO::FETCH_ASSOC)) {
		$orphaned[] = $row['email_full'] . ' (customer ' . ($row['loginname'] ?? 'unknown') . ')';
	}
	if (!empty($orphaned)) {
		Update::lastStepStatus(1, 'found ' . count($orphaned) . ' address(es)', 'The domain of the following email-addresses does not exist anymore, the addresses are still usable by the given customer. Please remove them if they are not needed: ' . implode(', ', $orphaned));
	} else {
		Update::lastStepStatus(0);
	}

	Froxlor::updateToDbVersion('202611281');
}

if (Froxlor::isDatabaseVersion('202611281')) {
	Update::showUpdateStep("Securing data of statistics-tools and php session-directories", true);
	// the webserver-configs get rebuilt: php tmp-/session-directories are only accessible
	// for their user afterwards and awstats keeps its data outside of the customer folders
	\Froxlor\System\Cronjob::inserttask(\Froxlor\Cron\TaskId::REBUILD_VHOST);
	Update::lastStepStatus(0);

	Froxlor::updateToDbVersion('202611300');
}

if (Froxlor::isDatabaseVersion('202611300')) {
	Update::showUpdateStep("Recalculating resource usage of customers and admins");
	// the number of used email-forwarders of a customer could be lowered without
	// removing a forwarder (GHSA-9gvh-w9vv-8v23), set all counters to the real usage
	\Froxlor\User::updateCounters();
	Update::lastStepStatus(0);

	Froxlor::updateToDbVersion('202612020');
}

if (Froxlor::isFroxlorVersion('2.3.18')) {
	Update::showUpdateStep("Checking for email-addresses with a quoted local-part");
	// such addresses could add own rules to the antispam-configuration (GHSA-6vg8-hpgg-hg7r),
	// they cannot be created anymore and are written safely from now on
	$quoted = [];
	$quoted_stmt = Database::query("
		SELECT v.`email_full`, c.`loginname` FROM `" . TABLE_MAIL_VIRTUAL . "` v
		LEFT JOIN `" . TABLE_PANEL_CUSTOMERS . "` c ON c.`customerid` = v.`customerid`
		WHERE v.`email_full` LIKE '%\"%'
	");
	while ($row = $quoted_stmt->fetch(\PDO::FETCH_ASSOC)) {
		$quoted[] = $row['email_full'] . ' (customer ' . ($row['loginname'] ?? 'unknown') . ')';
	}
	if (Settings::Get('antispam.activated') == '1') {
		\Froxlor\System\Cronjob::inserttask(\Froxlor\Cron\TaskId::REBUILD_RSPAMD);
	}
	if (!empty($quoted)) {
		Update::lastStepStatus(1, 'found ' . count($quoted) . ' address(es)', 'The following email-addresses have a quoted local-part, which could be used to manipulate the antispam-configuration of other customers. Please check and remove them: ' . implode(', ', $quoted));
	} else {
		Update::lastStepStatus(0);
	}

	Update::showUpdateStep("Checking for error-documents with apache expressions");
	// such strings could be used to read files of other customers (GHSA-36qp-7whx-c3qh), they
	// cannot be saved anymore and existing ones are not written to the configuration from now on
	$errdocs = [];
	$errdocs_stmt = Database::query("
		SELECT h.`path`, c.`loginname` FROM `" . TABLE_PANEL_HTACCESS . "` h
		LEFT JOIN `" . TABLE_PANEL_CUSTOMERS . "` c ON c.`customerid` = h.`customerid`
		WHERE LOCATE('%{', CONCAT_WS(' ', h.`error404path`, h.`error403path`, h.`error500path`)) > 0
	");
	while ($row = $errdocs_stmt->fetch(\PDO::FETCH_ASSOC)) {
		$errdocs[] = $row['path'] . ' (customer ' . ($row['loginname'] ?? 'unknown') . ')';
	}
	\Froxlor\System\Cronjob::inserttask(\Froxlor\Cron\TaskId::REBUILD_VHOST);
	if (!empty($errdocs)) {
		Update::lastStepStatus(1, 'found ' . count($errdocs) . ' path-option(s)', 'The error-documents of the following path-options contain apache expressions, which could be used to read files of other customers. They are ignored from now on, please check them: ' . implode(', ', $errdocs));
	} else {
		Update::lastStepStatus(0);
	}

	if (Settings::Get('system.leecc') == '256') {
		// acme.sh refuses to issue ec-256 certificates without --force
		Update::showUpdateStep("Switching ECC key-size for Let's Encrypt certificates from ec-256 to ec-384");
		Settings::Set('system.leecc', '384');
		Update::lastStepStatus(0);
	}

	Update::showUpdateStep("Updating from 2.3.18 to 2.3.19", false);
	Froxlor::updateToVersion('2.3.19');
}
