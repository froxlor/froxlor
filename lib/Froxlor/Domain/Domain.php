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

namespace Froxlor\Domain;

use Froxlor\Cron\Http\LetsEncrypt\AcmeSh;
use Froxlor\Database\Database;
use Froxlor\FileDir;
use Froxlor\FroxlorLogger;
use Froxlor\Settings;
use PDO;

class Domain
{

	/**
	 * returns all ip addresses known to froxlor - intentionally not only the ones assigned to
	 * the given domain: this is used to check whether a domain points to this server before
	 * requesting a Let's Encrypt certificate, and the acme-challenge alias is served by every
	 * vhost, so pointing to any of the system's ips is enough for the validation to succeed
	 *
	 * @param int $domain_id currently unused, see above
	 * @return array
	 * @throws \Exception
	 */
	public static function getIpsOfDomain(int $domain_id = 0): array
	{
		$sel_stmt = Database::prepare("
			SELECT ip FROM `" . TABLE_PANEL_IPSANDPORTS . "`
			GROUP BY ip
		");
		$sel_param = [];
		Database::pexecute($sel_stmt, $sel_param);
		$result = [];
		while ($ip = $sel_stmt->fetch(PDO::FETCH_ASSOC)) {
			$result[] = $ip['ip'];
		}
		return $result;
	}

	/**
	 * return an array of all enabled redirect-codes
	 *
	 * @return array array of enabled redirect-codes
	 */
	public static function getRedirectCodesArray(): array
	{
		$sql = "SELECT * FROM `" . TABLE_PANEL_REDIRECTCODES . "` WHERE `enabled` = '1' ORDER BY `id` ASC";
		$result_stmt = Database::query($sql);

		$codes = [];
		while ($rc = $result_stmt->fetch(PDO::FETCH_ASSOC)) {
			$codes[] = $rc;
		}

		return $codes;
	}

	/**
	 * returns the redirect-code for a given
	 * domain-id
	 *
	 * @param int $domainid id of the domain
	 *
	 * @return string redirect-code
	 * @throws \Exception
	 */
	public static function getDomainRedirectCode(int $domainid = 0): string
	{
		// get system default
		$default = '301';
		if (Settings::Get('customredirect.enabled') == '1') {
			$all_codes = self::getRedirectCodes(false);
			$_default = $all_codes[Settings::Get('customredirect.default')];
			$default = ($_default == '---') ? $default : $_default;
		}
		$code = $default;
		if ($domainid > 0) {
			$result_stmt = Database::prepare("
				SELECT `r`.`code` as `redirect`
				FROM `" . TABLE_PANEL_REDIRECTCODES . "` `r`, `" . TABLE_PANEL_DOMAINREDIRECTS . "` `rc`
				WHERE `r`.`id` = `rc`.`rid` and `rc`.`did` = :domainid
			");
			$result = Database::pexecute_first($result_stmt, [
				'domainid' => $domainid
			]);

			if (is_array($result) && isset($result['redirect'])) {
				$code = ($result['redirect'] == '---') ? $default : $result['redirect'];
			}
		}
		return $code;
	}

	/**
	 * return an array of all enabled redirect-codes
	 * for the settings form
	 *
	 * @param bool $add_desc optional, default true, add the code-description
	 *
	 * @return array array of enabled redirect-codes
	 */
	public static function getRedirectCodes(bool $add_desc = true): array
	{
		$sql = "SELECT * FROM `" . TABLE_PANEL_REDIRECTCODES . "` WHERE `enabled` = '1' ORDER BY `id` ASC";
		$result_stmt = Database::query($sql);

		$codes = [];
		while ($rc = $result_stmt->fetch(PDO::FETCH_ASSOC)) {
			$codes[$rc['id']] = $rc['code'];
			if ($add_desc) {
				$codes[$rc['id']] .= ' (' . lng('redirect_desc.' . $rc['desc']) . ')';
			}
		}

		return $codes;
	}

	/**
	 * returns the redirect-id for a given
	 * domain-id
	 *
	 * @param int $domainid id of the domain
	 *
	 * @return int redirect-code-id
	 * @throws \Exception
	 */
	public static function getDomainRedirectId(int $domainid = 0): int
	{
		$code = 1;
		if ($domainid > 0) {
			$result_stmt = Database::prepare("
				SELECT `r`.`id` as `redirect`
				FROM `" . TABLE_PANEL_REDIRECTCODES . "` `r`, `" . TABLE_PANEL_DOMAINREDIRECTS . "` `rc`
				WHERE `r`.`id` = `rc`.`rid` and `rc`.`did` = :domainid
			");
			$result = Database::pexecute_first($result_stmt, [
				'domainid' => $domainid
			]);

			if ($result && isset($result['redirect'])) {
				$code = (int)$result['redirect'];
			}
		}
		return $code;
	}

	/**
	 * adds a redirect-code for a domain
	 *
	 * @param int $domainid id of the domain to add the code for
	 * @param int $redirect selected redirect-id
	 *
	 * @return null
	 * @throws \Exception
	 */
	public static function addRedirectToDomain(int $domainid = 0, int $redirect = 1)
	{
		if ($domainid > 0) {
			$ins_stmt = Database::prepare("
				INSERT INTO `" . TABLE_PANEL_DOMAINREDIRECTS . "` SET `rid` = :rid, `did` = :did
			");
			Database::pexecute($ins_stmt, [
				'rid' => $redirect,
				'did' => $domainid
			]);
		}
	}

	/**
	 * updates the redirect-code of a domain
	 * if redirect-code is false, nothing happens
	 *
	 * @param int $domainid id of the domain to update
	 * @param int $redirect selected redirect-id
	 *
	 * @return null
	 * @throws \Exception
	 */
	public static function updateRedirectOfDomain(int $domainid = 0, int $redirect = 0)
	{
		if (!$redirect) {
			return;
		}

		if ($domainid > 0) {
			$del_stmt = Database::prepare("
				DELETE FROM `" . TABLE_PANEL_DOMAINREDIRECTS . "` WHERE `did` = :domainid
			");
			Database::pexecute($del_stmt, [
				'domainid' => $domainid
			]);

			$ins_stmt = Database::prepare("
				INSERT INTO `" . TABLE_PANEL_DOMAINREDIRECTS . "` SET `rid` = :rid, `did` = :did
			");
			Database::pexecute($ins_stmt, [
				'rid' => $redirect,
				'did' => $domainid
			]);
		}
	}

	/**
	 * get ids of domains that are main domains but a subdomain of another main domain (for DNS)
	 *
	 * @param int $id main-domain to check
	 *
	 * @return array
	 * @throws \Exception
	 */
	public static function getMainSubdomainIds(int $id): array
	{
		$result_stmt = Database::prepare("
			SELECT id
			FROM `" . TABLE_PANEL_DOMAINS . "`
			WHERE
			isbinddomain = 1 AND
			domain LIKE CONCAT('%.', ( SELECT d.domain FROM `" . TABLE_PANEL_DOMAINS . "` AS d WHERE d.id = :id ))
		");
		Database::pexecute($result_stmt, [
			'id' => $id
		]);
		$result = [];
		while ($entry = $result_stmt->fetch(PDO::FETCH_ASSOC)) {
			$result[] = $entry['id'];
		}
		return $result;
	}

	/**
	 * Check whether the ssl-certificate of the given domain can be edited manually.
	 * This is the same boundary UI\Callbacks\Domain::canEditSSL() uses to show or hide
	 * the ssl-editor, it has to hold for the API and the ssl-editor itself as well.
	 *
	 * @param array $domain domain-data, requires id, letsencrypt, email_only and deactivated
	 *
	 * @return void
	 * @throws \Exception if the certificate of the domain cannot be edited
	 */
	public static function validateSslEditable(array $domain): void
	{
		if (Settings::Get('system.use_ssl') != '1') {
			throw new \Exception("You cannot access this resource", 405);
		}
		if ((int)($domain['email_only'] ?? 0) != 0) {
			throw new \Exception("There are no ssl-certificates for email only domains.", 406);
		}
		if ((int)($domain['letsencrypt'] ?? 0) != 0) {
			throw new \Exception(lng('error.sslcertificateisletsencryptmanaged'), 406);
		}
		if ((int)($domain['deactivated'] ?? 0) != 0) {
			throw new \Exception("SSL certificates of deactivated domains cannot be edited.", 406);
		}
		if (!self::domainHasSslIpPort((int)$domain['id'])) {
			throw new \Exception("The domain has no ssl-enabled IP/port combination assigned.", 406);
		}
	}

	/**
	 * Check whether a given domain has an ssl-ip/port assigned
	 *
	 * @param int $domainid
	 *
	 * @return bool
	 * @throws \Exception
	 */
	public static function domainHasSslIpPort(int $domainid): bool
	{
		$result_stmt = Database::prepare("
			SELECT `dt`.* FROM `" . TABLE_DOMAINTOIP . "` `dt`, `" . TABLE_PANEL_IPSANDPORTS . "` `iap`
			WHERE `dt`.`id_ipandports` = `iap`.`id` AND `iap`.`ssl` = '1' AND `dt`.`id_domain` = :domainid;");
		Database::pexecute($result_stmt, [
			'domainid' => $domainid
		]);
		$result = $result_stmt->fetch(PDO::FETCH_ASSOC);

		if ($result && isset($result['id_ipandports'])) {
			return true;
		}
		return false;
	}

	/**
	 * returns true or false whether a given domain id
	 * is the std-subdomain of a customer
	 *
	 * @param int $did domain-id
	 *
	 * @return bool
	 * @throws \Exception
	 */
	public static function isCustomerStdSubdomain(int $did): bool
	{
		if ($did > 0) {
			$result_stmt = Database::prepare("
				SELECT `customerid` FROM `" . TABLE_PANEL_CUSTOMERS . "`
				WHERE `standardsubdomain` = :did
			");
			$result = Database::pexecute_first($result_stmt, [
				'did' => $did
			]);

			if ($result && isset($result['customerid'])) {
				return $result['customerid'] > 0;
			}
		}
		return false;
	}

	/**
	 * check whether a domain-name is used by any other domain-entry than the given one;
	 * tasks which act on the domain-name (e.g. removing certificates or dns-zones) must not be
	 * triggered for the given entry in that case
	 *
	 * @param string $domainname
	 * @param int $did domain-id
	 *
	 * @return bool
	 * @throws \Exception
	 */
	public static function isDomainNameUsedElsewhere(string $domainname, int $did): bool
	{
		$result_stmt = Database::prepare("
			SELECT `id` FROM `" . TABLE_PANEL_DOMAINS . "`
			WHERE `domain` = :domain AND `id` <> :did
			LIMIT 1
		");
		return (bool)Database::pexecute_first($result_stmt, [
			'domain' => $domainname,
			'did' => $did
		]);
	}

	/**
	 * Removes allowed-sender entries which must not exist (any longer): entries of
	 * email-accounts which do not exist anymore (the address can be created again by
	 * someone else) and entries for a domain on this system which does not belong to
	 * the customer of the email-account. Has to be called whenever email-accounts are
	 * removed or a domain is added to / moved to a customer.
	 *
	 * @return void
	 * @throws \Exception
	 */
	public static function removeInvalidAllowedSenders()
	{
		$sel_stmt = Database::query("
			SELECT `s`.`id`, `s`.`allowed_sender`, `u`.`customerid`
			FROM `" . TABLE_MAIL_SENDER_ALIAS . "` `s`
			LEFT JOIN `" . TABLE_MAIL_USERS . "` `u` ON `u`.`username` = `s`.`email`
		");
		$del_stmt = Database::prepare("DELETE FROM `" . TABLE_MAIL_SENDER_ALIAS . "` WHERE `id` = :id");
		$owners = [];
		while ($row = $sel_stmt->fetch(PDO::FETCH_ASSOC)) {
			$remove = is_null($row['customerid']);
			if (!$remove) {
				$domain = substr($row['allowed_sender'], strrpos($row['allowed_sender'], '@') + 1);
				if (!array_key_exists($domain, $owners)) {
					$owners[$domain] = self::getLocalDomainOwner($domain);
				}
				$remove = !is_null($owners[$domain]) && $owners[$domain] != (int)$row['customerid'];
			}
			if ($remove) {
				Database::pexecute($del_stmt, ['id' => $row['id']]);
			}
		}
	}

	/**
	 * Returns the id of the customer who owns the given domain-name on this system.
	 * If the name itself is not known, the closest known domain above it decides
	 * (sub.example.com belongs to the owner of example.com).
	 *
	 * @param string $domain
	 *
	 * @return int|null customerid or null if neither the domain nor a domain above it is known
	 * @throws \Exception
	 */
	public static function getLocalDomainOwner(string $domain): ?int
	{
		$sel_stmt = Database::prepare("
			SELECT `customerid` FROM `" . TABLE_PANEL_DOMAINS . "` WHERE `domain` = :domain
		");
		$domain = strtolower(trim($domain, '.'));
		while (strpos($domain, '.') !== false) {
			$result = Database::pexecute_first($sel_stmt, ['domain' => $domain]);
			if ($result) {
				return (int)$result['customerid'];
			}
			$domain = substr($domain, strpos($domain, '.') + 1);
		}
		return null;
	}

	/**
	 * @param int $aliasDestinationDomainID
	 * @param FroxlorLogger $log
	 *
	 * @return void
	 * @throws \Exception
	 */
	public static function triggerLetsEncryptCSRForAliasDestinationDomain(
		int           $aliasDestinationDomainID,
		FroxlorLogger $log
	) {
		if ($aliasDestinationDomainID > 0) {
			$log->logAction(
				FroxlorLogger::ADM_ACTION,
				LOG_INFO,
				"LetsEncrypt CSR triggered for domain ID " . $aliasDestinationDomainID
			);
			$upd_stmt = Database::prepare("UPDATE
					`" . TABLE_PANEL_DOMAIN_SSL_SETTINGS . "`
				SET
					`validtodate` = null
				WHERE
					domainid = :domainid
			");
			Database::pexecute($upd_stmt, [
				'domainid' => $aliasDestinationDomainID
			]);
		}
	}

	/**
	 * @param string $domainname
	 * @return true
	 */
	public static function doLetsEncryptCleanUp(string $domainname): bool
	{
		// @ see \Froxlor\Cron\Http\LetsEncrypt\AcmeSh.php
		$acmesh = AcmeSh::getAcmeSh();
		if (file_exists($acmesh)) {
			$certificate_folder = AcmeSh::getWorkingDirFromEnv($domainname);
			$certificate_ecc_folder = AcmeSh::getWorkingDirFromEnv($domainname, true);
			if (file_exists($certificate_folder) || file_exists($certificate_ecc_folder)) {
				$params = " --remove -d " . $domainname;
				if (file_exists($certificate_ecc_folder)) {
					$params .= " --ecc";
				}
				// run remove command
				FileDir::safe_exec($acmesh . $params);
				// remove certificates directory
				if (file_exists($certificate_folder)) {
					FileDir::safe_exec('rm -rf ' . $certificate_folder);
				} elseif (file_exists($certificate_ecc_folder)) {
					FileDir::safe_exec('rm -rf ' . $certificate_ecc_folder);
				}
			}
		}
		return true;
	}

	/**
	 * checks give path for security issues
	 * and returns a string that can be appended
	 * to a line for an open_basedir directive
	 *
	 * @param string $path the path to check and append
	 * @param bool $first if true, no ':' will be prefixed to the path
	 *
	 * @return string
	 * @throws \Exception
	 */
	public static function appendOpenBasedirPath(string $path = '', bool $first = false): string
	{
		if ($path != '' && $path != '/' && (!preg_match("#^/dev#i", $path) || preg_match("#^/dev/urandom#i",
					$path)) && !preg_match("#^/proc#i", $path) && !preg_match("#^/etc#i",
				$path) && !preg_match("#^/sys#i", $path) && !preg_match("#:#", $path)) {
			if (preg_match("#^/dev/urandom#i", $path)) {
				$path = FileDir::makeCorrectFile($path);
			} else {
				$path = FileDir::makeCorrectDir($path);
			}

			// check for php-version that requires the trailing
			// slash to be removed as it does not allow the usage
			// of the sub-folders within the given folder, fixes #797
			if ((PHP_MINOR_VERSION == 2 && PHP_VERSION_ID >= 50216) || PHP_VERSION_ID >= 50304) {
				// check trailing slash
				if (substr($path, -1, 1) == '/') {
					// remove it
					$path = substr($path, 0, -1);
				}
			}

			if ($first) {
				return $path;
			}

			return ':' . $path;
		}
		return '';
	}
}
