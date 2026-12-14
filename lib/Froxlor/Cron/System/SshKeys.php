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

namespace Froxlor\Cron\System;

use Exception;
use Froxlor\Database\Database;
use Froxlor\FileDir;
use Froxlor\FroxlorLogger;
use Froxlor\Settings;
use PDO;

class SshKeys
{
	/**
	 * @throws \Exception
	 */
	public static function generateFiles(&$cronlog)
	{
		if (intval(Settings::Get('system.allow_customer_shell')) == 0) {
			return;
		}

		// authorized_keys
		$sel_stmt = Database::prepare("
			SELECT id,customerid,username,homedir,uid,gid,shell,login_enabled
			FROM `" . TABLE_FTP_USERS . "`
			ORDER BY uid, LENGTH(username) ASC
		");
		Database::pexecute($sel_stmt);

		// multiple ftp-users of the same customer can share the same homedir (e.g. a
		// sub-account rooted at the customer's documentroot, same as the default user),
		// which means they resolve to the very same authorized_keys file. Group by that
		// resolved path first and process each physical file exactly once with the union
		// of all its users' keys - handling them one ftp-user at a time would have each
		// iteration's removeFroxlorKeys() wipe out the previous iteration's keys, since
		// the froxlor:id= tag only identifies the ssh-key row, not which ftp-user it
		// belongs to
		$groups = [];
		while ($usr = $sel_stmt->fetch(PDO::FETCH_ASSOC)) {
			try {
				$userHomeDir = FileDir::makeCorrectDir($usr['homedir'] . '/.ssh', $usr['homedir']);
				$authkeysfile = FileDir::makeCorrectFile($userHomeDir . '/authorized_keys', $usr['homedir']);
			} catch (Exception $e) {
				$cronlog->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'SshKeys: path for user ' . $usr['username'] . ' is unsafe, skipping: ' . $e->getMessage());
				continue;
			}
			if (!isset($groups[$authkeysfile])) {
				$groups[$authkeysfile] = [
					'users' => [],
					'ftp_user_ids' => [],
					'customerid' => $usr['customerid']
				];
			}
			$groups[$authkeysfile]['users'][] = $usr;
			$groups[$authkeysfile]['ftp_user_ids'][] = $usr['id'];
		}

		foreach ($groups as $authkeysfile => $group) {
			// representative user for logging and uid/gid - both are the same for every
			// ftp-user of a customer, regardless of which one this is
			$usr = $group['users'][0];
			if ((int)$usr['uid'] <= 0 || (int)$usr['gid'] <= 0) {
				$cronlog->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'SshKeys: user ' . $usr['username'] . ' has no valid uid/gid, skipping');
				continue;
			}
			// get keys of every ftp-user sharing this file
			$placeholders = implode(',', array_fill(0, count($group['ftp_user_ids']), '?'));
			$sshkeys_sel_stmt = Database::prepare("
				SELECT `id`, `ssh_pubkey` FROM `" . TABLE_PANEL_USER_SSHKEYS . "` WHERE `ftp_user_id` IN (" . $placeholders . ") AND `customerid` = ?
			");
			Database::pexecute($sshkeys_sel_stmt, array_merge($group['ftp_user_ids'], [$group['customerid']]));
			$sshkeys = $sshkeys_sel_stmt->fetchAll(PDO::FETCH_ASSOC);

			$cronlog->logAction(FroxlorLogger::CRON_ACTION, LOG_NOTICE, 'Updating file ' . $authkeysfile . ' (' . count($sshkeys) . ' ssh-key(s) for user ' . $usr['username'] . ')');
			if (!self::writeAuthorizedKeys($authkeysfile, $sshkeys, (int)$usr['uid'], (int)$usr['gid'])) {
				$cronlog->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, 'SshKeys: unable to update "' . $authkeysfile . '"');
			}
		}
	}

	/**
	 * Rebuilds an authorized_keys file: entries which are not managed by froxlor are kept,
	 * all entries tagged with 'froxlor:id=...' are replaced by the given keys.
	 *
	 * The file is located in the home of the customer who can swap the file, the .ssh folder
	 * or any other part of the path for a symlink at any time. No check can prevent that
	 * from happening right after it, so everything in here (reading too) is done with the
	 * rights of the customer: whatever is placed there, it only leads to what the customer
	 * could read or write anyway. Nothing is chown'ed by name, the file is created by the
	 * user itself and moved into place, see FileDir::writeFileAs().
	 *
	 * @param string $authkeysfile
	 * @param array $sshkeys rows with 'id' and 'ssh_pubkey'
	 * @param int $uid
	 * @param int $gid
	 *
	 * @return bool
	 */
	public static function writeAuthorizedKeys(string $authkeysfile, array $sshkeys, int $uid, int $gid): bool
	{
		if ($uid <= 0 || $gid <= 0) {
			// never as root
			return false;
		}
		try {
			return (bool)FileDir::runAsUser($uid, $gid, function () use ($authkeysfile, $sshkeys) {
				$sshdir = dirname($authkeysfile);
				$current = false;
				if (is_file($authkeysfile)) {
					$current = @file_get_contents($authkeysfile);
					if ($current === false && !is_link($authkeysfile)) {
						// unreadable for its user: do not lose the entries in there
						return false;
					}
				}

				// keep existing entries which are not managed by froxlor
				$lines = [];
				$existing = [];
				if ($current !== false) {
					foreach (preg_split('/\r\n|\r|\n/', $current) as $line) {
						$trim = trim($line);
						if (empty($trim) || preg_match('/\bfroxlor:id=(.+)/', $trim)) {
							continue;
						}
						$lines[] = $line;
						$lineParts = preg_split('/\s+/', $trim, 3);
						if (count($lineParts) >= 2) {
							$existing[] = $lineParts[0] . ' ' . $lineParts[1];
						}
					}
				}

				foreach ($sshkeys as $sshkey) {
					// normalize: algo + base64 part (remove comment)
					$parts = preg_split('/\s+/', trim($sshkey['ssh_pubkey']), 3);
					if (count($parts) < 2) {
						// invalid public key format
						continue;
					}
					$normalized = $parts[0] . ' ' . $parts[1];
					if (in_array($normalized, $existing, true)) {
						// key exists already
						continue;
					}
					$existing[] = $normalized;
					$lines[] = trim($sshkey['ssh_pubkey']) . " froxlor:id=" . $sshkey['id'];
				}

				if (empty($lines)) {
					// nothing left, remove the file (a link gets removed, not its target)
					if (is_file($authkeysfile) || is_link($authkeysfile)) {
						@unlink($authkeysfile);
					}
					return true;
				}

				if (!is_dir($sshdir) && !@mkdir($sshdir, 0700)) {
					return false;
				}
				// we are not privileged here, a link only leads to what the user could chmod anyway
				@chmod($sshdir, 0700);

				$content = implode("\n", $lines) . "\n";
				if ($current === $content && !is_link($authkeysfile)) {
					@chmod($authkeysfile, 0600);
					return true;
				}
				return FileDir::writeFileAs($authkeysfile, $content, 0600);
			});
		} catch (Exception $e) {
			return false;
		}
	}
}
