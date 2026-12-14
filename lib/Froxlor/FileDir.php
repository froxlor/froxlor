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

namespace Froxlor;

use Exception;
use Froxlor\Customer\Customer;
use Froxlor\Database\Database;
use PDO;
use RecursiveCallbackFilterIterator;

class FileDir
{
	/**
	 * Runs the given callback with the effective user/group of a (customer-)user if we are root.
	 * To be used whenever something has to be written into a directory the customer has
	 * write-access to: whatever the customer places there (symlinks, swapped folders), it
	 * cannot be used to get more access than the customer itself already has.
	 *
	 * @param int $uid
	 * @param int $gid
	 * @param callable $callback
	 *
	 * @return mixed result of the callback
	 * @throws Exception
	 */
	public static function runAsUser(int $uid, int $gid, callable $callback)
	{
		$switch_user = function_exists('posix_geteuid') && posix_geteuid() === 0 && $uid > 0 && $gid > 0;
		$switch_groups = false;
		if ($switch_user) {
			// also drop the supplementary groups of root if both users are known to the system
			$user = posix_getpwuid($uid);
			$root = posix_getpwuid(0);
			$switch_groups = !empty($user['name']) && !empty($root['name']) && posix_initgroups($user['name'], $gid);
			if (!posix_setegid($gid) || !posix_seteuid($uid)) {
				posix_seteuid(0);
				posix_setegid(0);
				if ($switch_groups) {
					posix_initgroups($root['name'], 0);
				}
				throw new Exception("Unable to switch to user " . $uid . ":" . $gid);
			}
		}
		try {
			return $callback();
		} finally {
			if ($switch_user) {
				posix_seteuid(0);
				posix_setegid(0);
				if ($switch_groups) {
					posix_initgroups($root['name'], 0);
				}
				clearstatcache(true);
			}
		}
	}

	/**
	 * Copies a file into a directory the given (customer-)user has write-access to. The copy
	 * is written with the rights of that user to a new temporary file which then replaces the
	 * destination, so a symlink as destination gets replaced and is never followed.
	 *
	 * @param string $source file readable by the current user
	 * @param string $destination
	 * @param int $uid
	 * @param int $gid
	 *
	 * @return bool
	 */
	public static function publishFile(string $source, string $destination, int $uid, int $gid): bool
	{
		$in = @fopen($source, 'rb');
		if ($in === false) {
			return false;
		}
		try {
			return (bool)self::runAsUser($uid, $gid, function () use ($in, $destination) {
				$tmpfile = dirname($destination) . '/.' . basename($destination) . '.' . bin2hex(random_bytes(8));
				// x = O_EXCL, fails if anything (including a symlink) exists with that name
				$out = @fopen($tmpfile, 'xb');
				if ($out === false) {
					return false;
				}
				$copied = stream_copy_to_stream($in, $out);
				fclose($out);
				// rename() replaces a symlink instead of following it
				if ($copied === false || !@rename($tmpfile, $destination)) {
					@unlink($tmpfile);
					return false;
				}
				return true;
			});
		} catch (Exception $e) {
			return false;
		} finally {
			fclose($in);
		}
	}

	/**
	 * Writes a file into a directory another (customer-)user has write-access to. The content
	 * goes to a new temporary file which then replaces the destination, so nothing which is
	 * (or gets) placed at the name of the destination is followed, see publishFile().
	 * Neither owner nor mode are set by name afterwards: the file is created with the
	 * rights of the given user and gets its mode on creation.
	 *
	 * @param string $filename
	 * @param string $content
	 * @param int $mode
	 * @param int $uid owner of the file, 0 to write it as the current user
	 * @param int $gid
	 *
	 * @return bool
	 */
	public static function writeFileAs(string $filename, string $content, int $mode, int $uid = 0, int $gid = 0): bool
	{
		try {
			return (bool)self::runAsUser($uid, $gid, function () use ($filename, $content, $mode) {
				$is_root = !function_exists('posix_geteuid') || posix_geteuid() === 0;
				if ($is_root && ($mode & 0111) != 0) {
					// needs a chmod() by name (see below), never do this privileged
					return false;
				}
				$tmpfile = dirname($filename) . '/.' . basename($filename) . '.' . bin2hex(random_bytes(8));
				$old_umask = umask(~$mode & 0777);
				// x = O_EXCL, fails if anything (including a symlink) exists with that name
				$out = @fopen($tmpfile, 'xb');
				umask($old_umask);
				if ($out === false) {
					return false;
				}
				$written = fwrite($out, $content);
				fclose($out);
				// fopen() never sets the x-bits; we are not privileged here, so a link
				// at that name only leads to what the user could chmod anyway
				$mode_ok = ($mode & 0111) == 0 || @chmod($tmpfile, $mode);
				// rename() replaces a symlink instead of following it
				if ($written !== strlen($content) || !$mode_ok || !@rename($tmpfile, $filename)) {
					@unlink($tmpfile);
					return false;
				}
				return true;
			});
		} catch (Exception $e) {
			return false;
		}
	}

	/**
	 * Copies all regular files of a directory (recursively) into a directory the given
	 * (customer-)user has write-access to, see publishFile()
	 *
	 * @param string $sourcedir
	 * @param string $destinationdir
	 * @param int $uid
	 * @param int $gid
	 * @param int $modified_since only files changed at or after this timestamp
	 * @param callable|null $filter gets the filename, return false to skip it
	 *
	 * @return void
	 */
	public static function publishDir(string $sourcedir, string $destinationdir, int $uid, int $gid, int $modified_since = 0, ?callable $filter = null): void
	{
		$sourcedir = rtrim($sourcedir, '/');
		$destinationdir = rtrim($destinationdir, '/');
		$entries = @scandir($sourcedir);
		if ($entries === false) {
			return;
		}
		try {
			self::runAsUser($uid, $gid, function () use ($destinationdir) {
				if (!is_dir($destinationdir)) {
					@mkdir($destinationdir, 0755, true);
				}
			});
		} catch (Exception $e) {
			return;
		}
		foreach ($entries as $entry) {
			$source = $sourcedir . '/' . $entry;
			if ($entry == '.' || $entry == '..' || is_link($source)) {
				continue;
			}
			if (is_dir($source)) {
				self::publishDir($source, $destinationdir . '/' . $entry, $uid, $gid, $modified_since, $filter);
			} elseif (is_file($source) && filemtime($source) >= $modified_since && ($filter === null || $filter($entry) !== false)) {
				self::publishFile($source, $destinationdir . '/' . $entry, $uid, $gid);
			}
		}
	}

	/**
	 * Creates a directory below a users homedir and sets all directories,
	 * which had to be created below with correct Owner/Group
	 * (Copied from cron_tasks.php:rev1189 as we'll need this more often in future)
	 *
	 * @param string $homeDir The homedir of the user
	 * @param string $dirToCreate The dir which should be created
	 * @param int $uid The uid of the user
	 * @param int $gid The gid of the user
	 * @param bool $placeindex Place standard-index.html into the new folder
	 * @param bool $allow_notwithinhomedir Allow creating a directory out of the customers docroot
	 *
	 * @return bool true if everything went okay, false if something went wrong
	 * @throws Exception
	 */
	public static function mkDirWithCorrectOwnership(
		string $homeDir,
		string $dirToCreate,
		int    $uid,
		int    $gid,
		bool   $placeindex = false,
		bool   $allow_notwithinhomedir = false
	): bool
	{
		if ($homeDir != '' && $dirToCreate != '') {
			$homeDir = self::makeCorrectDir($homeDir);
			$dirToCreate = self::makeCorrectDir($dirToCreate);

			if (substr($dirToCreate, 0, strlen($homeDir)) == $homeDir) {
				$subdir = substr($dirToCreate, strlen($homeDir) - 1);
				$within_homedir = true;
			} else {
				$subdir = $dirToCreate;
				$within_homedir = false;
			}

			$subdir = self::makeCorrectDir($subdir);
			$subdirs = [];

			if ($within_homedir || !$allow_notwithinhomedir) {
				$subdirlen = strlen($subdir);
				$offset = 0;

				while ($offset < $subdirlen) {
					$offset = strpos($subdir, '/', $offset);
					$subdirelem = substr($subdir, 0, $offset);
					$offset++;
					array_push($subdirs, self::makeCorrectDir($homeDir . $subdirelem));
				}
			} else {
				array_push($subdirs, $dirToCreate);
			}

			$subdirs = array_unique($subdirs);
			sort($subdirs);
			foreach ($subdirs as $sdir) {
				if (!is_dir($sdir)) {
					// re-validate right before mkdir/chown: a customer-controlled path
					// component could have been swapped for a symlink after $dirToCreate was
					// first stored/validated. Skip only this component if it now escapes
					// $homeDir - do not touch it, do not abort sibling directories.
					if ($within_homedir) {
						try {
							$sdir = self::makeCorrectDir($sdir, $homeDir);
						} catch (Exception $e) {
							FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'mkDirWithCorrectOwnership: "' . $sdir . '" is unsafe, skipping mkdir/chown: ' . $e->getMessage());
							continue;
						}
					} else {
						$sdir = self::makeCorrectDir($sdir);
					}

					// The customer can swap any component of this path for a symlink at any
					// time, so the checks above can be outdated by the time root acts on it.
					// Keep every step as race-tolerant as possible:
					// - plain mkdir (no -p) for everything below the homedir, so we only ever
					//   chown a directory that *we* just created - if something already exists
					//   there (e.g. a swapped-in symlink to an existing directory) mkdir fails
					//   and we leave it alone
					// - verify where the new directory really ended up before chown'ing it
					// - chown -h without trailing slash: never dereference a symlink at the
					//   last component, neither the operand nor anything found while recursing
					$mkdir_status = 1;
					if ($within_homedir && $sdir !== $homeDir) {
						self::safe_exec('mkdir -- ' . escapeshellarg(rtrim($sdir, '/')), $mkdir_status);
					} else {
						self::safe_exec('mkdir -p -- ' . escapeshellarg(rtrim($sdir, '/')), $mkdir_status);
					}
					if ($mkdir_status !== 0) {
						FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'mkDirWithCorrectOwnership: could not create "' . $sdir . '", skipping chown');
						continue;
					}
					$target = rtrim($sdir, '/');
					if ($within_homedir) {
						$real_target = realpath($target);
						$real_home = realpath($homeDir);
						if ($real_target === false || $real_home === false || strpos($real_target . '/', rtrim($real_home, '/') . '/') !== 0) {
							FroxlorLogger::getInstanceOf()->logAction(FroxlorLogger::CRON_ACTION, LOG_ERR, 'mkDirWithCorrectOwnership: "' . $sdir . '" ended up outside of "' . $homeDir . '", skipping chown');
							continue;
						}
						// from here on only use the resolved path
						$target = $real_target;
					}
					self::safe_exec('chown -hR ' . (int)$uid . ':' . (int)$gid . ' -- ' . escapeshellarg($target));
					// place index - after the chown and with the rights of the user: the new
					// directory could be moved away and replaced by a link at any time
					if ($placeindex) {
						$loginname = Customer::getLoginNameByUid($uid);
						if ($loginname !== false) {
							self::storeDefaultIndex($loginname, $target . '/', null, false, (int)$uid, (int)$gid);
						}
					}
				}
			}
			return true;
		}
		return false;
	}

	/**
	 * Returns a correct/secure dirname, means to add slashes at the beginning and at the end if there weren't
	 * some. If $fixes_homedir is specified,
	 *
	 *
	 * @param string $dir the path to correct
	 *
	 * @return string the corrected path
	 * @throws Exception
	 */
	public static function makeCorrectDir(string $dir, string $fixed_homedir = ""): string
	{
		if (strlen($dir) > 0) {
			$dir = trim($dir);
			if (substr($dir, -1, 1) != '/') {
				$dir .= '/';
			}
			if (substr($dir, 0, 1) != '/') {
				$dir = '/' . $dir;
			}

			// if given, check that the target path is within the $fixed_homedir
			// by checking each folder for being a symlink and whether it targets
			// the customers homedir or points outside of it
			if (!empty($fixed_homedir)) {
				// validate exactly what we return (bad characters are stripped by makeSecurePath(),
				// so 'st:ep' would otherwise be checked as 'st:ep' but returned as 'step') and
				// normalize the homedir the same way - the offset below relies on it
				$fixed_homedir = rtrim(self::makeSecurePath($fixed_homedir), '/') . '/';
				$dir_to_check = self::makeSecurePath($dir);
				// check for the path to be within the given homedir
				if (substr($dir_to_check, 0, strlen($fixed_homedir)) != $fixed_homedir) {
					throw new Exception("Target path not within the required customer home directory");
				}
				self::checkSymlinksWithinHomedir($dir_to_check, $fixed_homedir);
			}

			return self::makeSecurePath($dir);
		}
		throw new Exception("Cannot validate directory in " . __FUNCTION__ . " which is very dangerous.");
	}

	/**
	 * Checks every component of $path below $fixed_homedir for being a symlink and whether
	 * it (completely resolved) points outside of the homedir
	 *
	 * @param string $path normalized path, has to start with $fixed_homedir
	 * @param string $fixed_homedir normalized homedir with trailing slash
	 *
	 * @return void
	 * @throws Exception
	 */
	private static function checkSymlinksWithinHomedir(string $path, string $fixed_homedir): void
	{
		clearstatcache(true);
		// makeSecurePath() escapes spaces: shell-consumers get this as literal backslash,
		// config-files as space, so whichever of the two exists has to be safe
		$unescaped_path = str_replace('\\ ', ' ', $path);
		if ($unescaped_path !== $path) {
			self::checkSymlinksWithinHomedir($unescaped_path, str_replace('\\ ', ' ', $fixed_homedir));
		}
		// the homedir itself may legitimately be reached via a symlink (e.g. data-disk)
		$real_homedir = rtrim(self::resolveSymlinks($fixed_homedir), '/') . '/';
		$check_path = substr($fixed_homedir, 0, -1);
		foreach (explode('/', substr($path, strlen($fixed_homedir))) as $sub_path) {
			if ($sub_path === '') {
				continue;
			}
			$check_path .= '/' . $sub_path;
			if (is_link($check_path)) {
				$real_path = rtrim(self::resolveSymlinks($check_path), '/') . '/';
				if (substr($real_path, 0, strlen($real_homedir)) != $real_homedir) {
					throw new Exception("Found symlink pointing outside of customer home directory: " . substr($check_path, strlen($fixed_homedir)));
				}
			}
		}
	}

	/**
	 * Resolves all symlinks of a path, following chains and links in the targets of other
	 * links just like the kernel does. Unlike realpath() this also works for paths which
	 * don't exist (yet), e.g. dangling links that can be completed later on.
	 *
	 * @param string $path absolute path
	 *
	 * @return string the resolved path
	 * @throws Exception
	 */
	private static function resolveSymlinks(string $path): string
	{
		$pending = explode('/', $path);
		$resolved = '';
		$links_followed = 0;
		while (!empty($pending)) {
			$part = array_shift($pending);
			if ($part === '' || $part === '.') {
				continue;
			}
			if ($part === '..') {
				$resolved = substr($resolved, 0, (int)strrpos($resolved, '/'));
				continue;
			}
			$candidate = $resolved . '/' . $part;
			if (!is_link($candidate)) {
				$resolved = $candidate;
				continue;
			}
			$target = readlink($candidate);
			// same limit as the linux kernel, also catches symlink loops
			if ($target === false || ++$links_followed > 40) {
				throw new Exception("Could not resolve symlink: " . $candidate);
			}
			if (substr($target, 0, 1) == '/') {
				$resolved = '';
			}
			$pending = array_merge(explode('/', $target), $pending);
		}
		return $resolved === '' ? '/' : $resolved;
	}

	/**
	 * Function which returns a secure path, means to remove all multiple dots and slashes
	 *
	 * @param string $path the path to secure
	 *
	 * @return string the corrected path
	 */
	public static function makeSecurePath(string $path): string
	{
		// check for bad characters, some are allowed with escaping,
		// but we generally don't want them in our directory-names,
		// thx to aaronmueller for this snippet
		$badchars = [
			':',
			';',
			'|',
			'&',
			'>',
			'<',
			'`',
			'$',
			'~',
			'?',
			"\0",
			"\n",
			"\r",
			"\t",
			"\f"
		];
		foreach ($badchars as $bc) {
			$path = str_replace($bc, "", $path);
		}

		$search = [
			'#/+#',
			'#\.+#'
		];
		$replace = [
			'/',
			'.'
		];
		$path = preg_replace($search, $replace, $path);
		// don't just replace a space with an escaped space
		// it might be escaped already
		$path = str_replace("\ ", " ", $path);
		$path = str_replace(" ", "\ ", $path);

		return $path;
	}

	/**
	 * Wrapper around the exec command.
	 *
	 * @param string $exec_string command to be executed
	 * @param mixed $return_value referenced variable where the output is stored
	 * @param ?array $allowedChars optional array of allowed characters in path/command
	 *
	 * @return array result of exec()
	 */
	public static function safe_exec(string $exec_string, &$return_value = false, $allowedChars = null)
	{
		$disallowed = [
			';',
			'|',
			'&',
			'>',
			'<',
			'`',
			'$',
			'~',
			'?'
		];

		$acheck = false;
		if ($allowedChars != null && is_array($allowedChars) && count($allowedChars) > 0) {
			$acheck = true;
		}

		foreach ($disallowed as $dc) {
			if ($acheck && in_array($dc, $allowedChars)) {
				continue;
			}
			// check for bad signs in execute command
			if (stristr($exec_string, $dc)) {
				die("SECURITY CHECK FAILED!\nThe execute string '" . $exec_string . "' is a possible security risk!\nPlease check your whole server for security problems by hand!\n");
			}
		}

		// execute the command and return output
		$return = [];

		// -------------------------------------------------------------------------------
		if ($return_value == false) {
			exec($exec_string, $return);
		} else {
			exec($exec_string, $return, $return_value);
		}

		return $return;
	}

	/**
	 * Read unconfigured-domain template from database if exists or fallback to default
	 *
	 * @param string $servername
	 *
	 * @return string
	 * @throws Exception
	 */
	public static function getUnknownDomainTemplate(string $servername = "")
	{
		$result_stmt = Database::prepare("
			SELECT * FROM `" . TABLE_PANEL_TEMPLATES . "` WHERE `templategroup` = 'files' AND `varname` = 'unconfigured_html'
		");
		Database::pexecute($result_stmt);
		if (Database::num_rows() > 0) {
			$template = $result_stmt->fetch(PDO::FETCH_ASSOC);
			$replace_arr = [
				'SERVERNAME' => $servername,
			];
			$tpl_content = PhpHelper::replaceVariables($template['value'], $replace_arr);
			$tpl_ext = $template['file_extension'];
		} else {
			$tpl_ext = 'html';
			$unconfiguredPath = FileDir::makeCorrectFile(Froxlor::getInstallDir() . '/templates/misc/unconfigured/index.html');
			if (file_exists($unconfiguredPath)) {
				$tpl_content = file_get_contents($unconfiguredPath);
			} else {
				$tpl_content = lng('admin.templates.unconfigured_content_fallback');
			}
		}
		$redirect_file = FileDir::makeCorrectFile(Froxlor::getInstallDir() . '/notice.' . $tpl_ext);
		file_put_contents($redirect_file, $tpl_content);
		return basename($redirect_file);
	}

	/**
	 * store the default index-file in a given destination folder
	 *
	 * @param string $loginname customers loginname
	 * @param string $destination path where to create the file
	 * @param object $logger FroxlorLogger object
	 * @param bool $force force creation whatever the settings say (needed for task #2, create new user)
	 * @param int $uid if given (with $gid), the file is written with the rights of that user, to be used
	 *                 whenever the destination is (or is below) a directory the customer can write to
	 * @param int $gid
	 *
	 * @return void
	 * @throws Exception
	 */
	public static function storeDefaultIndex(
		string $loginname,
		string $destination,
		       $logger = null,
		bool   $force = false,
		int    $uid = 0,
		int    $gid = 0
	)
	{
		if ($force || (int)Settings::Get('system.store_index_file_subs') == 1) {
			$result_stmt = Database::prepare("
			SELECT `t`.`value`, `t`.`file_extension`, `c`.`email` AS `customer_email`, `a`.`email` AS `admin_email`, `c`.`loginname` AS `customer_login`, `a`.`loginname` AS `admin_login`
			FROM `" . TABLE_PANEL_CUSTOMERS . "` AS `c` INNER JOIN `" . TABLE_PANEL_ADMINS . "` AS `a`
			ON `c`.`adminid` = `a`.`adminid`
			INNER JOIN `" . TABLE_PANEL_TEMPLATES . "` AS `t`
			ON `a`.`adminid` = `t`.`adminid`
			WHERE `varname` = 'index_html' AND `c`.`loginname` = :loginname");
			Database::pexecute($result_stmt, [
				'loginname' => $loginname
			]);

			if (Database::num_rows() > 0) {
				$template = $result_stmt->fetch(PDO::FETCH_ASSOC);

				$replace_arr = [
					'SERVERNAME' => Settings::Get('system.hostname'),
					'CUSTOMER' => $template['customer_login'],
					'ADMIN' => $template['admin_login'],
					'CUSTOMER_EMAIL' => $template['customer_email'],
					'ADMIN_EMAIL' => $template['admin_email']
				];

				// replaceVariables
				$htmlcontent = PhpHelper::replaceVariables($template['value'], $replace_arr);
				$indexhtmlpath = self::makeCorrectFile($destination . '/index.' . $template['file_extension']);
				if ($uid > 0 && $gid > 0) {
					if (!self::writeFileAs($indexhtmlpath, $htmlcontent, 0644, $uid, $gid) && $logger !== null) {
						$logger->logAction(FroxlorLogger::CRON_ACTION, LOG_WARNING, 'Unable to write ' . escapeshellarg($indexhtmlpath));
					}
				} else {
					$index_html_handler = fopen($indexhtmlpath, 'w');
					fwrite($index_html_handler, $htmlcontent);
					fclose($index_html_handler);
				}
				if ($logger !== null) {
					$logger->logAction(
						FroxlorLogger::CRON_ACTION,
						LOG_NOTICE,
						'Creating \'index.' . $template['file_extension'] . '\' for Customer \'' . $template['customer_login'] . '\' based on template in directory ' . escapeshellarg($indexhtmlpath)
					);
				}
			} else {
				$destination = self::makeCorrectDir($destination);
				if ($logger !== null) {
					$logger->logAction(
						FroxlorLogger::CRON_ACTION,
						LOG_NOTICE,
						'Running: cp -a ' . Froxlor::getInstallDir() . '/templates/misc/standardcustomer/* ' . escapeshellarg($destination)
					);
				}
				if ($uid > 0 && $gid > 0) {
					self::publishDir(Froxlor::getInstallDir() . '/templates/misc/standardcustomer/', $destination, $uid, $gid);
				} else {
					self::safe_exec('cp -a ' . Froxlor::getInstallDir() . '/templates/misc/standardcustomer/* ' . escapeshellarg($destination));
				}
			}
		}
	}

	/**
	 * Function which returns a correct filename, means to add a slash at the beginning if there wasn't one
	 *
	 * @param string $filename the filename
	 * @param string $fixed_homedir whether to check that the given file is within the fixed home-directory
	 *
	 * @return string the corrected filename
	 * @throws Exception
	 */
	public static function makeCorrectFile(string $filename, string $fixed_homedir = ""): string
	{
		if (trim($filename) == '') {
			$error = 'Given filename for function ' . __FUNCTION__ . ' is empty.' . "\n";
			$error .= 'This is very dangerous and should not happen.' . "\n";
			$error .= 'Please inform the Froxlor team about this issue so they can fix it.';
			echo $error;
			// so we can see WHERE this happened
			debug_print_backtrace();
			die();
		}

		if (substr($filename, 0, 1) != '/') {
			$filename = '/' . $filename;
		}

		$filename = FileDir::makeCorrectDir(dirname($filename)) . '/' . basename($filename);

		// if given, check that the target file is within the $fixed_homedir
		// by checking each folder and the file for being a symlink and whether it targets
		// the customers homedir or points outside of it
		if (!empty($fixed_homedir)) {
			// see makeCorrectDir(): validate exactly what we return. This includes the file itself
			// being a symlink - only validate where it points to, but keep returning the path of
			// the link (callers like 'ln -fTs' or unlink() need the link itself, not its target)
			$fixed_homedir = rtrim(self::makeSecurePath(self::makeCorrectDir($fixed_homedir)), '/') . '/';
			$filename_to_check = self::makeSecurePath($filename);
			// check for the path to be within the given homedir
			if (substr($filename_to_check, 0, strlen($fixed_homedir)) != $fixed_homedir) {
				throw new Exception("Target path/file not within the required customer home directory");
			}
			self::checkSymlinksWithinHomedir($filename_to_check, $fixed_homedir);
		}

		return self::makeSecurePath($filename);
	}

	/**
	 * checks a directory against disallowed paths which could
	 * lead to a damaged system if you use them
	 *
	 * @param string|null $path
	 *
	 * @return bool
	 * @throws Exception
	 */
	public static function checkDisallowedPaths(string $path): bool
	{
		/*
		 * disallow base-directories and /
		 */
		$disallowed_values = [
			"/",
			"/bin/",
			"/boot/",
			"/dev/",
			"/etc/",
			"/home/",
			"/lib/",
			"/lib32/",
			"/lib64/",
			"/opt/",
			"/proc/",
			"/root/",
			"/run/",
			"/sbin/",
			"/sys/",
			"/tmp/",
			"/usr/",
			"/var/"
		];

		$path = self::makeCorrectDir($path);

		// check if it's a disallowed path
		if (in_array($path, $disallowed_values)) {
			return false;
		}
		return true;
	}

	/**
	 * Function which returns a correct destination for Postfix Virtual Table
	 *
	 * @param string $destination The destinations
	 *
	 * @return string the corrected destinations
	 */
	public static function makeCorrectDestination(string $destination): string
	{
		$search = '/ +/';
		$replace = ' ';
		$destination = preg_replace($search, $replace, $destination);

		if (substr($destination, 0, 1) == ' ') {
			$destination = substr($destination, 1);
		}

		if (substr($destination, -1, 1) == ' ') {
			$destination = substr($destination, 0, strlen($destination) - 1);
		}

		return $destination;
	}

	/**
	 * Returns a valid html tag for the chosen $fieldType for paths
	 *
	 * @param string $path The path to start searching in
	 * @param int $uid The uid which must match the found directories
	 * @param int $gid The gid which must match the found directories
	 * @param string $value the value for the input-field
	 * @param bool $dom
	 *
	 * @return array
	 *
	 * @throws Exception
	 * @author Manuel Bernhardt <manuel.bernhardt@syscp.de>
	 * @author Martin Burchert <martin.burchert@syscp.de>
	 */
	public static function makePathfield(string $path, int $uid, int $gid, string $value = '', bool $dom = false): array
	{
		$value = str_replace($path, '', $value);
		$field = [];

		// path is given without starting slash
		// but dirList holds the paths with starting slash,
		// so we just add one here to get the correct
		// default path selected, #225
		if (substr($value, 0, 1) != '/' && !$dom) {
			$value = '/' . $value;
		}

		$fieldType = strtolower(Settings::Get('panel.pathedit'));

		if ($fieldType == 'manual') {
			$field = [
				'type' => 'text',
				'value' => htmlspecialchars($value)
			];
		} elseif ($fieldType == 'dropdown') {
			$dirList = self::findDirs($path, $uid, $gid);
			natcasesort($dirList);

			if (sizeof($dirList) > 0) {
				$_field = [];
				foreach ($dirList as $dir) {
					if (strpos($dir, $path) === 0) {
						$dir = substr($dir, strlen($path));
						// docroot cut off of current directory == empty -> directory is the docroot
						if (empty($dir)) {
							$dir = '/';
						}
						$dir = self::makeCorrectDir($dir);
					}
					$_field[$dir] = $dir;
				}
				$field = [
					'type' => 'select',
					'select_var' => $_field,
					'selected' => $value,
					'value' => $value
				];
			} else {
				$field = [
					'type' => 'hidden',
					'value' => '/',
					'note' => lng('panel.dirsmissing')
				];
			}
		}

		return $field;
	}

	/**
	 * Returns an array of found directories
	 *
	 * This function checks every found directory if they match either $uid or $gid, if they do
	 * the found directory is valid. It uses recursive-iterators to find subdirectories.
	 *
	 * @param string $path the path to start searching in
	 * @param int $uid the uid which must match the found directories
	 * @param int $gid the gid which must match the found directories
	 *
	 * @return array Array of found valid paths
	 * @throws Exception
	 */
	private static function findDirs(string $path, int $uid, int $gid): array
	{
		$_fileList = [];
		$path = self::makeCorrectDir($path);

		// valid directory?
		if (is_dir($path)) {
			// Will exclude everything under these directories
			$exclude = [
				'awstats',
				'webalizer',
				'goaccess'
			];

			/**
			 *
			 * @param SplFileInfo $file
			 * @param mixed $key
			 * @param RecursiveCallbackFilterIterator $iterator
			 * @return bool True if you need to recurse or if the item is acceptable
			 */
			$filter = function ($file, $key, $iterator) use ($exclude) {
				if (in_array($file->getFilename(), $exclude)) {
					return false;
				} elseif (substr($file->getFilename(), 0, 1) == '.') {
					// also hide hidden folders
					return false;
				}
				return true;
			};

			// create RecursiveIteratorIterator
			$its = new \RecursiveIteratorIterator(
				new \RecursiveCallbackFilterIterator(
					new \RecursiveDirectoryIterator($path, \RecursiveDirectoryIterator::SKIP_DOTS),
					$filter
				),
				\RecursiveIteratorIterator::SELF_FIRST,
				\RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			// we can limit the recursion-depth, but will it be helpful or
			// will people start asking "why do I only see 2 subdirectories, i want to use /a/b/c"
			// let's keep this in mind and see whether it will be useful
			$its->setMaxDepth(2);

			// check every file
			foreach ($its as $fullFileName => $it) {
				if ($it->isDir() && (fileowner($fullFileName) == $uid || filegroup($fullFileName) == $gid)) {
					$_fileList[] = self::makeCorrectDir($fullFileName);
				}
			}
			$_fileList[] = $path;
		}

		return array_unique($_fileList);
	}

	/**
	 * set the immutable flag for a file
	 *
	 * @param string $filename the file to set the flag for
	 *
	 * @return void
	 */
	public static function setImmutable(string $filename)
	{
		self::safe_exec(self::getImmutableFunction(false) . escapeshellarg($filename));
	}

	/**
	 * internal function to check whether
	 * to use chattr (Linux) or chflags (FreeBSD)
	 *
	 * @param bool $remove whether to use +i|schg (false) or -i|noschg (true)
	 *
	 * @return string functionname + parameter (not the file)
	 */
	private static function getImmutableFunction(bool $remove = false): string
	{
		if (self::isFreeBSD()) {
			// FreeBSD style
			// -h: do not follow symlinks (chattr never does)
			return 'chflags -h ' . (($remove === true) ? 'noschg ' : 'schg ');
		} else {
			// Linux style
			return 'chattr ' . (($remove === true) ? '-i ' : '+i ');
		}
	}

	/**
	 * check if the system is FreeBSD (if exact)
	 * or BSD-based (NetBSD, OpenBSD, etc.
	 * if exact = false [default])
	 *
	 * @param bool $exact whether to check explicitly for FreeBSD or *BSD
	 *
	 * @return bool
	 */
	public static function isFreeBSD(bool $exact = false): bool
	{
		if (($exact && PHP_OS == 'FreeBSD') || (!$exact && stristr(PHP_OS, 'BSD'))) {
			return true;
		}
		return false;
	}

	/**
	 * removes the immutable flag for a file
	 *
	 * @param string $filename the file to set the flag for
	 *
	 * @return void
	 */
	public static function removeImmutable(string $filename)
	{
		FileDir::safe_exec(self::getImmutableFunction(true) . escapeshellarg($filename));
	}

	/**
	 *
	 * @return array|false
	 */
	public static function getFilesystemQuota()
	{
		// enabled at all?
		if (Settings::Get('system.diskquota_enabled')) {
			// set linux defaults
			$repquota_params = "-np";
			// $quota_line_regex = "/^#([0-9]+)\s*[+-]{2}\s*(\d+)\s*(\d+)\s*(\d+)\s*(\d+)\s*(\d+)\s*(\d+)\s*(\d+)\s*(\d+)/i";
			$quota_line_regex = "/^#([0-9]+)\s+[+-]{2}\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/i";

			// check for freebsd - which needs other values
			if (self::isFreeBSD()) {
				$repquota_params = "-nu";
				$quota_line_regex = "/^([0-9]+)\s+[+-]{2}\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)/i";
			}

			// Fetch all quota in the desired partition
			$repquota = [];
			exec(
				Settings::Get('system.diskquota_repquota_path') . " " . $repquota_params . " " . escapeshellarg(Settings::Get('system.diskquota_customer_partition')),
				$repquota
			);

			$usedquota = [];
			foreach ($repquota as $tmpquota) {
				$matches = null;
				// Let's see if the line matches a quota - line
				if (preg_match($quota_line_regex, $tmpquota, $matches)) {
					// It matches - put it into an array with userid as key (for easy lookup later)
					$usedquota[$matches[1]] = [
						'block' => [
							'used' => $matches[2],
							'soft' => $matches[3],
							'hard' => $matches[4],
							'grace' => (self::isFreeBSD() ? '0' : $matches[5])
						],
						'file' => [
							'used' => $matches[6],
							'soft' => $matches[7],
							'hard' => $matches[8],
							'grace' => (self::isFreeBSD() ? '0' : $matches[9])
						]
					];
				}
			}

			return $usedquota;
		}
		return false;
	}
}
