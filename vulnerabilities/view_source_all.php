<?php

define('DVWA_WEB_PAGE_TO_ROOT', '../');
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';

dvwaPageStartup(array('authenticated'));

$page = dvwaPageNewGrab();
$page['title'] = 'Source' . $page['title_separator'] . $page['title'];

if (array_key_exists("id", $_GET)) {
	$id = (string)$_GET['id'];

	$safe_id = null;
	switch ($id) {
		case "javascript":
			$safe_id = 'javascript';
			$vuln = 'JavaScript';
			break;
		case "fi":
			$safe_id = 'fi';
			$vuln = 'File Inclusion';
			break;
		case "brute":
			$safe_id = 'brute';
			$vuln = 'Brute Force';
			break;
		case "csrf":
			$safe_id = 'csrf';
			$vuln = 'CSRF';
			break;
		case "exec":
			$safe_id = 'exec';
			$vuln = 'Command Injection';
			break;
		case "sqli":
			$safe_id = 'sqli';
			$vuln = 'SQL Injection';
			break;
		case "sqli_blind":
			$safe_id = 'sqli_blind';
			$vuln = 'SQL Injection (Blind)';
			break;
		case "upload":
			$safe_id = 'upload';
			$vuln = 'File Upload';
			break;
		case "xss_r":
			$safe_id = 'xss_r';
			$vuln = 'Reflected XSS';
			break;
		case "xss_s":
			$safe_id = 'xss_s';
			$vuln = 'Stored XSS';
			break;
		case "xss_d":
			$safe_id = 'xss_d';
			$vuln = 'DOM Based XSS';
			break;
		case "weak_id":
			$safe_id = 'weak_id';
			$vuln = 'Weak Session IDs';
			break;
		case "authbypass":
			$safe_id = 'authbypass';
			$vuln = 'Authorisation Bypass';
			break;
		case "open_redirect":
			$safe_id = 'open_redirect';
			$vuln = 'Open HTTP Redirect';
			break;
		case "bac":
			$safe_id = 'bac';
			$vuln = 'Vulnerability: Broken Access Control';
			break;
		case "ai":
			$safe_id = 'ai';
			$vuln = 'Vulnerability: AI Assistant';
			break;
		case "api":
			$safe_id = 'api';
			$vuln = 'API';
			break;
		case "captcha":
			$safe_id = 'captcha';
			$vuln = 'Insecure CAPTCHA';
			break;
		case "cryptography":
			$safe_id = 'cryptography';
			$vuln = 'Cryptography';
			break;
		case "csp":
			$safe_id = 'csp';
			$vuln = 'Content Security Policy (CSP) Bypass';
			break;
		default:
			$vuln = "Unknown Vulnerability";
	}

	if ($safe_id === null) {
		$page['body'] = "<p>Not found</p>";
	} else {
		$lowsrc = @file_get_contents(__DIR__ . "/{$safe_id}/source/low.php");
		$lowsrc = str_replace(array('$html .='), array('echo'), (string)$lowsrc);
		$lowsrc = highlight_string($lowsrc, true);

		$medsrc = @file_get_contents(__DIR__ . "/{$safe_id}/source/medium.php");
		$medsrc = str_replace(array('$html .='), array('echo'), (string)$medsrc);
		$medsrc = highlight_string($medsrc, true);

		$highsrc = @file_get_contents(__DIR__ . "/{$safe_id}/source/high.php");
		$highsrc = str_replace(array('$html .='), array('echo'), (string)$highsrc);
		$highsrc = highlight_string($highsrc, true);

		$impsrc = @file_get_contents(__DIR__ . "/{$safe_id}/source/impossible.php");
		$impsrc = str_replace(array('$html .='), array('echo'), (string)$impsrc);
		$impsrc = highlight_string($impsrc, true);

		$page['body'] .= "
		<div class=\"body_padded\">
			<h1>{$vuln}</h1>
			<br />

			<h3>Impossible {$vuln} Source</h3>
			<table width='100%' bgcolor='white' style=\"border:2px #C0C0C0 solid\">
				<tr>
					<td><div id=\"code\">{$impsrc}</div></td>
				</tr>
			</table>
			<br />

			<h3>High {$vuln} Source</h3>
			<table width='100%' bgcolor='white' style=\"border:2px #C0C0C0 solid\">
				<tr>
					<td><div id=\"code\">{$highsrc}</div></td>
				</tr>
			</table>
			<br />

			<h3>Medium {$vuln} Source</h3>
			<table width='100%' bgcolor='white' style=\"border:2px #C0C0C0 solid\">
				<tr>
					<td><div id=\"code\">{$medsrc}</div></td>
				</tr>
			</table>
			<br />

			<h3>Low {$vuln} Source</h3>
			<table width='100%' bgcolor='white' style=\"border:2px #C0C0C0 solid\">
				<tr>
					<td><div id=\"code\">{$lowsrc}</div></td>
				</tr>
			</table>
			<br /> <br />

			<form>
				<input type=\"button\" value=\"<-- Back\" onclick=\"history.go(-1);return true;\">
			</form>

		</div>\n";
	}
} else {
	$page['body'] = "<p>Not found</p>";
}

dvwaSourceHtmlEcho($page);

?>