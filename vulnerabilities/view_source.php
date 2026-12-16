<?php

define( 'DVWA_WEB_PAGE_TO_ROOT', '../' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';

dvwaPageStartup( array( 'authenticated' ) );

$page = dvwaPageNewGrab();
$page[ 'title' ] .= 'Source' . $page[ 'title_separator' ].$page[ 'title' ];

if (array_key_exists ("id", $_GET) && array_key_exists ("security", $_GET)) {
	$safe_id = null;
	switch ($_GET['id']) {
		case "fi" :
			$safe_id = "fi";
			$vuln = 'File Inclusion';
			break;
		case "brute" :
			$safe_id = "brute";
			$vuln = 'Brute Force';
			break;
		case "csrf" :
			$safe_id = "csrf";
			$vuln = 'CSRF';
			break;
		case "exec" :
			$safe_id = "exec";
			$vuln = 'Command Injection';
			break;
		case "sqli" :
			$safe_id = "sqli";
			$vuln = 'SQL Injection';
			break;
		case "sqli_blind" :
			$safe_id = "sqli_blind";
			$vuln = 'SQL Injection (Blind)';
			break;
		case "upload" :
			$safe_id = "upload";
			$vuln = 'File Upload';
			break;
		case "xss_r" :
			$safe_id = "xss_r";
			$vuln = 'Reflected XSS';
			break;
		case "xss_s" :
			$safe_id = "xss_s";
			$vuln = 'Stored XSS';
			break;
		case "xss_d" :
			$safe_id = "xss_d";
			$vuln = 'DOM Based XSS';
			break;
		case "weak_id" :
			$safe_id = "weak_id";
			$vuln = 'Weak Session IDs';
			break;
		case "javascript" :
			$safe_id = "javascript";
			$vuln = 'JavaScript';
			break;
		case "authbypass" :
			$safe_id = "authbypass";
			$vuln = 'Authorisation Bypass';
			break;
		case "open_redirect" :
			$safe_id = "open_redirect";
			$vuln = 'Open HTTP Redirect';
			break;
		case "bac":
			$safe_id = "bac";
			$vuln = 'Vulnerability: Broken Access Control';
			break;
		case "ai":
			$safe_id = "ai";
			$vuln = 'Vulnerability: AI Assistant';
			break;
		case "api":
			$safe_id = "api";
			$vuln = 'API';
			break;
		case "captcha":
			$safe_id = "captcha";
			$vuln = 'Insecure CAPTCHA';
			break;
		case "cryptography":
			$safe_id = "cryptography";
			$vuln = 'Cryptography';
			break;
		case "csp":
			$safe_id = "csp";
			$vuln = 'CSP Bypass';
			break;
		default:
			$safe_id = null;
			$vuln = "Unknown Vulnerability";
	}

	switch ($_GET['security']) {
		case "low":
			$safe_security = "low";
			break;
		case "medium":
			$safe_security = "medium";
			break;
		case "high":
			$safe_security = "high";
			break;
		case "impossible":
			$safe_security = "impossible";
			break;
		default:
			$safe_security = null;
			break;
	}

	if ($safe_id === null || $safe_security === null) {
		$page['body'] = "<p>Not found</p>";
	} else {
		$source = @file_get_contents( DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$safe_id}/source/{$safe_security}.php" );
		$source = str_replace( array( '$html .=' ), array( 'echo' ), $source );

		$js_html = "";
		if (file_exists (DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$safe_id}/source/{$safe_security}.js")) {
			$js_source = @file_get_contents( DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$safe_id}/source/{$safe_security}.js" );
			$js_html = "
			<h2>vulnerabilities/{$safe_id}/source/{$safe_security}.js</h2>
			<div id=\"code\">
				<table width='100%' bgcolor='white' style=\"border:2px #C0C0C0 solid\">
					<tr>
						<td><div id=\"code\">" . highlight_string( $js_source, true ) . "</div></td>
					</tr>
				</table>
			</div>
			";
		}

		$page[ 'body' ] .= "
		<div class=\"body_padded\">
			<h1>{$vuln} Source</h1>

			<h2>vulnerabilities/{$safe_id}/source/{$safe_security}.php</h2>
			<div id=\"code\">
				<table width='100%' bgcolor='white' style=\"border:2px #C0C0C0 solid\">
					<tr>
						<td><div id=\"code\">" . highlight_string( $source, true ) . "</div></td>
					</tr>
				</table>
			</div>
			{$js_html}
			<br /> <br />

			<form>
				<input type=\"button\" value=\"Compare All Levels\" onclick=\"window.location.href='view_source_all.php?id={$safe_id}'\">
			</form>
		</div>\n";
	}
} else {
	$page['body'] = "<p>Not found</p>";
}

dvwaSourceHtmlEcho( $page );

?>
