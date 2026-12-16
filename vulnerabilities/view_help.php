<?php

define( 'DVWA_WEB_PAGE_TO_ROOT', '../' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';

dvwaPageStartup( array( 'authenticated' ) );

$page = dvwaPageNewGrab();
$page[ 'title' ] = 'Help' . $page[ 'title_separator' ].$page[ 'title' ];

if (array_key_exists ("id", $_GET) &&
	array_key_exists ("security", $_GET) &&
	array_key_exists ("locale", $_GET)) {
	switch ($_GET['id']) {
		case 'ai':            $safe_id = 'ai'; break;
		case 'api':           $safe_id = 'api'; break;
		case 'authbypass':    $safe_id = 'authbypass'; break;
		case 'bac':           $safe_id = 'bac'; break;
		case 'brute':         $safe_id = 'brute'; break;
		case 'captcha':       $safe_id = 'captcha'; break;
		case 'cryptography':  $safe_id = 'cryptography'; break;
		case 'csp':           $safe_id = 'csp'; break;
		case 'csrf':          $safe_id = 'csrf'; break;
		case 'exec':          $safe_id = 'exec'; break;
		case 'fi':            $safe_id = 'fi'; break;
		case 'javascript':    $safe_id = 'javascript'; break;
		case 'open_redirect': $safe_id = 'open_redirect'; break;
		case 'sqli':          $safe_id = 'sqli'; break;
		case 'sqli_blind':    $safe_id = 'sqli_blind'; break;
		case 'upload':        $safe_id = 'upload'; break;
		case 'weak_id':       $safe_id = 'weak_id'; break;
		case 'xss_d':         $safe_id = 'xss_d'; break;
		case 'xss_r':         $safe_id = 'xss_r'; break;
		case 'xss_s':         $safe_id = 'xss_s'; break;
		default:              $safe_id = null; break;
	}

	switch ($_GET['locale']) {
		case 'zh': $help_filename = 'help.zh.php'; break;
		case 'en':
		default:   $help_filename = 'help.php'; break;
	}

	if ($safe_id !== null) {
		$help_path = DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$safe_id}/help/{$help_filename}";
		if (!file_exists($help_path)) {
			$help_path = DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$safe_id}/help/help.php";
		}
		ob_start();
		if (file_exists($help_path)) {
			include $help_path;
		} else {
			echo "<p>Not Found</p>";
		}
		$help = ob_get_contents();
		ob_end_clean();
	} else {
		$help = "<p>Not Found</p>";
	}
} else {
	$help = "<p>Not Found</p>";
}

$page[ 'body' ] .= "
<script src='/vulnerabilities/help.js'></script>
<link rel='stylesheet' type='text/css' href='/vulnerabilities/help.css' />

<div class=\"body_padded\">
	{$help}
</div>\n";

dvwaHelpHtmlEcho( $page );

?>
