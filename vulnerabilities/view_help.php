<?php

define( 'DVWA_WEB_PAGE_TO_ROOT', '../' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';

dvwaPageStartup( array( 'authenticated' ) );

$page = dvwaPageNewGrab();
$page[ 'title' ] = 'Help' . $page[ 'title_separator' ].$page[ 'title' ];

if (array_key_exists ("id", $_GET) &&
	array_key_exists ("security", $_GET) &&
	array_key_exists ("locale", $_GET)) {
	$id       = (string)$_GET[ 'id' ];
	$security = (string)$_GET[ 'security' ];
	$locale   = (string)$_GET[ 'locale' ];

	$help = "<p>Not Found</p>";
	if ($locale === 'en') {
		ob_start();
		$found = true;
		switch ($id) {
			case 'ai':
				include __DIR__ . '/ai/help/help.php';
				break;
			case 'api':
				include __DIR__ . '/api/help/help.php';
				break;
			case 'authbypass':
				include __DIR__ . '/authbypass/help/help.php';
				break;
			case 'bac':
				include __DIR__ . '/bac/help/help.php';
				break;
			case 'brute':
				include __DIR__ . '/brute/help/help.php';
				break;
			case 'captcha':
				include __DIR__ . '/captcha/help/help.php';
				break;
			case 'cryptography':
				include __DIR__ . '/cryptography/help/help.php';
				break;
			case 'csp':
				include __DIR__ . '/csp/help/help.php';
				break;
			case 'csrf':
				include __DIR__ . '/csrf/help/help.php';
				break;
			case 'exec':
				include __DIR__ . '/exec/help/help.php';
				break;
			case 'fi':
				include __DIR__ . '/fi/help/help.php';
				break;
			case 'javascript':
				include __DIR__ . '/javascript/help/help.php';
				break;
			case 'open_redirect':
				include __DIR__ . '/open_redirect/help/help.php';
				break;
			case 'sqli':
				include __DIR__ . '/sqli/help/help.php';
				break;
			case 'sqli_blind':
				include __DIR__ . '/sqli_blind/help/help.php';
				break;
			case 'upload':
				include __DIR__ . '/upload/help/help.php';
				break;
			case 'weak_id':
				include __DIR__ . '/weak_id/help/help.php';
				break;
			case 'xss_d':
				include __DIR__ . '/xss_d/help/help.php';
				break;
			case 'xss_r':
				include __DIR__ . '/xss_r/help/help.php';
				break;
			case 'xss_s':
				include __DIR__ . '/xss_s/help/help.php';
				break;
			default:
				$found = false;
				break;
		}
		$captured = ob_get_clean();
		if ($found) {
			$help = $captured;
		}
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
