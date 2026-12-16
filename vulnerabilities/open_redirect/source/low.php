<?php

if (array_key_exists ("redirect", $_GET) && $_GET['redirect'] != "") {
	switch ((string)$_GET['redirect']) {
		case 'info.php?id=1':
			header ("Location: info.php?id=1");
			exit;
		case 'info.php?id=2':
			header ("Location: info.php?id=2");
			exit;
		default:
			http_response_code (400);
			?>
			<p>Invalid redirect target.</p>
			<?php
			exit;
	}
}

http_response_code (500);
?>
<p>Missing redirect target.</p>
<?php
exit;
?>
