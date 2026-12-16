<?php
header("Content-Type: application/javascript; charset=UTF-8");
header("X-Content-Type-Options: nosniff");

if (!array_key_exists ("callback", $_GET)) {
	http_response_code(400);
	exit;
}

$safe_callback = null;
switch ((string)$_GET['callback']) {
	case 'solveSum':
		$safe_callback = 'solveSum';
		break;
}

if ($safe_callback === null) {
	http_response_code(400);
	exit;
}

$outp = array ("answer" => "15");

echo $safe_callback . "(" . json_encode($outp) . ")";
?>
