<?php
header("Content-Type: application/javascript; charset=UTF-8");
header("X-Content-Type-Options: nosniff");

if (array_key_exists ("callback", $_GET) && $_GET['callback'] === 'solveSum') {
	$callback = 'solveSum';
} else {
	http_response_code(400);
	exit;
}

$outp = array ("answer" => "15");

echo $callback . "(" . json_encode($outp) . ")";
?>
