<?php
define( 'DVWA_WEB_PAGE_TO_ROOT', '../../' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';

dvwaDatabaseConnect();

header( 'Content-Type: application/json; charset=UTF-8' );
header( 'X-Content-Type-Options: nosniff' );

/*
On high and impossible, only the admin is allowed to retrieve the data.
*/
if ((dvwaSecurityLevelGet() == "high" || dvwaSecurityLevelGet() == "impossible") && dvwaCurrentUser() != "admin") {
	print json_encode (array ("result" => "fail", "error" => "Access denied"));
	exit;
}

$query  = "SELECT user_id, first_name, last_name FROM users";
$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query );

$guestbook = ''; 
$users = array();

while ($row = mysqli_fetch_row($result) ) { 
	$user_id = intval( $row[0] );
	$first_name = htmlspecialchars( (string) $row[1], ENT_QUOTES, 'UTF-8' );
	$surname = htmlspecialchars( (string) $row[2], ENT_QUOTES, 'UTF-8' );

	$user = array (
					"user_id" => $user_id,
					"first_name" => $first_name,
					"surname" => $surname
				);
	$users[] = $user;
}

$json = json_encode( $users, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT );
if ( $json === false ) {
	$json = '[]';
}
print htmlspecialchars( $json, ENT_NOQUOTES, 'UTF-8' );
exit;
?>
