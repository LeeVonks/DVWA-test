<?php

if( isset( $_POST[ 'btnSign' ] ) ) {
	// Get input
	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	// Sanitize message input
	$message = strip_tags( stripslashes( $message ) );
	$message = htmlspecialchars( $message, ENT_QUOTES, 'UTF-8' );

	// Sanitize name input
	$name = htmlspecialchars( stripslashes( $name ), ENT_QUOTES, 'UTF-8' );

	// Update database
	$stmt = mysqli_prepare( $GLOBALS["___mysqli_ston"], "INSERT INTO guestbook ( comment, name ) VALUES ( ?, ? )" );
	if( !$stmt ) {
		die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );
	}
	mysqli_stmt_bind_param( $stmt, 'ss', $message, $name );
	if( !mysqli_stmt_execute( $stmt ) ) {
		$err = mysqli_stmt_error( $stmt );
		mysqli_stmt_close( $stmt );
		die( '<pre>' . htmlspecialchars( $err, ENT_QUOTES, 'UTF-8' ) . '</pre>' );
	}
	mysqli_stmt_close( $stmt );

	//mysql_close();
}

?>
