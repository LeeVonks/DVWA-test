<?php

if( isset( $_POST[ 'Submit' ]  ) ) {
	// Get input
	$target = trim( (string)$_REQUEST[ 'ip' ] );

	// Validate IPv4 address strictly
	if( filter_var( $target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) !== false ) {
		$octet = explode( ".", $target );
		$safe_target = intval( $octet[0] ) . '.' . intval( $octet[1] ) . '.' . intval( $octet[2] ) . '.' . intval( $octet[3] );

		// Determine OS and execute the ping command.
		if( stristr( php_uname( 's' ), 'Windows NT' ) ) {
			// Windows
			$cmd = shell_exec( 'ping ' . escapeshellarg( $safe_target ) );
		}
		else {
			// *nix
			$cmd = shell_exec( 'ping -c 4 ' . escapeshellarg( $safe_target ) );
		}

		// Feedback for the end user
		$html .= "<pre>" . htmlspecialchars( (string)$cmd, ENT_QUOTES, 'UTF-8' ) . "</pre>";
	}
	else {
		$html .= '<pre>ERROR: You have entered an invalid IP.</pre>';
	}
}

?>
