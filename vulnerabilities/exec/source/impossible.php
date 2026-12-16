<?php

if( isset( $_POST[ 'Submit' ]  ) ) {
	// Check Anti-CSRF token
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );

	// Get input
	$target = trim( stripslashes( (string)$_REQUEST[ 'ip' ] ) );

	// Validate IPv4 address strictly
	if( filter_var( $target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) !== false ) {
		// Split the IP into 4 integer octets and reconstruct safely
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
		// Ops. Let the user name theres a mistake
		$html .= '<pre>ERROR: You have entered an invalid IP.</pre>';
	}
}

// Generate Anti-CSRF token
generateSessionToken();

?>
