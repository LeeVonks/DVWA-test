<?php

if( isset( $_POST[ 'Submit' ]  ) ) {
	// Check Anti-CSRF token
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );

	// Get input
	$target = isset( $_REQUEST[ 'ip' ] ) ? trim( stripslashes( (string) $_REQUEST[ 'ip' ] ) ) : '';

	// Split the IP into 4 octects
	$octet = explode( ".", $target );

	// Check IF valid IPv4 address
	if( sizeof( $octet ) == 4 && filter_var( $target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) !== false ) {
		// Reconstruct IP strictly from integer octets
		$safe_ip = intval( $octet[0] ) . '.' . intval( $octet[1] ) . '.' . intval( $octet[2] ) . '.' . intval( $octet[3] );

		// Determine OS and execute the ping command.
		if( stristr( php_uname( 's' ), 'Windows NT' ) ) {
			// Windows
			$cmd = shell_exec( 'ping ' . escapeshellarg( $safe_ip ) );
		}
		else {
			// *nix
			$cmd = shell_exec( 'ping -c 4 ' . escapeshellarg( $safe_ip ) );
		}

		// Feedback for the end user
		$html .= "<pre>" . htmlspecialchars( (string) $cmd, ENT_QUOTES, 'UTF-8' ) . "</pre>";
	}
	else {
		// Ops. Let the user name theres a mistake
		$html .= '<pre>ERROR: You have entered an invalid IP.</pre>';
	}
}

// Generate Anti-CSRF token
generateSessionToken();

?>
