<?php

if( isset( $_POST[ 'Submit' ]  ) ) {
	// Get input
	$target = isset( $_REQUEST[ 'ip' ] ) ? trim( (string) $_REQUEST[ 'ip' ] ) : '';

	// Validate strict IPv4 address
	$octet = explode( '.', $target );
	if( count( $octet ) === 4 && filter_var( $target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) !== false ) {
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
		$html .= '<pre>ERROR: You have entered an invalid IP.</pre>';
	}
}

?>
