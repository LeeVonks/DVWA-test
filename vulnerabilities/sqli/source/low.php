<?php

if( isset( $_REQUEST[ 'Submit' ] ) ) {
	// Get input
	$id = $_REQUEST[ 'id' ];

	if( is_numeric( $id ) ) {
		$id = intval( $id );
		switch ($_DVWA['SQLI_DB']) {
			case MYSQL:
				// Check database
				$stmt = mysqli_prepare( $GLOBALS["___mysqli_ston"], "SELECT first_name, last_name FROM users WHERE user_id = ?" );
				if( !$stmt ) {
					die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );
				}
				mysqli_stmt_bind_param( $stmt, 'i', $id );
				mysqli_stmt_execute( $stmt );
				$result = mysqli_stmt_get_result( $stmt );

				// Get results
				while( $result && ( $row = mysqli_fetch_assoc( $result ) ) ) {
					// Get values
					$first = htmlspecialchars( (string) $row["first_name"], ENT_QUOTES, 'UTF-8' );
					$last  = htmlspecialchars( (string) $row["last_name"], ENT_QUOTES, 'UTF-8' );

					// Feedback for end user
					$html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>";
				}

				mysqli_stmt_close( $stmt );
				mysqli_close($GLOBALS["___mysqli_ston"]);
				break;
			case SQLITE:
				global $sqlite_db_connection;

				try {
					$stmt = $sqlite_db_connection->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = :id' );
					$stmt->bindValue( ':id', $id, SQLITE3_INTEGER );
					$results = $stmt->execute();
				} catch (Exception $e) {
					echo 'Caught exception: ' . htmlspecialchars( $e->getMessage(), ENT_QUOTES, 'UTF-8' );
					exit();
				}

				if ($results) {
					while ($row = $results->fetchArray()) {
						// Get values
						$first = htmlspecialchars( (string) $row["first_name"], ENT_QUOTES, 'UTF-8' );
						$last  = htmlspecialchars( (string) $row["last_name"], ENT_QUOTES, 'UTF-8' );

						// Feedback for end user
						$html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>";
					}
				} else {
					echo "Error in fetch " . htmlspecialchars( (string) $sqlite_db_connection->lastErrorMsg(), ENT_QUOTES, 'UTF-8' );
				}
				break;
		}
	}
}

?>
