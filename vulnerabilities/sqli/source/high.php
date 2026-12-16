<?php

if( isset( $_SESSION [ 'id' ] ) ) {
	// Get input
	$id = $_SESSION[ 'id' ];

	if( is_numeric( $id ) ) {
		$id = intval( $id );
		switch ($_DVWA['SQLI_DB']) {
			case MYSQL:
				// Check database
				$stmt = mysqli_prepare( $GLOBALS["___mysqli_ston"], "SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1" );
				if( !$stmt ) {
					die( '<pre>Something went wrong.</pre>' );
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
				((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);
				break;
			case SQLITE:
				global $sqlite_db_connection;

				try {
					$stmt = $sqlite_db_connection->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1' );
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
