<?php

if( isset( $_POST[ 'Upload' ] ) ) {
	// Check Anti-CSRF token
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );

	if( !isset( $_FILES[ 'uploaded' ] ) || $_FILES[ 'uploaded' ][ 'error' ] !== UPLOAD_ERR_OK ) {
		$html .= '<pre>Your image was not uploaded.</pre>';
	}
	else {
		// File information
		$uploaded_name = (string)$_FILES[ 'uploaded' ][ 'name' ];
		$uploaded_ext  = strtolower( pathinfo( $uploaded_name, PATHINFO_EXTENSION ) );
		$uploaded_size = (int)$_FILES[ 'uploaded' ][ 'size' ];
		$uploaded_type = (string)$_FILES[ 'uploaded' ][ 'type' ];
		$uploaded_tmp  = (string)$_FILES[ 'uploaded' ][ 'tmp_name' ];

		// Strictly map extension to hardcoded literal
		$safe_ext = null;
		if( $uploaded_ext === 'jpg' || $uploaded_ext === 'jpeg' ) {
			$safe_ext = 'jpg';
		}
		elseif( $uploaded_ext === 'png' ) {
			$safe_ext = 'png';
		}

		// Is it an image?
		if( $safe_ext !== null &&
			$uploaded_size > 0 && $uploaded_size < 100000 &&
			( $uploaded_type === 'image/jpeg' || $uploaded_type === 'image/png' ) ) {

			// Where are we going to be writing to?
			$upload_dir  = dirname( __DIR__, 3 ) . '/hackable/uploads/';
			$target_file = bin2hex( random_bytes( 16 ) ) . '.' . $safe_ext;
			$dest_path   = $upload_dir . $target_file;
			$target_path = DVWA_WEB_PAGE_TO_ROOT . 'hackable/uploads/';

			if( move_uploaded_file( $uploaded_tmp, $dest_path ) ) {
				$image_info  = @getimagesize( $dest_path );
				$valid_image = false;

				// Strip any metadata, by re-encoding image (Note, using php-Imagick is recommended over php-GD)
				if( $image_info !== false ) {
					if( $safe_ext === 'jpg' && $image_info[2] === IMAGETYPE_JPEG ) {
						$img = @imagecreatefromjpeg( $dest_path );
						if( $img !== false ) {
							imagejpeg( $img, $dest_path, 100 );
							imagedestroy( $img );
							$valid_image = true;
						}
					}
					elseif( $safe_ext === 'png' && $image_info[2] === IMAGETYPE_PNG ) {
						$img = @imagecreatefrompng( $dest_path );
						if( $img !== false ) {
							imagepng( $img, $dest_path, 9 );
							imagedestroy( $img );
							$valid_image = true;
						}
					}
				}

				if( $valid_image ) {
					$html .= "<pre><a href='{$target_path}{$target_file}'>{$target_file}</a> succesfully uploaded!</pre>";
				}
				else {
					if( file_exists( $dest_path ) ) {
						unlink( $dest_path );
					}
					$html .= '<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>';
				}
			}
			else {
				$html .= '<pre>Your image was not uploaded.</pre>';
			}
		}
		else {
			// Invalid file
			$html .= '<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>';
		}
	}
}

// Generate Anti-CSRF token
generateSessionToken();

?>
