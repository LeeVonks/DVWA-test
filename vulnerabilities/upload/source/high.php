<?php

if( isset( $_POST[ 'Upload' ] ) ) {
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

			$upload_dir  = dirname( __DIR__, 3 ) . '/hackable/uploads/';
			$target_file = bin2hex( random_bytes( 16 ) ) . '.' . $safe_ext;
			$dest_path   = $upload_dir . $target_file;
			$public_path = DVWA_WEB_PAGE_TO_ROOT . 'hackable/uploads/' . $target_file;

			// Can we move the file to the upload folder?
			if( move_uploaded_file( $uploaded_tmp, $dest_path ) ) {
				$image_info  = @getimagesize( $dest_path );
				$valid_image = false;

				if( $image_info !== false ) {
					if( $safe_ext === 'jpg' && $image_info[2] === IMAGETYPE_JPEG ) {
						$img = function_exists( 'imagecreatefromjpeg' ) ? @imagecreatefromjpeg( $dest_path ) : true;
						if( $img !== false ) {
							if( $img instanceof \GdImage || is_resource( $img ) ) {
								imagejpeg( $img, $dest_path, 100 );
								imagedestroy( $img );
							}
							$valid_image = true;
						}
					}
					elseif( $safe_ext === 'png' && $image_info[2] === IMAGETYPE_PNG ) {
						$img = function_exists( 'imagecreatefrompng' ) ? @imagecreatefrompng( $dest_path ) : true;
						if( $img !== false ) {
							if( $img instanceof \GdImage || is_resource( $img ) ) {
								imagepng( $img, $dest_path, 9 );
								imagedestroy( $img );
							}
							$valid_image = true;
						}
					}
				}

				if( $valid_image ) {
					$html .= "<pre>{$public_path} succesfully uploaded!</pre>";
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

?>
