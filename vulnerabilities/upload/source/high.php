<?php

if( isset( $_POST[ 'Upload' ] ) ) {
	if( !isset( $_FILES[ 'uploaded' ] ) || $_FILES[ 'uploaded' ][ 'error' ] !== UPLOAD_ERR_OK ) {
		$html .= '<pre>Your image was not uploaded.</pre>';
	} else {
		$uploaded_name = (string) $_FILES[ 'uploaded' ][ 'name' ];
		$uploaded_size = intval( $_FILES[ 'uploaded' ][ 'size' ] );
		$uploaded_type = (string) $_FILES[ 'uploaded' ][ 'type' ];
		$uploaded_tmp  = (string) $_FILES[ 'uploaded' ][ 'tmp_name' ];

		// Strict extension allowlist mapped to hardcoded literals
		$ext_lower = strtolower( pathinfo( $uploaded_name, PATHINFO_EXTENSION ) );
		switch( $ext_lower ) {
			case 'jpg':
			case 'jpeg':
				$safe_ext = 'jpg';
				break;
			case 'png':
				$safe_ext = 'png';
				break;
			default:
				$safe_ext = null;
				break;
		}

		// Validate size, extension, MIME type, and genuine PHP upload
		if( $safe_ext !== null &&
			$uploaded_size > 0 && $uploaded_size < 100000 &&
			( $uploaded_type === 'image/jpeg' || $uploaded_type === 'image/png' ) &&
			is_uploaded_file( $uploaded_tmp ) ) {

			$upload_dir  = dirname( __DIR__, 3 ) . '/hackable/uploads/';
			$target_file = bin2hex( random_bytes( 16 ) ) . '.' . $safe_ext;
			$dest_path   = $upload_dir . $target_file;
			$web_path    = ( defined( 'DVWA_WEB_PAGE_TO_ROOT' ) ? DVWA_WEB_PAGE_TO_ROOT : '../../' ) . 'hackable/uploads/' . $target_file;

			if( move_uploaded_file( $uploaded_tmp, $dest_path ) ) {
				$raw_data = @file_get_contents( $dest_path );
				$img_info = ( $raw_data !== false ) ? @getimagesizefromstring( $raw_data ) : false;
				$valid_image = ( $img_info !== false ) &&
					( ( $safe_ext === 'jpg' && $img_info[2] === IMAGETYPE_JPEG ) ||
					  ( $safe_ext === 'png' && $img_info[2] === IMAGETYPE_PNG ) );

				if( $valid_image && function_exists( 'imagecreatefromstring' ) ) {
					$img = @imagecreatefromstring( $raw_data );
					if( $img !== false ) {
						if( $safe_ext === 'jpg' && function_exists( 'imagejpeg' ) ) {
							imagejpeg( $img, $dest_path, 100 );
						} elseif( $safe_ext === 'png' && function_exists( 'imagepng' ) ) {
							imagepng( $img, $dest_path, 9 );
						}
						imagedestroy( $img );
					} else {
						$valid_image = false;
					}
				}

				if( $valid_image ) {
					$html .= "<pre>{$web_path} succesfully uploaded!</pre>";
				} else {
					if( file_exists( $dest_path ) ) {
						unlink( $dest_path );
					}
					$html .= '<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>';
				}
			} else {
				$html .= '<pre>Your image was not uploaded.</pre>';
			}
		} else {
			$html .= '<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>';
		}
	}
}

?>
