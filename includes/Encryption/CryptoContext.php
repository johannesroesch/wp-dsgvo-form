<?php
/**
 * Canonical authenticated-encryption contexts.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

/**
 * Builds unambiguous, domain-separated AES-GCM additional authenticated data.
 *
 * Crypto version is stored explicitly by the owning database row. It is never
 * inferred from ciphertext or wrapper bytes.
 */
final class CryptoContext {

	public const LEGACY_VERSION = 0;
	public const AAD_VERSION    = 1;

	/**
	 * Returns AAD for a Form-DEK wrapper.
	 *
	 * @param int $form_id Form primary key.
	 * @param int $version Explicit crypto version stored on the form.
	 * @return string Empty AAD for legacy data, canonical AAD for version 1.
	 */
	public static function form_dek_wrapper( int $form_id, int $version ): string {
		self::validate_id( $form_id, 'form' );

		return self::for_version( 'form-dek-wrapper', array( $form_id ), $version );
	}

	/**
	 * Returns AAD for encrypted submission values.
	 *
	 * @param int $form_id       Form primary key.
	 * @param int $submission_id Submission primary key.
	 * @param int $version       Explicit crypto version stored on the submission.
	 * @return string Empty AAD for legacy data, canonical AAD for version 1.
	 */
	public static function submission( int $form_id, int $submission_id, int $version ): string {
		self::validate_id( $form_id, 'form' );
		self::validate_id( $submission_id, 'submission' );

		return self::for_version( 'submission', array( $form_id, $submission_id ), $version );
	}

	/**
	 * Returns AAD for encrypted file contents.
	 *
	 * @param int $form_id       Form primary key.
	 * @param int $submission_id Submission primary key.
	 * @param int $file_id       File-row primary key.
	 * @param int $field_id      Field primary key.
	 * @param int $version       Explicit crypto version stored on the file row.
	 * @return string Empty AAD for legacy data, canonical AAD for version 1.
	 */
	public static function file_content( int $form_id, int $submission_id, int $file_id, int $field_id, int $version ): string {
		self::validate_id( $form_id, 'form' );
		self::validate_id( $submission_id, 'submission' );
		self::validate_id( $file_id, 'file' );
		self::validate_id( $field_id, 'field' );

		return self::for_version( 'file-content', array( $form_id, $submission_id, $file_id, $field_id ), $version );
	}

	/**
	 * Returns AAD for a wrapped per-file DEK.
	 *
	 * @param int $form_id       Form primary key.
	 * @param int $submission_id Submission primary key.
	 * @param int $file_id       File-row primary key.
	 * @param int $field_id      Field primary key.
	 * @param int $version       Explicit crypto version stored on the file row.
	 * @return string Empty AAD for legacy data, canonical AAD for version 1.
	 */
	public static function file_dek_wrapper( int $form_id, int $submission_id, int $file_id, int $field_id, int $version ): string {
		self::validate_id( $form_id, 'form' );
		self::validate_id( $submission_id, 'submission' );
		self::validate_id( $file_id, 'file' );
		self::validate_id( $field_id, 'field' );

		return self::for_version( 'file-dek-wrapper', array( $form_id, $submission_id, $file_id, $field_id ), $version );
	}

	/**
	 * Generates the canonical encoding for a context and rejects unknown versions.
	 *
	 * @param string $domain  Domain-separation label.
	 * @param int[]  $ids     Context identifiers.
	 * @param int    $version Explicit crypto version.
	 * @return string AAD bytes.
	 */
	private static function for_version( string $domain, array $ids, int $version ): string {
		if ( self::LEGACY_VERSION === $version ) {
			return '';
		}

		if ( self::AAD_VERSION !== $version ) {
			throw new \RuntimeException( 'Unsupported crypto version.' );
		}

		return "wpdsgvo\0{$domain}\0v1\0" . implode( "\0", array_map( 'strval', $ids ) );
	}

	/**
	 * Ensures the primary key is valid before it is bound to ciphertext.
	 *
	 * @param int    $id   Identifier.
	 * @param string $name Identifier name, for an internal exception only.
	 */
	private static function validate_id( int $id, string $name ): void {
		if ( $id < 1 ) {
			throw new \RuntimeException( ucfirst( $name ) . ' ID must be positive for authenticated encryption.' );
		}
	}
}
