<?php
/**
 * Authenticates persisted crypto versions and their immutable row context.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

/**
 * Purpose-separated HMAC authentication for persisted encryption headers.
 *
 * The MAC binds a row's explicit crypto_version, logical table domain, stable
 * row identifiers, and its encrypted components. It supplements AES-GCM AAD:
 * in particular it authenticates legacy v0 metadata before any empty-AAD
 * legacy decrypt is attempted.
 */
final class CryptoAuthenticator {

	private const HEADER_FORMAT_DOMAIN  = "wpdsgvo\0crypto-header\0format-1\0";
	public const MIGRATION_GUARD_OPTION = 'wpdsgvo_crypto_header_migration_guard';

	private KeyManager $key_manager;

	public function __construct( KeyManager $key_manager ) {
		$this->key_manager = $key_manager;
	}

	/**
	 * Calculates the current-key MAC for a form-DEK wrapper.
	 *
	 * @param int    $form_id       Stable form ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $encrypted_dek Stored wrapped form DEK.
	 * @param string $dek_iv        Stored wrapper IV.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function form_mac( int $form_id, int $version, string $encrypted_dek, string $dek_iv ): string {
		$this->assert_new_crypto_version( $version );

		return $this->mac_current(
			'forms',
			array( $version, $form_id, $encrypted_dek, $dek_iv )
		);
	}

	/**
	 * Verifies a form-DEK wrapper MAC with the configured KEK.
	 *
	 * @param int    $form_id       Stable form ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $encrypted_dek Stored wrapped form DEK.
	 * @param string $dek_iv        Stored wrapper IV.
	 * @param string $mac           Stored MAC.
	 * @throws \RuntimeException If the version, encoding, or MAC is invalid.
	 */
	public function verify_form_mac( int $form_id, int $version, string $encrypted_dek, string $dek_iv, string $mac ): void {
		$this->require_legacy_migration_guard( $version );
		$this->verify_current(
			'forms',
			array( $version, $form_id, $encrypted_dek, $dek_iv ),
			$mac
		);
	}

	/**
	 * Calculates a form wrapper MAC using an explicit KEK during rotation.
	 *
	 * @param string $kek           Raw 32-byte KEK.
	 * @param int    $form_id       Stable form ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $encrypted_dek Stored wrapped form DEK.
	 * @param string $dek_iv        Stored wrapper IV.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function form_mac_with_kek( string $kek, int $form_id, int $version, string $encrypted_dek, string $dek_iv ): string {
		return $this->mac_with_kek(
			$kek,
			'forms',
			array( $version, $form_id, $encrypted_dek, $dek_iv )
		);
	}

	/**
	 * Verifies a form wrapper MAC using an explicit KEK during rotation.
	 *
	 * @param string $kek           Raw 32-byte KEK.
	 * @param int    $form_id       Stable form ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $encrypted_dek Stored wrapped form DEK.
	 * @param string $dek_iv        Stored wrapper IV.
	 * @param string $mac           Stored MAC.
	 * @throws \RuntimeException If the version, encoding, or MAC is invalid.
	 */
	public function verify_form_mac_with_kek( string $kek, int $form_id, int $version, string $encrypted_dek, string $dek_iv, string $mac ): void {
		$this->verify_with_kek(
			$kek,
			'forms',
			array( $version, $form_id, $encrypted_dek, $dek_iv ),
			$mac
		);
	}

	/**
	 * Calculates the current-key MAC for a submission row.
	 *
	 * The email lookup hash is included because it controls privacy-export lookup.
	 *
	 * @param int         $form_id       Stable form ID.
	 * @param int         $submission_id Stable submission ID.
	 * @param int         $version       Explicit stored crypto version.
	 * @param string      $encrypted_data Stored encrypted payload.
	 * @param string      $iv            Stored payload IV.
	 * @param string      $auth_tag      Stored GCM authentication tag.
	 * @param string|null $email_hash    Stored lookup hash, if any.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function submission_mac(
		int $form_id,
		int $submission_id,
		int $version,
		string $encrypted_data,
		string $iv,
		string $auth_tag,
		?string $email_hash
	): string {
		$this->assert_new_crypto_version( $version );

		return $this->mac_current(
			'submissions',
			array( $version, $form_id, $submission_id, $encrypted_data, $iv, $auth_tag, $email_hash )
		);
	}

	/**
	 * Verifies a submission row MAC with the configured KEK.
	 *
	 * @param int         $form_id       Stable form ID.
	 * @param int         $submission_id Stable submission ID.
	 * @param int         $version       Explicit stored crypto version.
	 * @param string      $encrypted_data Stored encrypted payload.
	 * @param string      $iv            Stored payload IV.
	 * @param string      $auth_tag      Stored GCM authentication tag.
	 * @param string|null $email_hash    Stored lookup hash, if any.
	 * @param string      $mac           Stored MAC.
	 * @throws \RuntimeException If the version, encoding, or MAC is invalid.
	 */
	public function verify_submission_mac(
		int $form_id,
		int $submission_id,
		int $version,
		string $encrypted_data,
		string $iv,
		string $auth_tag,
		?string $email_hash,
		string $mac
	): void {
		$this->require_legacy_migration_guard( $version );
		$this->verify_current(
			'submissions',
			array( $version, $form_id, $submission_id, $encrypted_data, $iv, $auth_tag, $email_hash ),
			$mac
		);
	}

	/**
	 * Calculates a submission MAC using an explicit KEK during rotation.
	 *
	 * @param string      $kek           Raw 32-byte KEK.
	 * @param int         $form_id       Stable form ID.
	 * @param int         $submission_id Stable submission ID.
	 * @param int         $version       Explicit stored crypto version.
	 * @param string      $encrypted_data Stored encrypted payload.
	 * @param string      $iv            Stored payload IV.
	 * @param string      $auth_tag      Stored GCM authentication tag.
	 * @param string|null $email_hash    Stored lookup hash, if any.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function submission_mac_with_kek(
		string $kek,
		int $form_id,
		int $submission_id,
		int $version,
		string $encrypted_data,
		string $iv,
		string $auth_tag,
		?string $email_hash
	): string {
		return $this->mac_with_kek(
			$kek,
			'submissions',
			array( $version, $form_id, $submission_id, $encrypted_data, $iv, $auth_tag, $email_hash )
		);
	}

	/**
	 * Verifies a submission MAC using an explicit KEK during rotation.
	 *
	 * @param string      $kek           Raw 32-byte KEK.
	 * @param int         $form_id       Stable form ID.
	 * @param int         $submission_id Stable submission ID.
	 * @param int         $version       Explicit stored crypto version.
	 * @param string      $encrypted_data Stored encrypted payload.
	 * @param string      $iv            Stored payload IV.
	 * @param string      $auth_tag      Stored GCM authentication tag.
	 * @param string|null $email_hash    Stored lookup hash, if any.
	 * @param string      $mac           Stored MAC.
	 * @throws \RuntimeException If the version, encoding, or MAC is invalid.
	 */
	public function verify_submission_mac_with_kek(
		string $kek,
		int $form_id,
		int $submission_id,
		int $version,
		string $encrypted_data,
		string $iv,
		string $auth_tag,
		?string $email_hash,
		string $mac
	): void {
		$this->verify_with_kek(
			$kek,
			'submissions',
			array( $version, $form_id, $submission_id, $encrypted_data, $iv, $auth_tag, $email_hash ),
			$mac
		);
	}

	/**
	 * Calculates the current-key MAC for a file metadata row.
	 *
	 * @param int    $form_id       Stable form ID.
	 * @param int    $submission_id Stable submission ID.
	 * @param int    $file_id       Stable file-row ID reserved before upload.
	 * @param int    $field_id      Stable field ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $file_path     Stored encrypted-file path.
	 * @param string $original_name Stored original filename.
	 * @param string $mime_type     Stored MIME type.
	 * @param int    $file_size     Stored plaintext file size.
	 * @param string $encrypted_content Stored encrypted file content, base64 encoded.
	 * @param string $content_iv    Stored file-content IV, base64 encoded.
	 * @param string $content_tag   Stored file-content GCM tag, base64 encoded.
	 * @param string $cipher_hash   SHA-256 hex digest of the complete packed encrypted file.
	 * @param string $encrypted_key Stored wrapped File-DEK.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function file_mac(
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $version,
		string $file_path,
		string $original_name,
		string $mime_type,
		int $file_size,
		string $encrypted_content,
		string $content_iv,
		string $content_tag,
		string $cipher_hash,
		string $encrypted_key
	): string {
		$this->assert_new_crypto_version( $version );
		$this->assert_file_cipher_hash( array( null, null, null, null, null, null, null, null, null, $encrypted_content, $content_iv, $content_tag, $cipher_hash, $encrypted_key ) );

		return $this->mac_current(
			'submission_files',
			array( $version, $form_id, $submission_id, $file_id, $field_id, $file_path, $original_name, $mime_type, $file_size, $cipher_hash, $encrypted_key )
		);
	}

	/**
	 * Verifies a file metadata row MAC with the configured KEK.
	 *
	 * @param int    $form_id       Stable form ID.
	 * @param int    $submission_id Stable submission ID.
	 * @param int    $file_id       Stable file-row ID.
	 * @param int    $field_id      Stable field ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $file_path     Stored encrypted-file path.
	 * @param string $original_name Stored original filename.
	 * @param string $mime_type     Stored MIME type.
	 * @param int    $file_size     Stored plaintext file size.
	 * @param string $encrypted_content Stored encrypted file content, base64 encoded.
	 * @param string $content_iv    Stored file-content IV, base64 encoded.
	 * @param string $content_tag   Stored file-content GCM tag, base64 encoded.
	 * @param string $cipher_hash   SHA-256 hex digest of the complete packed encrypted file.
	 * @param string $encrypted_key Stored wrapped File-DEK.
	 * @param string $mac           Stored MAC.
	 * @throws \RuntimeException If the version, encoding, or MAC is invalid.
	 */
	public function verify_file_mac(
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $version,
		string $file_path,
		string $original_name,
		string $mime_type,
		int $file_size,
		string $encrypted_content,
		string $content_iv,
		string $content_tag,
		string $cipher_hash,
		string $encrypted_key,
		string $mac
	): void {
		$this->require_legacy_migration_guard( $version );
		$this->assert_file_cipher_hash( array( null, null, null, null, null, null, null, null, null, $encrypted_content, $content_iv, $content_tag, $cipher_hash, $encrypted_key ) );
		$this->verify_current(
			'submission_files',
			array( $version, $form_id, $submission_id, $file_id, $field_id, $file_path, $original_name, $mime_type, $file_size, $cipher_hash, $encrypted_key ),
			$mac
		);
	}

	/**
	 * Calculates the authenticated manifest MAC for a completed v0-header migration.
	 *
	 * The fingerprint references an operator-verified external baseline; it is
	 * not a claim that historical contents were intact before that baseline. The
	 * manifest MAC authenticates migration state/counts, while each row has its own
	 * MAC; this is not a continuously maintained Merkle root of the live database.
	 *
	 * @param string $baseline_fingerprint SHA-256 hex fingerprint of the approved baseline reference.
	 * @param int    $forms                Number of form rows sealed.
	 * @param int    $submissions          Number of submission rows sealed.
	 * @param int    $files                Number of file rows sealed.
	 * @param string $completed_at         UTC completion timestamp.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function migration_guard_mac( string $baseline_fingerprint, int $forms, int $submissions, int $files, string $completed_at ): string {
		return $this->mac_current(
			'migration_guard',
			array( 1, $baseline_fingerprint, $forms, $submissions, $files, $completed_at, 'complete' )
		);
	}

	/**
	 * Builds the complete authenticated migration manifest using the current KEK.
	 *
	 * @param string $baseline_fingerprint SHA-256 hex fingerprint of the approved baseline reference.
	 * @param int    $forms                Number of form rows sealed.
	 * @param int    $submissions          Number of submission rows sealed.
	 * @param int    $files                Number of file rows sealed.
	 * @param string $completed_at         UTC completion timestamp.
	 * @return array{format_version: int, state: string, baseline_fingerprint: string, forms: int, submissions: int, files: int, completed_at: string, mac_root: string}
	 */
	public function create_migration_guard( string $baseline_fingerprint, int $forms, int $submissions, int $files, string $completed_at ): array {
		return array(
			'format_version'       => 1,
			'state'                => 'complete',
			'baseline_fingerprint' => $baseline_fingerprint,
			'forms'                => $forms,
			'submissions'          => $submissions,
			'files'                => $files,
			'completed_at'         => $completed_at,
			'mac_root'             => $this->migration_guard_mac( $baseline_fingerprint, $forms, $submissions, $files, $completed_at ),
		);
	}

	/**
	 * Creates a KEK-authenticated progress marker that does not enable v0 reads.
	 *
	 * @param string $baseline_fingerprint SHA-256 hex trusted-baseline fingerprint.
	 * @param string $started_at UTC migration start timestamp.
	 * @return array{format_version: int, state: string, baseline_fingerprint: string, forms: int, submissions: int, files: int, completed_at: string, mac_root: string}
	 */
	public function create_migration_progress_guard( string $baseline_fingerprint, string $started_at ): array {
		return array(
			'format_version'       => 1,
			'state'                => 'in_progress',
			'baseline_fingerprint' => $baseline_fingerprint,
			'forms'                => 0,
			'submissions'          => 0,
			'files'                => 0,
			'completed_at'         => $started_at,
			'mac_root'             => $this->mac_current( 'migration_guard', array( 1, $baseline_fingerprint, 0, 0, 0, $started_at, 'in_progress' ) ),
		);
	}

	/**
	 * Calculates a migration manifest MAC with an explicit KEK during rotation.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @param string $baseline_fingerprint SHA-256 hex fingerprint of the approved baseline reference.
	 * @param int    $forms Number of form rows sealed.
	 * @param int    $submissions Number of submission rows sealed.
	 * @param int    $files Number of file rows sealed.
	 * @param string $completed_at UTC completion timestamp.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function migration_guard_mac_with_kek( string $kek, string $baseline_fingerprint, int $forms, int $submissions, int $files, string $completed_at ): string {
		return $this->mac_with_kek(
			$kek,
			'migration_guard',
			array( 1, $baseline_fingerprint, $forms, $submissions, $files, $completed_at, 'complete' )
		);
	}

	/**
	 * Rebuilds an authenticated migration manifest under an explicit KEK.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @param string $baseline_fingerprint SHA-256 hex fingerprint of the approved baseline reference.
	 * @param int    $forms Number of form rows sealed.
	 * @param int    $submissions Number of submission rows sealed.
	 * @param int    $files Number of file rows sealed.
	 * @param string $completed_at UTC completion timestamp.
	 * @return array{format_version: int, state: string, baseline_fingerprint: string, forms: int, submissions: int, files: int, completed_at: string, mac_root: string}
	 */
	public function create_migration_guard_with_kek( string $kek, string $baseline_fingerprint, int $forms, int $submissions, int $files, string $completed_at ): array {
		return array(
			'format_version'       => 1,
			'state'                => 'complete',
			'baseline_fingerprint' => $baseline_fingerprint,
			'forms'                => $forms,
			'submissions'          => $submissions,
			'files'                => $files,
			'completed_at'         => $completed_at,
			'mac_root'             => $this->migration_guard_mac_with_kek( $kek, $baseline_fingerprint, $forms, $submissions, $files, $completed_at ),
		);
	}

	/**
	 * Verifies an authenticated migration manifest using the configured KEK.
	 *
	 * @param array<string, mixed> $guard Serialized option contents.
	 * @throws CryptoHeaderMigrationRequired If the guard is absent or invalid.
	 */
	public function verify_migration_guard( array $guard ): void {
		try {
			$this->verify_migration_guard_with_key( $guard, null );
		} catch ( \Throwable $error ) {
			throw new CryptoHeaderMigrationRequired( 'Authenticated crypto-header migration guard is missing or invalid.' );
		}
	}

	/**
	 * Verifies an authenticated migration manifest using an explicit KEK.
	 *
	 * @param string               $kek   Raw 32-byte KEK.
	 * @param array<string, mixed> $guard Serialized option contents.
	 * @throws CryptoHeaderMigrationRequired If the guard is absent or invalid.
	 */
	public function verify_migration_guard_with_kek( string $kek, array $guard ): void {
		try {
			$this->verify_migration_guard_with_key( $guard, $kek );
		} catch ( \Throwable $error ) {
			throw new CryptoHeaderMigrationRequired( 'Authenticated crypto-header migration guard is missing or invalid.' );
		}
	}

	/**
	 * Verifies the authenticated in-progress marker before resuming a batch.
	 *
	 * @param array<string, mixed> $guard Stored progress marker.
	 * @throws CryptoHeaderMigrationRequired If the marker is missing or invalid.
	 */
	public function verify_migration_progress_guard( array $guard ): void {
		try {
			$this->verify_migration_guard_with_key( $guard, null, 'in_progress' );
		} catch ( \Throwable $error ) {
			throw new CryptoHeaderMigrationRequired( 'Crypto-header migration progress guard is missing or invalid.' );
		}
	}

	/**
	 * Verifies the authenticated in-progress marker under an explicit KEK.
	 *
	 * @param string               $kek Raw 32-byte KEK.
	 * @param array<string, mixed> $guard Stored progress marker.
	 * @throws CryptoHeaderMigrationRequired If the marker is missing or invalid.
	 */
	public function verify_migration_progress_guard_with_kek( string $kek, array $guard ): void {
		try {
			$this->verify_migration_guard_with_key( $guard, $kek, 'in_progress' );
		} catch ( \Throwable $error ) {
			throw new CryptoHeaderMigrationRequired( 'Crypto-header migration progress guard is missing or invalid.' );
		}
	}

	/**
	 * Loads and verifies the signed legacy-migration guard under an explicit KEK.
	 *
	 * Used by KEK rotation/rehash before any v0 wrapper or payload is decrypted.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @throws CryptoHeaderMigrationRequired If the guard is absent or invalid.
	 */
	public function require_migration_guard_with_kek( string $kek ): void {
		$guard = get_option( self::MIGRATION_GUARD_OPTION, null );
		if ( ! is_array( $guard ) ) {
			throw new CryptoHeaderMigrationRequired( 'Authenticated crypto-header migration is required before reading legacy data.' );
		}
		$this->verify_migration_guard_with_kek( $kek, $guard );
	}

	/**
	 * Re-signs a valid completed migration manifest under a new KEK.
	 *
	 * @param string               $old_kek Raw old KEK.
	 * @param string               $new_kek Raw new KEK.
	 * @param array<string, mixed> $guard   Existing signed manifest.
	 * @return array<string, mixed> Manifest with a new MAC root.
	 */
	public function resign_migration_guard( string $old_kek, string $new_kek, array $guard ): array {
		$this->verify_migration_guard_with_kek( $old_kek, $guard );
		$guard['mac_root'] = $this->migration_guard_mac_with_kek(
			$new_kek,
			$guard['baseline_fingerprint'],
			$guard['forms'],
			$guard['submissions'],
			$guard['files'],
			$guard['completed_at']
		);

		return $guard;
	}

	/**
	 * Calculates a file MAC using an explicit KEK during rotation.
	 *
	 * @param string $kek           Raw 32-byte KEK.
	 * @param int    $form_id       Stable form ID.
	 * @param int    $submission_id Stable submission ID.
	 * @param int    $file_id       Stable file-row ID.
	 * @param int    $field_id      Stable field ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $file_path     Stored encrypted-file path.
	 * @param string $original_name Stored original filename.
	 * @param string $mime_type     Stored MIME type.
	 * @param int    $file_size     Stored plaintext file size.
	 * @param string $encrypted_content Stored encrypted file content, base64 encoded.
	 * @param string $content_iv    Stored file-content IV, base64 encoded.
	 * @param string $content_tag   Stored file-content GCM tag, base64 encoded.
	 * @param string $cipher_hash   SHA-256 hex digest of the complete packed encrypted file.
	 * @param string $encrypted_key Stored wrapped File-DEK.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function file_mac_with_kek(
		string $kek,
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $version,
		string $file_path,
		string $original_name,
		string $mime_type,
		int $file_size,
		string $encrypted_content,
		string $content_iv,
		string $content_tag,
		string $cipher_hash,
		string $encrypted_key
	): string {
		$this->assert_file_cipher_hash( array( null, null, null, null, null, null, null, null, null, $encrypted_content, $content_iv, $content_tag, $cipher_hash, $encrypted_key ) );

		return $this->file_row_mac_with_kek(
			$kek,
			$form_id,
			$submission_id,
			$file_id,
			$field_id,
			$version,
			$file_path,
			$original_name,
			$mime_type,
			$file_size,
			$cipher_hash,
			$encrypted_key
		);
	}

	/**
	 * Verifies a file MAC using an explicit KEK during rotation.
	 *
	 * @param string $kek           Raw 32-byte KEK.
	 * @param int    $form_id       Stable form ID.
	 * @param int    $submission_id Stable submission ID.
	 * @param int    $file_id       Stable file-row ID.
	 * @param int    $field_id      Stable field ID.
	 * @param int    $version       Explicit stored crypto version.
	 * @param string $file_path     Stored encrypted-file path.
	 * @param string $original_name Stored original filename.
	 * @param string $mime_type     Stored MIME type.
	 * @param int    $file_size     Stored plaintext file size.
	 * @param string $encrypted_content Stored encrypted file content, base64 encoded.
	 * @param string $content_iv    Stored file-content IV, base64 encoded.
	 * @param string $content_tag   Stored file-content GCM tag, base64 encoded.
	 * @param string $cipher_hash   SHA-256 hex digest of the complete packed encrypted file.
	 * @param string $encrypted_key Stored wrapped File-DEK.
	 * @param string $mac           Stored MAC.
	 * @throws \RuntimeException If the version, encoding, or MAC is invalid.
	 */
	public function verify_file_mac_with_kek(
		string $kek,
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $version,
		string $file_path,
		string $original_name,
		string $mime_type,
		int $file_size,
		string $encrypted_content,
		string $content_iv,
		string $content_tag,
		string $cipher_hash,
		string $encrypted_key,
		string $mac
	): void {
		$this->assert_file_cipher_hash( array( null, null, null, null, null, null, null, null, null, $encrypted_content, $content_iv, $content_tag, $cipher_hash, $encrypted_key ) );
		$this->verify_file_row_mac_with_kek(
			$kek,
			$form_id,
			$submission_id,
			$file_id,
			$field_id,
			$version,
			$file_path,
			$original_name,
			$mime_type,
			$file_size,
			$cipher_hash,
			$encrypted_key,
			$mac
		);
	}

	/**
	 * Calculates a file-row MAC from its authenticated packed-cipher hash.
	 *
	 * The cipher hash commits to the packed ciphertext, IV, and GCM tag. File
	 * decryption independently recomputes that hash from the bytes read from disk.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @param int $form_id Stable form ID.
	 * @param int $submission_id Stable submission ID.
	 * @param int $file_id Stable file-row ID.
	 * @param int $field_id Stable field ID.
	 * @param int $version Explicit stored version.
	 * @param string $file_path Stored encrypted-file path.
	 * @param string $original_name Stored original filename.
	 * @param string $mime_type Stored MIME type.
	 * @param int $file_size Stored file size.
	 * @param string $cipher_hash SHA-256 hash of packed encrypted bytes.
	 * @param string $encrypted_key Stored wrapped File-DEK.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	public function file_row_mac_with_kek(
		string $kek,
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $version,
		string $file_path,
		string $original_name,
		string $mime_type,
		int $file_size,
		string $cipher_hash,
		string $encrypted_key
	): string {
		return $this->mac_with_kek(
			$kek,
			'submission_files',
			array( $version, $form_id, $submission_id, $file_id, $field_id, $file_path, $original_name, $mime_type, $file_size, $cipher_hash, $encrypted_key )
		);
	}

	/**
	 * Verifies a file-row MAC from stored metadata and packed-cipher hash.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @param int $form_id Stable form ID.
	 * @param int $submission_id Stable submission ID.
	 * @param int $file_id Stable file-row ID.
	 * @param int $field_id Stable field ID.
	 * @param int $version Explicit stored version.
	 * @param string $file_path Stored encrypted-file path.
	 * @param string $original_name Stored original filename.
	 * @param string $mime_type Stored MIME type.
	 * @param int $file_size Stored file size.
	 * @param string $cipher_hash SHA-256 hash of packed encrypted bytes.
	 * @param string $encrypted_key Stored wrapped File-DEK.
	 * @param string $mac Stored row MAC.
	 */
	public function verify_file_row_mac_with_kek(
		string $kek,
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $version,
		string $file_path,
		string $original_name,
		string $mime_type,
		int $file_size,
		string $cipher_hash,
		string $encrypted_key,
		string $mac
	): void {
		$this->verify_with_kek(
			$kek,
			'submission_files',
			array( $version, $form_id, $submission_id, $file_id, $field_id, $file_path, $original_name, $mime_type, $file_size, $cipher_hash, $encrypted_key ),
			$mac
		);
	}

	/**
	 * Computes a domain-separated MAC under the configured KEK.
	 *
	 * @param string                    $domain Logical table domain.
	 * @param array<int, int|string|null> $values Canonically ordered row components.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	private function mac_current( string $domain, array $values ): string {
		$mac_key = $this->key_manager->derive_crypto_header_mac_key();
		try {
			return hash_hmac( 'sha256', $this->encode_header( $domain, $values ), $mac_key );
		} finally {
			$this->clear_key( $mac_key );
		}
	}

	/**
	 * Computes a domain-separated MAC under an explicit KEK.
	 *
	 * @param string                    $kek   Raw 32-byte KEK.
	 * @param string                    $domain Logical table domain.
	 * @param array<int, int|string|null> $values Canonically ordered row components.
	 * @return string Lowercase hexadecimal HMAC-SHA256.
	 */
	private function mac_with_kek( string $kek, string $domain, array $values ): string {
		$mac_key = $this->key_manager->derive_crypto_header_mac_key_from_kek( $kek );
		try {
			return hash_hmac( 'sha256', $this->encode_header( $domain, $values ), $mac_key );
		} finally {
			$this->clear_key( $mac_key );
		}
	}

	/**
	 * Verifies a current-key row MAC.
	 *
	 * @param string                    $domain Logical table domain.
	 * @param array<int, int|string|null> $values Canonically ordered row components.
	 * @param string                    $mac    Stored MAC.
	 */
	private function verify_current( string $domain, array $values, string $mac ): void {
		$expected = $this->mac_current( $domain, $values );
		$this->assert_mac_matches( $expected, $mac );
	}

	/**
	 * Verifies an explicit-key row MAC.
	 *
	 * @param string                    $kek    Raw 32-byte KEK.
	 * @param string                    $domain Logical table domain.
	 * @param array<int, int|string|null> $values Canonically ordered row components.
	 * @param string                    $mac    Stored MAC.
	 */
	private function verify_with_kek( string $kek, string $domain, array $values, string $mac ): void {
		$expected = $this->mac_with_kek( $kek, $domain, $values );
		$this->assert_mac_matches( $expected, $mac );
	}

	/**
	 * Builds a length-prefixed representation for a table domain and row tuple.
	 *
	 * @param string                    $domain Logical table domain.
	 * @param array<int, int|string|null> $values Canonically ordered row components.
	 * @return string Canonical byte string for HMAC-SHA256.
	 */
	private function encode_header( string $domain, array $values ): string {
		$this->assert_crypto_version( $values[0] ?? null );
		$this->assert_row_identifiers( $domain, $values );
		$encoded = self::HEADER_FORMAT_DOMAIN . $domain . "\0";

		foreach ( $values as $value ) {
			if ( null === $value ) {
				$encoded .= 'n';
				continue;
			}

			$type     = is_int( $value ) ? 'i' : 's';
			$value    = (string) $value;
			$encoded .= $type . pack( 'N', strlen( $value ) ) . $value;
		}

		return $encoded;
	}

	/**
	 * Rejects unknown versions before they can be authenticated as legacy data.
	 *
	 * @param mixed $version Stored version component.
	 * @throws \RuntimeException If the version is not exactly 0 or 1.
	 */
	private function assert_crypto_version( $version ): void {
		if ( ! is_int( $version ) || ! in_array( $version, array( CryptoContext::LEGACY_VERSION, CryptoContext::AAD_VERSION ), true ) ) {
			throw new \RuntimeException( 'Unsupported crypto version in authenticated header.' );
		}
	}

	/**
	 * Prohibits new production writes from selecting the legacy header version.
	 *
	 * @param int $version Requested write version.
	 * @throws \RuntimeException If the caller attempts a new v0 write.
	 */
	private function assert_new_crypto_version( int $version ): void {
		if ( CryptoContext::AAD_VERSION !== $version ) {
			throw new \RuntimeException( 'New crypto headers must use version 1.' );
		}
	}

	/**
	 * Requires every immutable row identifier to be a positive integer.
	 *
	 * @param string                    $domain Logical table domain.
	 * @param array<int, int|string|null> $values Canonically ordered row components.
	 */
	private function assert_row_identifiers( string $domain, array $values ): void {
		$identifier_indexes = array(
			'forms'            => array( 1 ),
			'submissions'      => array( 1, 2 ),
			'submission_files' => array( 1, 2, 3, 4 ),
			'migration_guard'  => array(),
		);

		if ( ! isset( $identifier_indexes[ $domain ] ) ) {
			throw new \RuntimeException( 'Unsupported crypto header table domain.' );
		}

		foreach ( $identifier_indexes[ $domain ] as $index ) {
			if ( ! isset( $values[ $index ] ) || ! is_int( $values[ $index ] ) || $values[ $index ] < 1 ) {
				throw new \RuntimeException( 'Authenticated crypto header row IDs must be positive integers.' );
			}
		}

		if ( 'submission_files' === $domain && ( ! isset( $values[8] ) || ! is_int( $values[8] ) || $values[8] < 0 ) ) {
			throw new \RuntimeException( 'Authenticated file size must be a non-negative integer.' );
		}

		if ( 'submission_files' === $domain ) {
			if ( ! is_string( $values[9] ?? null ) || 1 !== preg_match( '/^[a-f0-9]{64}$/D', $values[9] ) ) {
				throw new \RuntimeException( 'File crypto header is missing its packed-cipher hash.' );
			}
		}
		if ( 'migration_guard' === $domain ) {
			if ( ! is_string( $values[1] ?? null )
				|| 1 !== preg_match( '/^[a-f0-9]{64}$/D', $values[1] )
				|| ! is_int( $values[2] ?? null ) || $values[2] < 0
				|| ! is_int( $values[3] ?? null ) || $values[3] < 0
				|| ! is_int( $values[4] ?? null ) || $values[4] < 0
				|| ! is_string( $values[5] ?? null ) || '' === $values[5]
				|| ! in_array( $values[6] ?? null, array( 'complete', 'in_progress' ), true )
			) {
				throw new \RuntimeException( 'Authenticated crypto-header migration manifest is malformed.' );
			}
		}
	}

	/**
	 * Requires a valid migration manifest before authenticating legacy v0 rows.
	 *
	 * @param int $version Explicit row crypto version.
	 * @throws CryptoHeaderMigrationRequired If legacy migration is not complete.
	 */
	private function require_legacy_migration_guard( int $version ): void {
		if ( CryptoContext::LEGACY_VERSION !== $version ) {
			return;
		}

		$guard = get_option( self::MIGRATION_GUARD_OPTION, null );
		if ( ! is_array( $guard ) ) {
			throw new CryptoHeaderMigrationRequired( 'Authenticated crypto-header migration is required before reading legacy data.' );
		}
		$this->verify_migration_guard( $guard );
	}

	/**
	 * Verifies migration-guard field shape and its MAC with the chosen key source.
	 *
	 * @param array<string, mixed> $guard Serialized option data.
	 * @param string|null          $kek   Explicit KEK or null for the configured KEK.
	 */
	private function verify_migration_guard_with_key( array $guard, ?string $kek, string $expected_state = 'complete' ): void {
		$required = array( 'format_version', 'state', 'baseline_fingerprint', 'forms', 'submissions', 'files', 'completed_at', 'mac_root' );
		foreach ( $required as $field ) {
			if ( ! array_key_exists( $field, $guard ) ) {
				throw new \RuntimeException( 'Migration guard field is missing.' );
			}
		}
		if ( ! is_int( $guard['format_version'] )
			|| 1 !== $guard['format_version']
			|| $expected_state !== $guard['state']
			|| ! is_string( $guard['baseline_fingerprint'] )
			|| ! is_int( $guard['forms'] ) || $guard['forms'] < 0
			|| ! is_int( $guard['submissions'] ) || $guard['submissions'] < 0
			|| ! is_int( $guard['files'] ) || $guard['files'] < 0
			|| ! is_string( $guard['completed_at'] )
			|| ! is_string( $guard['mac_root'] )
		) {
			throw new \RuntimeException( 'Migration guard state is invalid.' );
		}

		$guard_values = array(
			1,
			$guard['baseline_fingerprint'],
			$guard['forms'],
			$guard['submissions'],
			$guard['files'],
			$guard['completed_at'],
			$expected_state,
		);
		$expected     = null === $kek
			? $this->mac_current( 'migration_guard', $guard_values )
			: $this->mac_with_kek( $kek, 'migration_guard', $guard_values );
		$this->assert_mac_matches( $expected, (string) $guard['mac_root'] );
	}

	/**
	 * Verifies that the packed file hash matches ciphertext, IV, and GCM tag.
	 *
	 * @param array<int, int|string|null> $values File-row MAC tuple.
	 */
	private function assert_file_cipher_hash( array $values ): void {
		if ( ! is_string( $values[9] ?? null )
			|| ! is_string( $values[10] ?? null )
			|| ! is_string( $values[11] ?? null )
			|| ! is_string( $values[12] ?? null )
			|| ! is_string( $values[13] ?? null )
			|| 1 !== preg_match( '/^[a-f0-9]{64}$/D', $values[12] )
		) {
			throw new \RuntimeException( 'File crypto header is missing encrypted components or cipher hash.' );
		}

		$ciphertext = base64_decode( $values[9], true );
		$iv         = base64_decode( $values[10], true );
		$tag        = base64_decode( $values[11], true );
		if ( false === $ciphertext || false === $iv || false === $tag ) {
			throw new \RuntimeException( 'File crypto header contains invalid base64 components.' );
		}

		$actual_hash = hash( 'sha256', $ciphertext . $iv . $tag );
		if ( ! hash_equals( $actual_hash, $values[12] ) ) {
			throw new \RuntimeException( 'File ciphertext hash does not match its encrypted components.' );
		}
	}

	/**
	 * Validates and constant-time compares a stored hexadecimal MAC.
	 *
	 * @param string $expected Locally calculated MAC.
	 * @param string $provided Stored MAC.
	 * @throws \RuntimeException If the provided MAC is malformed or invalid.
	 */
	private function assert_mac_matches( string $expected, string $provided ): void {
		if ( 1 !== preg_match( '/^[a-f0-9]{64}$/D', $provided ) || ! hash_equals( $expected, $provided ) ) {
			throw new \RuntimeException( 'Crypto header authentication failed.' );
		}
	}

	/**
	 * Clears derived MAC key material when sodium is available.
	 *
	 * @param string $key Derived 32-byte MAC key.
	 * @param-out string|null $key Wiped key or original string when sodium is unavailable.
	 */
	private function clear_key( string &$key ): void {
		if ( function_exists( 'sodium_memzero' ) ) {
			sodium_memzero( $key );
		}
	}
}
