<?php
/**
 * KEK (Key Encryption Key) rotation mechanism.
 *
 * Re-wraps all form DEKs with a new KEK and optionally re-computes
 * email lookup hashes (HMAC key is derived from KEK).
 *
 * SEC-ENC-15: Key rotation process for KEK compromise incident response.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;

/**
 * Handles KEK rotation by re-encrypting all form DEKs.
 *
 * Process (SEC-ENC-15):
 * 1. Decrypt each form's DEK with old KEK
 * 2. Re-encrypt each DEK with new KEK
 * 3. Verify round-trip integrity
 * 4. Update database atomically (transaction)
 * 5. Optionally re-compute email_lookup_hash (HMAC key changes with KEK)
 * 6. Audit-log the rotation
 *
 * Post-rotation: Admin MUST update DSGVO_FORM_ENCRYPTION_KEY in wp-config.php.
 *
 * @security-critical SEC-SOLL-02 — KEK rotation mechanism
 * @phpstan-type RehashResult array{
 *     success: bool,
 *     complete: bool,
 *     incomplete: bool,
 *     state: 'not_started'|'complete'|'partial'|'incomplete',
 *     submissions_total: int,
 *     submissions_rehashed: int,
 *     submissions_updated: int,
 *     submissions_errors: int,
 *     audit_errors: int,
 *     submissions_skipped: int,
 *     submissions_processed: int,
 *     errors: list<string>
 * }
 */
class KekRotation {

	private const KEY_LENGTH = 32;

	private KeyManager $key_manager;
	private CryptoAuthenticator $crypto_authenticator;
	private AuditLogger $audit_logger;

	public function __construct( KeyManager $key_manager, AuditLogger $audit_logger ) {
		$this->key_manager          = $key_manager;
		$this->crypto_authenticator = new CryptoAuthenticator( $key_manager );
		$this->audit_logger         = $audit_logger;
	}

	/**
	 * Rotates the KEK by re-encrypting all form DEKs.
	 *
	 * @param string $new_kek_base64 Base64-encoded new 256-bit KEK.
	 * @param bool   $dry_run        If true, validate without writing changes.
	 * @return array{
	 *     success: bool,
	 *     forms_total: int,
	 *     forms_rotated: int,
	 *     errors: string[],
	 *     new_kek_base64: string,
	 *     state: string
	 * }
	 * @throws \RuntimeException If old KEK is not available or new KEK is invalid.
	 */
	public function rotate( string $new_kek_base64, bool $dry_run = false ): array {
		$old_kek = '';
		$new_kek = '';
		$lock    = new CryptoMaintenanceLock();

		try {
			$lock->acquire();
			$old_kek = $this->key_manager->get_kek();
			$new_kek = $this->validate_and_decode_kek( $new_kek_base64 );

			if ( $old_kek === $new_kek ) {
				throw new \RuntimeException( 'New KEK must be different from current KEK.' );
			}

			$forms = Form::find_all();

			$result = array(
				'success'        => true,
				'forms_total'    => count( $forms ),
				'forms_rotated'  => 0,
				'errors'         => array(),
				'new_kek_base64' => $new_kek_base64,
				'state'          => $dry_run ? 'dry_run' : 'not_started',
			);

			if ( $dry_run ) {
				return $this->dry_run_rotate( $forms, $old_kek, $new_kek, $result );
			}

			return $this->execute_rotate( $old_kek, $new_kek, $result );

		} finally {
			try {
				// SEC-SOLL-05: Clear KEK material from memory.
				if ( function_exists( 'sodium_memzero' ) ) {
					if ( '' !== $old_kek ) {
						sodium_memzero( $old_kek );
					}
					if ( '' !== $new_kek ) {
						sodium_memzero( $new_kek );
					}
				}
			} finally {
				$lock->release();
			}
		}
	}

	/**
	 * Re-computes email_lookup_hash for all submissions after KEK rotation.
	 *
	 * Since the HMAC key is derived from the KEK (SEC-ENC-14), changing the KEK
	 * invalidates all existing lookup hashes. This method decrypts each submission
	 * to extract the email, then re-hashes with the new HMAC key.
	 *
	 * Must run BEFORE wp-config.php is updated (old KEK still in constant),
	 * because form DEKs in the DB are already re-encrypted with new KEK.
	 *
	 * @param string $new_kek_base64 Base64-encoded new KEK (same as used in rotate()).
	 * @param int    $batch_size     Submissions per batch (default 100).
	 * @param callable|null $progress_callback Called with (int $processed, int $total) per batch.
	 * @return RehashResult Detailed completion, row, and required-audit status.
	 */
	public function rehash_lookups(
		string $new_kek_base64,
		int $batch_size = 100,
		?callable $progress_callback = null
	): array {
		$new_kek      = '';
		$new_hmac_key = '';
		$forms_by_id  = array();
		$lock         = new CryptoMaintenanceLock();

		if ( $batch_size < 1 ) {
			throw new \RuntimeException( 'Batch size must be greater than zero.' );
		}

		try {
			$lock->acquire();
			$new_kek      = $this->validate_and_decode_kek( $new_kek_base64 );
			$new_hmac_key = $this->key_manager->derive_hmac_key_from_kek( $new_kek );

			$result = array(
				'success'               => true,
				'complete'              => false,
				'incomplete'            => true,
				'state'                 => 'not_started',
				'submissions_total'     => 0,
				'submissions_rehashed'  => 0,
				'submissions_updated'   => 0,
				'submissions_errors'    => 0,
				'audit_errors'          => 0,
				'submissions_skipped'   => 0,
				'submissions_processed' => 0,
				'errors'                => array(),
			);

			// Validate every re-wrapped form header with the NEW KEK.
			$forms       = Form::find_all();
			$forms_by_id = array();
			if ( ! $this->load_forms_for_rehash( $forms, $new_kek, $forms_by_id, $result ) ) {
				$result['incomplete'] = true;
				return $result;
			}

			// Count total submissions with lookup hashes.
			global $wpdb;
			$sub_table = Submission::get_table_name();

			$total_value = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM `{$sub_table}` WHERE email_lookup_hash IS NOT NULL AND email_lookup_hash != %s",
					''
				)
			);
			if ( null === $total_value || false === $total_value ) {
				$result['success']    = false;
				$result['incomplete'] = true;
				$result['errors'][]   = 'Could not count lookup rows before rehash.';
				return $result;
			}
			$total = (int) $total_value;
			if ( $total < 0 ) {
				$result['success']    = false;
				$result['incomplete'] = true;
				$result['errors'][]   = 'Lookup row count was invalid.';
				return $result;
			}

			$result['submissions_total'] = $total;

			try {
				$this->audit_logger->require_log(
					get_current_user_id(),
					'kek_rotation_rehash',
					null,
					null,
					sprintf( 'Intent: rehash lookup hashes for %d candidate submissions.', $total )
				);
			} catch ( \Throwable $audit_error ) {
				$result['success']    = false;
				$result['incomplete'] = true;
				++$result['audit_errors'];
				$result['errors'][] = 'Rehash intent audit failed; no lookup rows were changed: ' . $audit_error->getMessage();
				return $result;
			}

			$encryption = new EncryptionService( $this->key_manager );
			$this->process_lookup_batches( $wpdb, $sub_table, $encryption, $forms_by_id, $new_kek, $new_hmac_key, $batch_size, $total, $progress_callback, $result );

			$complete             = $result['submissions_processed'] === $total
				&& $result['submissions_rehashed'] === $total
				&& 0 === $result['submissions_skipped']
				&& 0 === $result['submissions_errors'];
			$result['success']    = $complete;
			$result['complete']   = $complete;
			$result['incomplete'] = ! $complete;
			$result['state']      = $complete ? 'complete' : ( $result['submissions_updated'] > 0 ? 'partial' : 'incomplete' );

			$audit_details = sprintf(
				'%s: %d/%d lookup rows rehashed or verified, %d database updates, %d skipped, %d row errors; successful row updates remain committed.',
				$complete ? 'Complete' : 'Incomplete',
				$result['submissions_rehashed'],
				$total,
				$result['submissions_updated'],
				$result['submissions_skipped'],
				$result['submissions_errors']
			);
			try {
				$this->audit_logger->require_log( get_current_user_id(), 'kek_rotation_rehash', null, null, $audit_details );
			} catch ( \Throwable $audit_error ) {
				$result['success']    = false;
				$result['complete']   = false;
				$result['incomplete'] = true;
				$result['state']      = $result['submissions_updated'] > 0 ? 'partial' : 'incomplete';
				++$result['audit_errors'];
				$result['errors'][] = 'Rehash audit event failed; already committed lookup/MAC updates were not rolled back: ' . $audit_error->getMessage();
			}

			return $result;

		} finally {
			try {
				// SEC-SOLL-05: Clear KEK, HMAC key, and decrypted DEKs from memory.
				if ( function_exists( 'sodium_memzero' ) ) {
					if ( '' !== $new_kek ) {
						sodium_memzero( $new_kek );
					}
					if ( '' !== $new_hmac_key ) {
						sodium_memzero( $new_hmac_key );
					}
				}
			} finally {
				$lock->release();
			}
		}
	}

	/**
	 * Authenticates all form wrappers before beginning any lookup mutation.
	 *
	 * @param Form[]               $forms      Forms whose wrappers now use the new KEK.
	 * @param string               $new_kek    Raw new KEK.
	 * @param array<int, Form>     $forms_by_id Output map of verified form metadata.
	 * @param RehashResult         $result     Rehash result state, updated by reference.
	 * @return bool True when every form wrapper authenticated.
	 */
	private function load_forms_for_rehash( array $forms, string $new_kek, array &$forms_by_id, array &$result ): bool {
		$legacy_guard_verified = false;
		foreach ( $forms as $form ) {
			$dek = '';
			try {
				if ( CryptoContext::LEGACY_VERSION === $form->crypto_version && ! $legacy_guard_verified ) {
					$this->crypto_authenticator->require_migration_guard_with_kek( $new_kek );
					$legacy_guard_verified = true;
				}
				$dek                      = $this->key_manager->decrypt_form_dek_with_kek(
					$new_kek,
					$form->id,
					$form->encrypted_dek,
					$form->dek_iv,
					$form->crypto_version,
					(string) $form->crypto_mac
				);
				$forms_by_id[ $form->id ] = $form;
			} catch ( \Throwable $error ) {
				$result['success']  = false;
				$result['errors'][] = sprintf( 'Form #%d: cannot authenticate wrapped DEK: %s', $form->id, $error->getMessage() );
			} finally {
				$this->clear_secret( $dek );
			}
		}

		return $result['success'];
	}

	/**
	 * Processes rehash candidates in bounded batches and reports row-level outcomes.
	 *
	 * @param \wpdb                  $wpdb              Database connection.
	 * @param string                 $table             Submission table.
	 * @param EncryptionService      $encryption        Authenticated decrypt service.
	 * @param array<int, Form>       $forms_by_id       Verified Form rows.
	 * @param string                 $new_kek           Raw new KEK.
	 * @param string                 $new_hmac_key      Purpose-derived lookup HMAC key.
	 * @param int                    $batch_size        Rows per batch.
	 * @param int                    $total             Candidate count snapshot.
	 * @param callable|null          $progress_callback Optional progress callback.
	 * @param RehashResult           $result            Mutable result structure.
	 */
	private function process_lookup_batches(
		\wpdb $wpdb,
		string $table,
		EncryptionService $encryption,
		array $forms_by_id,
		string $new_kek,
		string $new_hmac_key,
		int $batch_size,
		int $total,
		?callable $progress_callback,
		array &$result
	): void {
		$offset = 0;
		while ( $offset < $total ) {
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, form_id, encrypted_data, iv, auth_tag, crypto_version, crypto_mac, email_lookup_hash FROM `{$table}` WHERE email_lookup_hash IS NOT NULL AND email_lookup_hash != %s ORDER BY id ASC LIMIT %d OFFSET %d",
					'',
					$batch_size,
					$offset
				),
				ARRAY_A
			);

			if ( ! is_array( $rows ) ) {
				++$result['submissions_errors'];
				$result['success']  = false;
				$result['errors'][] = 'Lookup rehash batch query failed.';
				break;
			}
			if ( empty( $rows ) ) {
				if ( $result['submissions_processed'] !== $total ) {
					++$result['submissions_errors'];
					$result['success']  = false;
					$result['errors'][] = 'Lookup rehash stopped before all candidate rows were read.';
				}
				break;
			}

			foreach ( $rows as $row ) {
				++$result['submissions_processed'];
				$submission_id = (int) $row['id'];
				try {
					$row_status = $this->rehash_submission_row( $row, $forms_by_id, $new_kek, $new_hmac_key, $encryption );
					if ( null === $row_status ) {
						++$result['submissions_skipped'];
					} else {
						++$result['submissions_rehashed'];
						if ( 'updated' === $row_status ) {
							++$result['submissions_updated'];
						}
					}
				} catch ( \Throwable $error ) {
					++$result['submissions_skipped'];
					++$result['submissions_errors'];
					$result['success']  = false;
					$result['errors'][] = sprintf( 'Submission #%d: %s', $submission_id, $error->getMessage() );
				}
			}

			$offset += count( $rows );
			if ( null !== $progress_callback ) {
				try {
					$progress_callback( min( $offset, $total ), $total );
				} catch ( \Throwable $error ) {
					++$result['submissions_errors'];
					$result['success']  = false;
					$result['errors'][] = 'Progress reporting failed after row updates may have committed: ' . $error->getMessage();
					break;
				}
			}
		}

		if ( $result['submissions_processed'] !== $total && 0 === $result['submissions_errors'] ) {
			++$result['submissions_errors'];
			$result['success']  = false;
			$result['errors'][] = 'Rehash stopped before all candidate rows were processed.';
		}
	}

	/**
	 * Authenticates, rehashes, and atomically updates one submission lookup tuple.
	 *
	 * @param array<string, mixed> $row            Submission DB row.
	 * @param array<int, Form>     $forms_by_id    Verified Form rows.
	 * @param string               $new_kek        Raw new KEK.
	 * @param string               $new_hmac_key   Purpose-derived lookup HMAC key.
	 * @param EncryptionService     $encryption     Authenticated decrypt service.
	 * @return string|null Updated, already-current, or null if no email field exists.
	 * @throws \RuntimeException On missing metadata, authentication, decode, or storage failure.
	 */
	private function rehash_submission_row( array $row, array $forms_by_id, string $new_kek, string $new_hmac_key, EncryptionService $encryption ): ?string {
		global $wpdb;
		$submission_id = $this->required_positive_int( $row, 'id' );
		$form_id       = $this->required_positive_int( $row, 'form_id' );
		$form          = $forms_by_id[ $form_id ] ?? null;
		if ( ! $form instanceof Form ) {
			throw new \RuntimeException( sprintf( 'Owning form #%d is unavailable.', $form_id ) );
		}

		$submission_version = $this->read_crypto_version( $row, 'crypto_version', 'submission' );
		$email_hash         = $this->nullable_hash_value( $row['email_lookup_hash'] ?? null );
		$data               = $encryption->decrypt_submission_with_kek(
			$this->required_string( $row, 'encrypted_data' ),
			$this->required_string( $row, 'iv' ),
			$this->required_string( $row, 'auth_tag' ),
			$form->encrypted_dek,
			$form->dek_iv,
			$form_id,
			$submission_id,
			$form->crypto_version,
			$submission_version,
			(string) $form->crypto_mac,
			$this->required_mac( $row, 'crypto_mac', 'submission', $submission_id ),
			$email_hash,
			$new_kek
		);

		$email = $this->find_email_in_data( $data );
		if ( null === $email ) {
			return null;
		}

		$encrypted = $this->required_string( $row, 'encrypted_data' );
		$iv        = $this->required_string( $row, 'iv' );
		$auth_tag  = $this->required_string( $row, 'auth_tag' );
		$new_hash  = $this->key_manager->calculate_lookup_hash_with_key( $new_hmac_key, $email );
		$new_mac   = $this->crypto_authenticator->submission_mac_with_kek( $new_kek, $form_id, $submission_id, $submission_version, $encrypted, $iv, $auth_tag, $new_hash );
		$old_mac   = $this->required_mac( $row, 'crypto_mac', 'submission', $submission_id );

		if ( null !== $email_hash && hash_equals( $email_hash, $new_hash ) && hash_equals( $old_mac, $new_mac ) ) {
			return 'unchanged';
		}

		$updated = $wpdb->update(
			Submission::get_table_name(),
			array(
				'email_lookup_hash' => $new_hash,
				'crypto_mac'        => $new_mac,
			),
			array( 'id' => $submission_id ),
			array( '%s', '%s' ),
			array( '%d' )
		);
		if ( false === $updated || 0 === $updated ) {
			throw new \RuntimeException( 'Could not atomically update email lookup hash and submission MAC.' );
		}

		return 'updated';
	}

	/**
	 * Checks whether any submissions have email_lookup_hash values.
	 *
	 * @return bool True if lookup hashes exist that would be invalidated by rotation.
	 */
	public function has_lookup_hashes(): bool {
		global $wpdb;
		$table = Submission::get_table_name();

		$count = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM `{$table}` WHERE email_lookup_hash IS NOT NULL AND email_lookup_hash != %s",
				''
			)
		);

		return $count > 0;
	}

	/**
	 * Generates a new random KEK.
	 *
	 * @return string Base64-encoded 256-bit key (44 characters).
	 */
	public static function generate_kek(): string {
		return base64_encode( random_bytes( self::KEY_LENGTH ) );
	}

	/**
	 * Validates and decodes a base64-encoded KEK.
	 *
	 * @throws \RuntimeException If the key is invalid.
	 */
	private function validate_and_decode_kek( string $kek_base64 ): string {
		$kek = base64_decode( $kek_base64, true );

		if ( false === $kek || strlen( $kek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException(
				'KEK must be a valid base64-encoded 256-bit key '
				. '(32 bytes raw, 44 characters base64).'
			);
		}

		return $kek;
	}

	/**
	 * Dry-run: validates all DEKs can be decrypted and re-encrypted.
	 *
	 * @param Form[]               $forms   All forms.
	 * @param string               $old_kek Raw old KEK.
	 * @param string               $new_kek Raw new KEK.
	 * @param array<string, mixed> $result  Result array to populate.
	 * @return array<string, mixed> Populated result.
	 */
	private function dry_run_rotate( array $forms, string $old_kek, string $new_kek, array $result ): array {
		$legacy_guard_verified = false;
		$guard                 = get_option( CryptoAuthenticator::MIGRATION_GUARD_OPTION, false );
		foreach ( $forms as $form ) {
			$dek          = '';
			$verified_dek = '';

			try {
				if ( CryptoContext::LEGACY_VERSION === $form->crypto_version ) {
					$this->require_legacy_guard_with_kek( $old_kek, $legacy_guard_verified, is_array( $guard ) ? $guard : false );
				}
				$dek = $this->key_manager->decrypt_form_dek_with_kek(
					$old_kek,
					$form->id,
					$form->encrypted_dek,
					$form->dek_iv,
					$form->crypto_version,
					(string) $form->crypto_mac
				);

				// Every rotation writes a form-ID-bound version-1 wrapper.
				$re_encrypted = $this->key_manager->encrypt_form_dek_with_kek( $new_kek, $form->id, $dek, CryptoContext::AAD_VERSION );

				$verified_dek = $this->key_manager->decrypt_form_dek_with_kek(
					$new_kek,
					$form->id,
					$re_encrypted['encrypted_dek'],
					$re_encrypted['dek_iv'],
					CryptoContext::AAD_VERSION,
					$re_encrypted['crypto_mac']
				);

				if ( ! hash_equals( $dek, $verified_dek ) ) {
					throw new \RuntimeException( 'DEK verification failed after re-encryption.' );
				}

				++$result['forms_rotated'];
			} catch ( \Throwable $e ) {
				$result['errors'][] = sprintf(
					'Form #%d (%s): %s',
					$form->id,
					$form->title,
					$e->getMessage()
				);
				$result['success']  = false;
			} finally {
				if ( function_exists( 'sodium_memzero' ) ) {
					if ( '' !== $dek ) {
						sodium_memzero( $dek );
					}
					if ( '' !== $verified_dek ) {
						sodium_memzero( $verified_dek );
					}
				}
			}
		}

		try {
			$this->dry_run_validate_data_headers( $old_kek, $new_kek, $legacy_guard_verified, is_array( $guard ) ? $guard : false );
		} catch ( \Throwable $error ) {
			$result['errors'][] = $error->getMessage();
			$result['success']  = false;
		}

		return $result;
	}

	/**
	 * Validates submission/file headers and their new-key MACs without writing.
	 *
	 * @param string               $old_kek               Old KEK.
	 * @param string               $new_kek               New KEK.
	 * @param bool                 $legacy_guard_verified Existing old-key guard state.
	 * @param array<string, mixed>|false $guard             Existing migration guard.
	 */
	private function dry_run_validate_data_headers( string $old_kek, string $new_kek, bool &$legacy_guard_verified, array|false $guard ): void {
		global $wpdb;
		$submission_table = Submission::get_table_name();
		$file_table       = Submission::get_files_table_name();

		$submissions = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT id, form_id, encrypted_data, iv, auth_tag, email_lookup_hash, crypto_version, crypto_mac FROM `{$submission_table}` WHERE 1 = %d ORDER BY id ASC",
				1
			),
			ARRAY_A
		);
		if ( ! is_array( $submissions ) ) {
			throw new \RuntimeException( 'Could not load submission headers for KEK rotation dry-run.' );
		}

		foreach ( $submissions as $row ) {
			$id      = $this->required_positive_int( $row, 'id' );
			$form_id = $this->required_positive_int( $row, 'form_id' );
			$version = $this->read_crypto_version( $row, 'crypto_version', 'submission' );
			if ( CryptoContext::LEGACY_VERSION === $version ) {
				$this->require_legacy_guard_with_kek( $old_kek, $legacy_guard_verified, $guard );
			}

			$email_hash = $this->nullable_hash_value( $row['email_lookup_hash'] ?? null );
			$encrypted  = $this->required_string( $row, 'encrypted_data' );
			$iv         = $this->required_string( $row, 'iv' );
			$tag        = $this->required_string( $row, 'auth_tag' );
			$old_mac    = $this->required_mac( $row, 'crypto_mac', 'submission', $id );
			$this->crypto_authenticator->verify_submission_mac_with_kek( $old_kek, $form_id, $id, $version, $encrypted, $iv, $tag, $email_hash, $old_mac );
			$new_mac = $this->crypto_authenticator->submission_mac_with_kek( $new_kek, $form_id, $id, $version, $encrypted, $iv, $tag, $email_hash );
			$this->crypto_authenticator->verify_submission_mac_with_kek( $new_kek, $form_id, $id, $version, $encrypted, $iv, $tag, $email_hash, $new_mac );
		}

		$files = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT file.id, submission.form_id, file.submission_id, file.field_id, file.file_path, file.original_name, file.mime_type, file.file_size, file.encrypted_key, file.crypto_version, file.crypto_mac, file.crypto_cipher_hash FROM `{$file_table}` AS file INNER JOIN `{$submission_table}` AS submission ON submission.id = file.submission_id WHERE 1 = %d ORDER BY file.id ASC",
				1
			),
			ARRAY_A
		);
		if ( ! is_array( $files ) ) {
			throw new \RuntimeException( 'Could not load file headers for KEK rotation dry-run.' );
		}

		foreach ( $files as $row ) {
			$id            = $this->required_positive_int( $row, 'id' );
			$form_id       = $this->required_positive_int( $row, 'form_id' );
			$submission_id = $this->required_positive_int( $row, 'submission_id' );
			$field_id      = $this->required_positive_int( $row, 'field_id' );
			$version       = $this->read_crypto_version( $row, 'crypto_version', 'file' );
			if ( CryptoContext::LEGACY_VERSION === $version ) {
				$this->require_legacy_guard_with_kek( $old_kek, $legacy_guard_verified, $guard );
			}

			$path        = $this->required_string( $row, 'file_path' );
			$name        = $this->required_string( $row, 'original_name' );
			$mime        = $this->required_string( $row, 'mime_type' );
			$size        = $this->required_nonnegative_int( $row, 'file_size' );
			$cipher_hash = $this->required_hash( $row, 'crypto_cipher_hash', 'file' );
			$key         = $this->required_string( $row, 'encrypted_key' );
			$old_mac     = $this->required_mac( $row, 'crypto_mac', 'file', $id );
			$this->crypto_authenticator->verify_file_row_mac_with_kek( $old_kek, $form_id, $submission_id, $id, $field_id, $version, $path, $name, $mime, $size, $cipher_hash, $key, $old_mac );
			$new_mac = $this->crypto_authenticator->file_row_mac_with_kek( $new_kek, $form_id, $submission_id, $id, $field_id, $version, $path, $name, $mime, $size, $cipher_hash, $key );
			$this->crypto_authenticator->verify_file_row_mac_with_kek( $new_kek, $form_id, $submission_id, $id, $field_id, $version, $path, $name, $mime, $size, $cipher_hash, $key, $new_mac );
		}

		if ( is_array( $guard ) ) {
			$this->crypto_authenticator->resign_migration_guard( $old_kek, $new_kek, $guard );
		}
	}

	/**
	 * Executes KEK rotation with transaction and rollback support.
	 *
	 * Uses MySQL transaction to ensure atomicity: either all form DEKs
	 * are re-wrapped or none are (rollback on any failure).
	 *
	 * @param string               $old_kek Raw old KEK.
	 * @param string               $new_kek Raw new KEK.
	 * @param array<string, mixed> $result  Result array to populate.
	 * @return array<string, mixed> Populated result.
	 */
	private function execute_rotate( string $old_kek, string $new_kek, array $result ): array {
		global $wpdb;
		$form_table          = Form::get_table_name();
		$submission_table    = Submission::get_table_name();
		$file_table          = Submission::get_files_table_name();
		$audit_table         = $wpdb->prefix . 'dsgvo_audit_log';
		$transaction_started = false;
		$commit_attempted    = false;
		$rotated_form_ids    = array();
		$guard_updated       = false;

		try {
			$this->assert_rotation_tables_are_innodb( array( $form_table, $submission_table, $file_table, $wpdb->options, $audit_table ) );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Transaction control not available via $wpdb API.
			if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
				throw new \RuntimeException( 'Could not start KEK rotation transaction.' );
			}
			$transaction_started = true;

			$guard                 = $this->load_migration_guard_for_update();
			$legacy_guard_verified = false;
			if ( is_array( $guard ) ) {
				$this->crypto_authenticator->verify_migration_guard_with_kek( $old_kek, $guard );
				$legacy_guard_verified = true;
			}

			$forms = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, title, crypto_version, crypto_mac, encrypted_dek, dek_iv FROM `{$form_table}` WHERE 1 = %d ORDER BY id ASC FOR UPDATE",
					1
				),
				ARRAY_A
			);
			if ( ! is_array( $forms ) ) {
				throw new \RuntimeException( 'Could not load forms for KEK rotation.' );
			}
			$result['forms_total'] = count( $forms );

			foreach ( $forms as $form_row ) {
				$form_id            = $this->rotate_form_header( $form_row, $old_kek, $new_kek, $legacy_guard_verified, $guard );
				$rotated_form_ids[] = $form_id;
				++$result['forms_rotated'];
			}

			$submissions = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, form_id, encrypted_data, iv, auth_tag, email_lookup_hash, crypto_version, crypto_mac FROM `{$submission_table}` WHERE 1 = %d ORDER BY id ASC FOR UPDATE",
					1
				),
				ARRAY_A
			);
			if ( ! is_array( $submissions ) ) {
				throw new \RuntimeException( 'Could not load submissions for KEK rotation.' );
			}
			foreach ( $submissions as $row ) {
				$this->rotate_submission_header( $row, $old_kek, $new_kek, $legacy_guard_verified, $guard );
			}

			$files = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT file.id, submission.form_id, file.submission_id, file.field_id, file.file_path, file.original_name, file.mime_type, file.file_size, file.encrypted_key, file.crypto_version, file.crypto_mac, file.crypto_cipher_hash FROM `{$file_table}` AS file INNER JOIN `{$submission_table}` AS submission ON submission.id = file.submission_id WHERE 1 = %d ORDER BY file.id ASC FOR UPDATE",
					1
				),
				ARRAY_A
			);
			if ( ! is_array( $files ) ) {
				throw new \RuntimeException( 'Could not load file headers for KEK rotation.' );
			}
			foreach ( $files as $row ) {
				$this->rotate_file_header( $row, $old_kek, $new_kek, $legacy_guard_verified, $guard );
			}

			if ( is_array( $guard ) ) {
				$new_guard     = $this->crypto_authenticator->resign_migration_guard( $old_kek, $new_kek, $guard );
				$guard_updated = $wpdb->update(
					$wpdb->options,
					array( 'option_value' => maybe_serialize( $new_guard ) ),
					array( 'option_name' => CryptoAuthenticator::MIGRATION_GUARD_OPTION ),
					array( '%s' ),
					array( '%s' )
				);
				if ( false === $guard_updated || 0 === $guard_updated ) {
					throw new \RuntimeException( 'Could not re-sign the authenticated migration guard.' );
				}
			}

			// Required success audit is part of the same transaction as all wrapper,
			// row-MAC, lookup-root, and migration-guard updates.
			$this->audit_logger->require_log(
				get_current_user_id(),
				'kek_rotation',
				null,
				null,
				sprintf( 'KEK rotated: %d form wrappers re-encrypted and all crypto headers re-MACed', $result['forms_rotated'] )
			);

			$commit_attempted = true;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Transaction control.
			if ( false === $wpdb->query( 'COMMIT' ) ) {
				throw new \RuntimeException( 'Could not commit KEK rotation.' );
			}
			$transaction_started = false;
			$result['state']     = 'committed';
		} catch ( \Throwable $e ) {
			$transaction_status = 'not started';
			$state              = 'not_started';
			if ( $transaction_started ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Transaction rollback.
				$rollback_result    = $wpdb->query( 'ROLLBACK' );
				$transaction_status = $commit_attempted
					? 'commit outcome uncertain; rollback was attempted'
					: ( false === $rollback_result ? 'state uncertain; rollback failed' : 'rolled back' );
				if ( false !== $rollback_result && ! $commit_attempted ) {
					$result['forms_rotated'] = 0;
				} elseif ( false === $rollback_result ) {
					$result['errors'][] = 'Rollback failed; the persisted KEK rotation state is uncertain.';
				}
				$state               = $commit_attempted || false === $rollback_result ? 'uncertain' : 'rolled_back';
				$transaction_started = false;
			}

			$result['errors'][] = $e->getMessage();
			$result['success']  = false;
			$result['state']    = $state;

			try {
				$this->audit_logger->log(
					get_current_user_id(),
					'kek_rotation',
					null,
					null,
					sprintf( 'KEK rotation FAILED (%s): %s', $transaction_status, $e->getMessage() )
				);
			} catch ( \Throwable $audit_error ) {
				$result['errors'][] = 'KEK rotation failure could not be audited: ' . $audit_error->getMessage();
			}

			return $result;
		}

		foreach ( $rotated_form_ids as $form_id ) {
			Form::invalidate_cache( $form_id );
		}
		if ( false !== $guard_updated ) {
			wp_cache_delete( CryptoAuthenticator::MIGRATION_GUARD_OPTION, 'options' );
			wp_cache_delete( 'alloptions', 'options' );
		}

		return $result;
	}

	/**
	 * Re-wraps one form DEK as v1 and updates its version and MAC atomically.
	 *
	 * @param array<string, mixed> $row                   Locked form row.
	 * @param string               $old_kek               Old KEK.
	 * @param string               $new_kek               New KEK.
	 * @param bool                 $legacy_guard_verified Whether the old guard was verified.
	 * @param array<string, mixed>|false $guard            Locked old guard or false when absent.
	 * @return int Form ID.
	 */
	private function rotate_form_header( array $row, string $old_kek, string $new_kek, bool &$legacy_guard_verified, array|false $guard ): int {
		global $wpdb;
		$form_id      = $this->required_positive_int( $row, 'id' );
		$form_version = $this->read_crypto_version( $row, 'crypto_version', 'form' );
		if ( CryptoContext::LEGACY_VERSION === $form_version ) {
			$this->require_legacy_guard_with_kek( $old_kek, $legacy_guard_verified, $guard );
		}
		$old_mac      = $this->required_mac( $row, 'crypto_mac', 'form', $form_id );
		$dek          = '';
		$verified_dek = '';

		try {
			$dek = $this->key_manager->decrypt_form_dek_with_kek(
				$old_kek,
				$form_id,
				$this->required_string( $row, 'encrypted_dek' ),
				$this->required_string( $row, 'dek_iv' ),
				$form_version,
				$old_mac
			);

			$wrapped      = $this->key_manager->encrypt_form_dek_with_kek( $new_kek, $form_id, $dek, CryptoContext::AAD_VERSION );
			$verified_dek = $this->key_manager->decrypt_form_dek_with_kek(
				$new_kek,
				$form_id,
				$wrapped['encrypted_dek'],
				$wrapped['dek_iv'],
				CryptoContext::AAD_VERSION,
				$wrapped['crypto_mac']
			);

			if ( ! hash_equals( $dek, $verified_dek ) ) {
				throw new \RuntimeException( sprintf( 'Form #%d: DEK verification failed after re-wrapping.', $form_id ) );
			}

			$updated = $wpdb->update(
				Form::get_table_name(),
				array(
					'encrypted_dek'  => $wrapped['encrypted_dek'],
					'dek_iv'         => $wrapped['dek_iv'],
					'crypto_version' => CryptoContext::AAD_VERSION,
					'crypto_mac'     => $wrapped['crypto_mac'],
				),
				array( 'id' => $form_id ),
				array( '%s', '%s', '%d', '%s' ),
				array( '%d' )
			);
			if ( false === $updated || 0 === $updated ) {
				throw new \RuntimeException( sprintf( 'Form #%d wrapper update failed: %s', $form_id, esc_html( $wpdb->last_error ) ) );
			}

			return $form_id;
		} finally {
			$this->clear_secret( $dek );
			$this->clear_secret( $verified_dek );
		}
	}

	/**
	 * Re-MACs one submission row under the new KEK without changing its payload.
	 *
	 * @param array<string, mixed> $row                   Locked submission row.
	 * @param string               $old_kek               Old KEK.
	 * @param string               $new_kek               New KEK.
	 * @param bool                 $legacy_guard_verified Whether the old guard was verified.
	 * @param array<string, mixed>|false $guard            Locked old guard or false when absent.
	 */
	private function rotate_submission_header( array $row, string $old_kek, string $new_kek, bool &$legacy_guard_verified, array|false $guard ): void {
		global $wpdb;
		$id         = $this->required_positive_int( $row, 'id' );
		$form_id    = $this->required_positive_int( $row, 'form_id' );
		$version    = $this->read_crypto_version( $row, 'crypto_version', 'submission' );
		$email_hash = $this->nullable_hash_value( $row['email_lookup_hash'] ?? null );
		if ( CryptoContext::LEGACY_VERSION === $version ) {
			$this->require_legacy_guard_with_kek( $old_kek, $legacy_guard_verified, $guard );
		}

		$encrypted = $this->required_string( $row, 'encrypted_data' );
		$iv        = $this->required_string( $row, 'iv' );
		$tag       = $this->required_string( $row, 'auth_tag' );
		$old_mac   = $this->required_mac( $row, 'crypto_mac', 'submission', $id );
		$this->crypto_authenticator->verify_submission_mac_with_kek( $old_kek, $form_id, $id, $version, $encrypted, $iv, $tag, $email_hash, $old_mac );
		$new_mac = $this->crypto_authenticator->submission_mac_with_kek( $new_kek, $form_id, $id, $version, $encrypted, $iv, $tag, $email_hash );

		$updated = $wpdb->update(
			Submission::get_table_name(),
			array( 'crypto_mac' => $new_mac ),
			array( 'id' => $id ),
			array( '%s' ),
			array( '%d' )
		);
		if ( false === $updated || 0 === $updated ) {
			throw new \RuntimeException( sprintf( 'Submission #%d MAC update failed: %s', $id, esc_html( $wpdb->last_error ) ) );
		}
	}

	/**
	 * Re-MACs one file row under the new KEK without changing file data or path.
	 *
	 * @param array<string, mixed> $row                   Locked file row joined to its form ID.
	 * @param string               $old_kek               Old KEK.
	 * @param string               $new_kek               New KEK.
	 * @param bool                 $legacy_guard_verified Whether the old guard was verified.
	 * @param array<string, mixed>|false $guard            Locked old guard or false when absent.
	 */
	private function rotate_file_header( array $row, string $old_kek, string $new_kek, bool &$legacy_guard_verified, array|false $guard ): void {
		global $wpdb;
		$id            = $this->required_positive_int( $row, 'id' );
		$form_id       = $this->required_positive_int( $row, 'form_id' );
		$submission_id = $this->required_positive_int( $row, 'submission_id' );
		$field_id      = $this->required_positive_int( $row, 'field_id' );
		$version       = $this->read_crypto_version( $row, 'crypto_version', 'file' );
		if ( CryptoContext::LEGACY_VERSION === $version ) {
			$this->require_legacy_guard_with_kek( $old_kek, $legacy_guard_verified, $guard );
		}

		$path        = $this->required_string( $row, 'file_path' );
		$name        = $this->required_string( $row, 'original_name' );
		$mime        = $this->required_string( $row, 'mime_type' );
		$size        = $this->required_nonnegative_int( $row, 'file_size' );
		$cipher_hash = $this->required_hash( $row, 'crypto_cipher_hash', 'file' );
		$key         = $this->required_string( $row, 'encrypted_key' );
		$old_mac     = $this->required_mac( $row, 'crypto_mac', 'file', $id );

		$this->crypto_authenticator->verify_file_row_mac_with_kek( $old_kek, $form_id, $submission_id, $id, $field_id, $version, $path, $name, $mime, $size, $cipher_hash, $key, $old_mac );
		$new_mac = $this->crypto_authenticator->file_row_mac_with_kek( $new_kek, $form_id, $submission_id, $id, $field_id, $version, $path, $name, $mime, $size, $cipher_hash, $key );

		$updated = $wpdb->update(
			Submission::get_files_table_name(),
			array( 'crypto_mac' => $new_mac ),
			array( 'id' => $id ),
			array( '%s' ),
			array( '%d' )
		);
		if ( false === $updated || 0 === $updated ) {
			throw new \RuntimeException( sprintf( 'File row #%d MAC update failed: %s', $id, esc_html( $wpdb->last_error ) ) );
		}
	}

	/**
	 * Searches decrypted submission data for an email field value.
	 *
	 * Mirrors SubmitEndpoint::find_email_in_data() logic for consistency.
	 *
	 * @param array<string, mixed> $data Decrypted field values.
	 * @return string|null The first email address found, or null.
	 */
	private function find_email_in_data( array $data ): ?string {
		foreach ( $data as $value ) {
			if ( is_string( $value ) && is_email( $value ) ) {
				return $value;
			}
		}

		return null;
	}

	/**
	 * Reads an explicit persisted crypto version without coercing unknown values to legacy 0.
	 *
	 * @param array<string, mixed> $row    Database row.
	 * @param string               $column Version column name.
	 * @param string               $entity Entity label for internal errors.
	 * @return int Supported crypto version, either 0 or 1.
	 * @throws \RuntimeException If the version is missing or unsupported.
	 */
	private function read_crypto_version( array $row, string $column, string $entity ): int {
		if ( ! array_key_exists( $column, $row ) || ( ! is_int( $row[ $column ] ) && ! is_string( $row[ $column ] ) ) ) {
			throw new \RuntimeException( ucfirst( $entity ) . ' crypto version is missing.' );
		}

		$version = (string) $row[ $column ];
		if ( ! in_array( $version, array( '0', '1' ), true ) ) {
			throw new \RuntimeException( ucfirst( $entity ) . ' crypto version is unsupported.' );
		}

		return (int) $version;
	}

	/**
	 * Requires the signed migration manifest before handling any legacy v0 row.
	 *
	 * @param string $kek      Explicit KEK used for this rotation/rehash step.
	 * @param bool   $verified Reused verification flag for one operation.
	 * @param array<string, mixed>|false|null $guard Previously locked guard or null to read it.
	 */
	private function require_legacy_guard_with_kek( string $kek, bool &$verified, array|false|null $guard = null ): void {
		if ( $verified ) {
			return;
		}

		if ( null === $guard ) {
			$guard = get_option( CryptoAuthenticator::MIGRATION_GUARD_OPTION, false );
		}
		if ( ! is_array( $guard ) ) {
			throw new CryptoHeaderMigrationRequired( 'Authenticated crypto-header migration guard is required for version-0 rows.' );
		}
		$this->crypto_authenticator->verify_migration_guard_with_kek( $kek, $guard );
		$verified = true;
	}

	/**
	 * Validates the nullable subject lookup hash before it is MACed or rehashed.
	 *
	 * @param mixed $value Stored DB value.
	 * @return string|null HMAC-SHA256 hex or SQL NULL.
	 * @throws \RuntimeException If a non-empty value is malformed.
	 */
	private function nullable_hash_value( $value ): ?string {
		if ( null === $value || '' === $value ) {
			return null;
		}
		if ( ! is_string( $value ) || 1 !== preg_match( '/^[a-f0-9]{64}$/D', $value ) ) {
			throw new \RuntimeException( 'Email lookup hash metadata is malformed.' );
		}

		return $value;
	}

	/**
	 * Validates transactional storage engines before rewrapping any crypto headers.
	 *
	 * @param string[] $tables Trusted table names.
	 * @throws \RuntimeException If a table is absent or not InnoDB.
	 */
	private function assert_rotation_tables_are_innodb( array $tables ): void {
		global $wpdb;
		foreach ( $tables as $table ) {
			$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS WHERE Name = %s', $table ), ARRAY_A );
			if ( ! is_array( $status ) || 'INNODB' !== strtoupper( (string) ( $status['Engine'] ?? '' ) ) ) {
				throw new \RuntimeException( 'All KEK rotation header tables must use InnoDB.' );
			}
		}
	}

	/**
	 * Locks and reads the migration manifest option within the active transaction.
	 *
	 * @return array<string, mixed>|false Signed guard or false when absent.
	 */
	private function load_migration_guard_for_update(): array|false {
		global $wpdb;
		$options_table = $wpdb->options;
		$row           = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT option_value FROM `{$options_table}` WHERE option_name = %s FOR UPDATE",
				CryptoAuthenticator::MIGRATION_GUARD_OPTION
			),
			ARRAY_A
		);

		if ( null === $row ) {
			return false;
		}
		if ( ! isset( $row['option_value'] ) || ! is_string( $row['option_value'] ) ) {
			throw new \RuntimeException( 'Crypto-header migration guard storage is malformed.' );
		}

		$guard = maybe_unserialize( $row['option_value'] );
		if ( ! is_array( $guard ) ) {
			throw new \RuntimeException( 'Crypto-header migration guard is malformed.' );
		}

		return $guard;
	}

	/**
	 * Parses a required positive database identifier.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string $key Column.
	 * @return int Positive identifier.
	 */
	private function required_positive_int( array $row, string $key ): int {
		$value = $this->required_nonnegative_int( $row, $key );
		if ( $value < 1 ) {
			throw new \RuntimeException( sprintf( 'Crypto header field %s must be positive.', $key ) );
		}
		return $value;
	}

	/**
	 * Parses a required non-negative integer database field.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string $key Column.
	 * @return int Non-negative integer.
	 */
	private function required_nonnegative_int( array $row, string $key ): int {
		if ( ! array_key_exists( $key, $row ) || ( ! is_int( $row[ $key ] ) && ! is_string( $row[ $key ] ) ) ) {
			throw new \RuntimeException( sprintf( 'Crypto header field %s is missing.', $key ) );
		}
		$value = filter_var( $row[ $key ], FILTER_VALIDATE_INT );
		if ( false === $value || $value < 0 ) {
			throw new \RuntimeException( sprintf( 'Crypto header field %s is invalid.', $key ) );
		}
		return $value;
	}

	/**
	 * Parses a required string metadata field.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string $key Column.
	 * @return string Field value.
	 */
	private function required_string( array $row, string $key ): string {
		if ( ! array_key_exists( $key, $row ) || ! is_string( $row[ $key ] ) ) {
			throw new \RuntimeException( sprintf( 'Crypto header field %s is missing.', $key ) );
		}
		return $row[ $key ];
	}

	/**
	 * Parses a required 64-character lowercase MAC.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string $key MAC column.
	 * @param string $entity Entity label.
	 * @param int $id Row ID for a safe diagnostic.
	 * @return string MAC hex.
	 */
	private function required_mac( array $row, string $key, string $entity, int $id ): string {
		$value = $this->required_string( $row, $key );
		if ( 1 !== preg_match( '/^[a-f0-9]{64}$/D', $value ) ) {
			throw new \RuntimeException( sprintf( '%s row #%d has no valid %s.', ucfirst( $entity ), $id, $key ) );
		}
		return $value;
	}

	/**
	 * Parses a required 64-character lowercase digest.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string $key Digest column.
	 * @param string $entity Entity label.
	 * @return string Digest hex.
	 */
	private function required_hash( array $row, string $key, string $entity ): string {
		$value = $this->required_string( $row, $key );
		if ( 1 !== preg_match( '/^[a-f0-9]{64}$/D', $value ) ) {
			throw new \RuntimeException( ucfirst( $entity ) . ' crypto cipher hash is invalid.' );
		}
		return $value;
	}

	/**
	 * Zeroizes a secret when sodium is available.
	 *
	 * @param string $secret Secret bytes.
	 * @param-out string|null $secret Wiped secret or unchanged when sodium is unavailable.
	 */
	private function clear_secret( string &$secret ): void {
		if ( function_exists( 'sodium_memzero' ) && '' !== $secret ) {
			sodium_memzero( $secret );
		}
	}
}
