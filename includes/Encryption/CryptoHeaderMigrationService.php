<?php
/**
 * Seals existing version-0 metadata after an operator-verified baseline.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Audit\AuditLogger;

/**
 * Idempotently authenticates persisted crypto headers without re-encrypting data.
 *
 * This privileged maintenance service only signs rows after the operator has
 * supplied a fingerprint for an independently verified backup/integrity
 * baseline. It cannot establish integrity before that trusted baseline.
 */
final class CryptoHeaderMigrationService {

	private const BATCH_SIZE_MAX   = 500;
	private const FILE_STORAGE_DIR = 'dsgvo-form-files';

	private KeyManager $key_manager;
	private CryptoAuthenticator $authenticator;
	private AuditLogger $audit_logger;

	public function __construct( KeyManager $key_manager, CryptoAuthenticator $authenticator, AuditLogger $audit_logger ) {
		$this->key_manager   = $key_manager;
		$this->authenticator = $authenticator;
		$this->audit_logger  = $audit_logger;
	}

	/**
	 * Authenticates all existing row headers in restartable InnoDB batches.
	 *
	 * Encrypted payloads and encrypted key tuples are never rewritten. Existing
	 * valid MACs are verified and retained; an invalid existing MAC aborts rather
	 * than being replaced. The signed guard is installed only after every row has
	 * a valid MAC.
	 *
	 * @param string $baseline_fingerprint SHA-256 fingerprint of the externally verified backup/integrity baseline.
	 * @param int    $batch_size            Rows per transaction, from 1 through 500.
	 * @return array{complete: bool, already_complete: bool, forms: int, submissions: int, files: int, baseline_fingerprint: string}
	 * @throws \RuntimeException If the baseline, schema, row headers, or transaction is invalid.
	 */
	public function seal_existing_rows( string $baseline_fingerprint, int $batch_size = 100 ): array {
		if ( 1 !== preg_match( '/^[a-f0-9]{64}$/D', $baseline_fingerprint ) ) {
			throw new \RuntimeException( 'A SHA-256 trusted-baseline fingerprint is required.' );
		}

		if ( $batch_size < 1 || $batch_size > self::BATCH_SIZE_MAX ) {
			throw new \RuntimeException( 'Migration batch size must be from 1 through 500.' );
		}

		if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
			throw new \RuntimeException( 'Crypto-header migration is available only through an explicitly invoked WP-CLI maintenance command.' );
		}

		global $wpdb;
		$tables = array(
			'forms'       => Form::get_table_name(),
			'submissions' => Submission::get_table_name(),
			'files'       => Submission::get_files_table_name(),
		);
		$lock   = new CryptoMaintenanceLock();
		$kek    = '';
		try {
			$lock->acquire();
			$this->assert_innodb_tables(
				array_merge(
					array_values( $tables ),
					array( $wpdb->options, $wpdb->prefix . 'dsgvo_audit_log' )
				)
			);

			$existing_guard        = get_option( CryptoAuthenticator::MIGRATION_GUARD_OPTION, false );
			$allow_initial_v0_seal = false;
			if ( is_array( $existing_guard ) ) {
				if ( 'complete' === ( $existing_guard['state'] ?? null ) ) {
					$this->authenticator->verify_migration_guard( $existing_guard );
					if ( ! hash_equals( $baseline_fingerprint, $existing_guard['baseline_fingerprint'] ) ) {
						throw new \RuntimeException( 'The crypto-header guard was completed against a different trusted baseline.' );
					}
				} elseif ( 'in_progress' === ( $existing_guard['state'] ?? null ) ) {
					$this->authenticator->verify_migration_progress_guard( $existing_guard );
					if ( ! hash_equals( $baseline_fingerprint, $existing_guard['baseline_fingerprint'] ) ) {
						throw new \RuntimeException( 'Migration resume fingerprint does not match the authenticated initial baseline.' );
					}
					$allow_initial_v0_seal = true;
				} else {
					throw new \RuntimeException( 'Crypto-header migration guard state is invalid.' );
				}
			} elseif ( false !== $existing_guard && null !== $existing_guard ) {
				throw new \RuntimeException( 'An incomplete or malformed crypto-header guard exists; refusing to overwrite it.' );
			}

			$kek = $this->key_manager->get_kek();
			if ( false === $existing_guard || null === $existing_guard ) {
				$existing_guard = $this->authenticator->create_migration_progress_guard(
					$baseline_fingerprint,
					gmdate( 'Y-m-d H:i:s' ) . sprintf( '.%06d', (int) ( microtime( true ) * 1000000 ) % 1000000 )
				);
				if ( ! add_option( CryptoAuthenticator::MIGRATION_GUARD_OPTION, $existing_guard, '', false ) ) {
					throw new \RuntimeException( 'Could not record the authenticated initial migration baseline.' );
				}
				wp_cache_delete( CryptoAuthenticator::MIGRATION_GUARD_OPTION, 'options' );
				$allow_initial_v0_seal = true;
			}

			$counts = array(
				'forms'       => $this->seal_table( 'forms', $tables['forms'], $kek, $batch_size, $allow_initial_v0_seal ),
				'submissions' => $this->seal_table( 'submissions', $tables['submissions'], $kek, $batch_size, $allow_initial_v0_seal ),
				'files'       => $this->seal_table( 'files', $tables['files'], $kek, $batch_size, $allow_initial_v0_seal ),
			);

			$this->assert_no_unsealed_rows( $tables );

			if ( 'complete' === $existing_guard['state'] ) {
				return array(
					'complete'             => true,
					'already_complete'     => true,
					'forms'                => $counts['forms'],
					'submissions'          => $counts['submissions'],
					'files'                => $counts['files'],
					'baseline_fingerprint' => $baseline_fingerprint,
				);
			}

			$completed_at = gmdate( 'Y-m-d H:i:s' ) . sprintf( '.%06d', (int) ( microtime( true ) * 1000000 ) % 1000000 );
			$guard        = $this->authenticator->create_migration_guard(
				$baseline_fingerprint,
				$counts['forms'],
				$counts['submissions'],
				$counts['files'],
				$completed_at
			);

			$this->finalize_migration_guard( $baseline_fingerprint, $counts, $existing_guard, $guard );
			wp_cache_delete( CryptoAuthenticator::MIGRATION_GUARD_OPTION, 'options' );

			return array(
				'complete'             => true,
				'already_complete'     => false,
				'forms'                => $counts['forms'],
				'submissions'          => $counts['submissions'],
				'files'                => $counts['files'],
				'baseline_fingerprint' => $baseline_fingerprint,
			);
		} finally {
			try {
				if ( function_exists( 'sodium_memzero' ) && '' !== $kek ) {
					sodium_memzero( $kek );
				}
			} finally {
				$lock->release();
			}
		}
	}

	/**
	 * Seals one table in stable primary-key batches.
	 *
	 * @param string $kind      Logical row kind.
	 * @param string $table     Trusted table name.
	 * @param string $kek       Current raw KEK.
	 * @param int    $batch_size Maximum rows in each transaction.
	 * @param bool   $allow_initial_v0_seal Only an initial trusted-baseline run may sign unsealed v0 rows.
	 * @return int Total rows authenticated.
	 * @throws \RuntimeException If a row is malformed or a batch cannot commit.
	 */
	private function seal_table( string $kind, string $table, string $kek, int $batch_size, bool $allow_initial_v0_seal ): int {
		global $wpdb;
		$offset = 0;
		$count  = 0;

		while ( true ) {
			if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
				throw new \RuntimeException( 'Could not start crypto-header migration batch.' );
			}

			try {
				$rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT * FROM `{$table}` ORDER BY id ASC LIMIT %d OFFSET %d FOR UPDATE",
						$batch_size,
						$offset
					),
					ARRAY_A
				);
				if ( ! is_array( $rows ) ) {
					throw new \RuntimeException( 'Could not scan rows during crypto-header migration.' );
				}

				foreach ( $rows as $row ) {
					$this->seal_row( $kind, $table, $row, $kek, $allow_initial_v0_seal );
				}

				if ( false === $wpdb->query( 'COMMIT' ) ) {
					throw new \RuntimeException( 'Could not commit crypto-header migration batch.' );
				}
			} catch ( \Throwable $error ) {
				$wpdb->query( 'ROLLBACK' );
				throw new \RuntimeException( 'Crypto-header batch failed; encrypted row payloads were not changed.', 0, $error );
			}

			$rows_in_batch = count( $rows );
			$count        += $rows_in_batch;
			if ( $rows_in_batch < $batch_size ) {
				break;
			}
			$offset += $rows_in_batch;
		}

		return $count;
	}

	/**
	 * Authenticates an existing row or adds a MAC without changing payload fields.
	 *
	 * @param string               $kind Logical row kind.
	 * @param string               $table Trusted table name.
	 * @param array<string, mixed> $row Database row locked by the batch transaction.
	 * @param string               $kek Current raw KEK.
	 * @param bool                 $allow_initial_v0_seal Initial trusted-baseline operation.
	 */
	private function seal_row( string $kind, string $table, array $row, string $kek, bool $allow_initial_v0_seal ): void {
		$id      = $this->required_int( $row, 'id' );
		$version = $this->read_crypto_version( $row );
		$mac     = $row['crypto_mac'] ?? null;

		if ( null !== $mac && '' !== $mac && ! is_string( $mac ) ) {
			throw new \RuntimeException( sprintf( '%s row #%d has malformed crypto_mac metadata.', ucfirst( $kind ), $id ) );
		}

		if ( 'forms' === $kind ) {
			$encrypted_dek = $this->required_string( $row, 'encrypted_dek' );
			$dek_iv        = $this->required_string( $row, 'dek_iv' );
			if ( is_string( $mac ) && '' !== $mac ) {
				$this->authenticator->verify_form_mac_with_kek( $kek, $id, $version, $encrypted_dek, $dek_iv, $mac );
				return;
			}
			$this->assert_initial_v0_seal_allowed( $allow_initial_v0_seal, $version, 'form', $id );

			$new_mac = $this->authenticator->form_mac_with_kek( $kek, $id, $version, $encrypted_dek, $dek_iv );
			$this->update_header( $table, $id, array( 'crypto_mac' => $new_mac ), array( '%s' ) );
			return;
		}

		if ( 'submissions' === $kind ) {
			$form_id    = $this->required_int( $row, 'form_id' );
			$encrypted  = $this->required_string( $row, 'encrypted_data' );
			$iv         = $this->required_string( $row, 'iv' );
			$auth_tag   = $this->required_string( $row, 'auth_tag' );
			$email_hash = $this->nullable_string( $row, 'email_lookup_hash' );
			if ( is_string( $mac ) && '' !== $mac ) {
				$this->authenticator->verify_submission_mac_with_kek( $kek, $form_id, $id, $version, $encrypted, $iv, $auth_tag, $email_hash, $mac );
				return;
			}
			$this->assert_initial_v0_seal_allowed( $allow_initial_v0_seal, $version, 'submission', $id );

			$new_mac = $this->authenticator->submission_mac_with_kek( $kek, $form_id, $id, $version, $encrypted, $iv, $auth_tag, $email_hash );
			$this->update_header( $table, $id, array( 'crypto_mac' => $new_mac ), array( '%s' ) );
			return;
		}

		if ( 'files' === $kind ) {
			$this->seal_file_row( $table, $row, $id, $version, $mac, $kek, $allow_initial_v0_seal );
			return;
		}

		throw new \RuntimeException( 'Unsupported crypto-header migration table kind.' );
	}

	/**
	 * Authenticates file linkage and the actual on-disk packed ciphertext hash.
	 *
	 * @param string               $table Trusted file table.
	 * @param array<string, mixed> $row File row.
	 * @param int                  $file_id File-row ID.
	 * @param int                  $version Explicit file crypto version.
	 * @param mixed                $mac Stored row MAC.
	 * @param string               $kek Current raw KEK.
	 */
	private function seal_file_row( string $table, array $row, int $file_id, int $version, $mac, string $kek, bool $allow_initial_v0_seal ): void {
		$form_id       = $this->required_int( $row, 'form_id' );
		$submission_id = $this->required_int( $row, 'submission_id' );
		$field_id      = $this->required_int( $row, 'field_id' );
		$file_path     = $this->required_string( $row, 'file_path' );
		$original_name = $this->required_string( $row, 'original_name' );
		$mime_type     = $this->required_string( $row, 'mime_type' );
		$file_size     = $this->required_int( $row, 'file_size' );
		$encrypted_key = $this->required_string( $row, 'encrypted_key' );
		$packed_blob   = $this->read_encrypted_file_blob( $file_path );
		$cipher_hash   = hash( 'sha256', $packed_blob );
		$stored_hash   = $row['crypto_cipher_hash'] ?? null;

		if ( null !== $stored_hash && '' !== $stored_hash ) {
			if ( ! is_string( $stored_hash ) || ! hash_equals( $stored_hash, $cipher_hash ) ) {
				throw new \RuntimeException( sprintf( 'File row #%d stored cipher hash does not match its encrypted file.', $file_id ) );
			}
		}

		if ( is_string( $mac ) && '' !== $mac ) {
			if ( ! is_string( $stored_hash ) || '' === $stored_hash ) {
				throw new \RuntimeException( sprintf( 'File row #%d has a MAC but no cipher hash.', $file_id ) );
			}
			$this->authenticator->verify_file_row_mac_with_kek(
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
				$stored_hash,
				$encrypted_key,
				$mac
			);
			return;
		}
		$this->assert_initial_v0_seal_allowed( $allow_initial_v0_seal, $version, 'file', $file_id );

		$new_mac = $this->authenticator->file_row_mac_with_kek(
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
		$this->update_header(
			$table,
			$file_id,
			array(
				'crypto_mac'         => $new_mac,
				'crypto_cipher_hash' => $cipher_hash,
			),
			array( '%s', '%s' )
		);
	}

	/**
	 * Reads a protected encrypted file after rejecting traversal and symlinks.
	 *
	 * @param string $relative_path Stored path relative to the plugin file root.
	 * @return string Packed encrypted file bytes.
	 * @throws \RuntimeException If the path or file is invalid.
	 */
	private function read_encrypted_file_blob( string $relative_path ): string {
		if ( '' === $relative_path || str_starts_with( $relative_path, '/' ) || str_contains( $relative_path, '\\' ) || str_contains( $relative_path, "\0" ) ) {
			throw new \RuntimeException( 'Encrypted file path is absolute or malformed.' );
		}

		$segments = explode( '/', $relative_path );
		foreach ( $segments as $segment ) {
			if ( '' === $segment || '.' === $segment || '..' === $segment ) {
				throw new \RuntimeException( 'Encrypted file path contains an unsafe segment.' );
			}
		}

		$uploads = wp_upload_dir();
		if ( empty( $uploads['basedir'] ) ) {
			throw new \RuntimeException( 'WordPress upload directory is unavailable.' );
		}

		$base_dir = trailingslashit( $uploads['basedir'] ) . self::FILE_STORAGE_DIR;
		if ( is_link( $base_dir ) ) {
			throw new \RuntimeException( 'Encrypted file root must not be a symbolic link.' );
		}
		$real_base = realpath( $base_dir );
		if ( false === $real_base || ! is_dir( $real_base ) ) {
			throw new \RuntimeException( 'Encrypted file root does not exist.' );
		}

		$cursor = $real_base;
		foreach ( $segments as $segment ) {
			$cursor .= DIRECTORY_SEPARATOR . $segment;
			if ( is_link( $cursor ) ) {
				throw new \RuntimeException( 'Encrypted file path must not traverse symbolic links.' );
			}
		}

		$full_path = $real_base . DIRECTORY_SEPARATOR . implode( DIRECTORY_SEPARATOR, $segments );
		$real_path = realpath( $full_path );
		if ( false === $real_path || ! is_file( $real_path ) || ! is_readable( $real_path )
			|| 0 !== strpos( $real_path, $real_base . DIRECTORY_SEPARATOR )
		) {
			throw new \RuntimeException( 'Encrypted file is missing or outside the protected root.' );
		}

		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		WP_Filesystem();
		$contents = $wp_filesystem->get_contents( $real_path );
		if ( false === $contents || strlen( $contents ) < 29 ) {
			throw new \RuntimeException( 'Encrypted file is unreadable or malformed.' );
		}

		return $contents;
	}

	/**
	 * Updates only crypto-header metadata for a locked row.
	 *
	 * @param string               $table   Trusted table name.
	 * @param int                  $row_id  Row primary key.
	 * @param array<string, mixed> $data    Header fields.
	 * @param string[]             $formats wpdb format specifiers.
	 */
	private function update_header( string $table, int $row_id, array $data, array $formats ): void {
		global $wpdb;
		$updated = $wpdb->update( $table, $data, array( 'id' => $row_id ), $formats, array( '%d' ) );
		if ( false === $updated || 0 === $updated ) {
			throw new \RuntimeException( sprintf( 'Could not seal crypto header for row #%d: %s', $row_id, esc_html( $wpdb->last_error ) ) );
		}
	}

	/**
	 * Allows sealing only unsealed v0 rows during the initial trusted-baseline run.
	 *
	 * Version-1 rows are expected to have been MACed at creation and are never
	 * repaired by migration. A completed guard also disables all further signing.
	 *
	 * @param bool   $allow_initial_v0_seal Whether there is no completed guard yet.
	 * @param int    $version               Persisted row crypto version.
	 * @param string $entity                Row kind.
	 * @param int    $id                    Row ID.
	 * @throws \RuntimeException If the row is not eligible for baseline sealing.
	 */
	private function assert_initial_v0_seal_allowed( bool $allow_initial_v0_seal, int $version, string $entity, int $id ): void {
		if ( ! $allow_initial_v0_seal || CryptoContext::LEGACY_VERSION !== $version ) {
			throw new \RuntimeException(
				sprintf( '%s row #%d has no valid crypto_mac; only initial baseline v0 rows may be sealed.', ucfirst( $entity ), $id )
			);
		}
	}

	/**
	 * Ensures a database row contains a positive integer field.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string               $key Field name.
	 * @return int Field value.
	 * @throws \RuntimeException If missing, malformed, or not positive.
	 */
	private function required_int( array $row, string $key ): int {
		if ( ! array_key_exists( $key, $row ) || ( ! is_int( $row[ $key ] ) && ! is_string( $row[ $key ] ) ) ) {
			throw new \RuntimeException( sprintf( 'Required integer field %s is missing.', $key ) );
		}
		$value = filter_var( $row[ $key ], FILTER_VALIDATE_INT );
		if ( false === $value || $value < 1 ) {
			throw new \RuntimeException( sprintf( 'Required integer field %s is invalid.', $key ) );
		}

		return $value;
	}

	/**
	 * Ensures a database row contains a string field.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string               $key Field name.
	 * @return string Field value.
	 * @throws \RuntimeException If missing or not a string.
	 */
	private function required_string( array $row, string $key ): string {
		if ( ! array_key_exists( $key, $row ) || ! is_string( $row[ $key ] ) ) {
			throw new \RuntimeException( sprintf( 'Required string field %s is missing.', $key ) );
		}

		return $row[ $key ];
	}

	/**
	 * Reads a nullable string field without coercing unexpected values.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @param string               $key Field name.
	 * @return string|null Field value.
	 * @throws \RuntimeException If not a string or SQL NULL.
	 */
	private function nullable_string( array $row, string $key ): ?string {
		if ( ! array_key_exists( $key, $row ) || null === $row[ $key ] ) {
			return null;
		}
		if ( ! is_string( $row[ $key ] ) ) {
			throw new \RuntimeException( sprintf( 'Nullable string field %s is malformed.', $key ) );
		}

		return $row[ $key ];
	}

	/**
	 * Reads an explicit persisted crypto version without coercing unknown values to legacy 0.
	 *
	 * @param array<string, mixed> $row Database row.
	 * @return int Supported crypto version, either 0 or 1.
	 * @throws \RuntimeException If missing or unsupported.
	 */
	private function read_crypto_version( array $row ): int {
		if ( ! array_key_exists( 'crypto_version', $row ) || ( ! is_int( $row['crypto_version'] ) && ! is_string( $row['crypto_version'] ) ) ) {
			throw new \RuntimeException( 'Crypto version is missing.' );
		}
		$version = (string) $row['crypto_version'];
		if ( ! in_array( $version, array( '0', '1' ), true ) ) {
			throw new \RuntimeException( 'Crypto version is unsupported.' );
		}

		return (int) $version;
	}

	/**
	 * Verifies table engines permit atomic row-MAC migration batches.
	 *
	 * @param string[] $tables Table names.
	 * @throws \RuntimeException If any table is absent or non-InnoDB.
	 */
	private function assert_innodb_tables( array $tables ): void {
		global $wpdb;
		foreach ( $tables as $table ) {
			$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS WHERE Name = %s', $table ), ARRAY_A );
			if ( ! is_array( $status ) || 'INNODB' !== strtoupper( (string) ( $status['Engine'] ?? '' ) ) ) {
				throw new \RuntimeException( 'All crypto-header migration tables must use InnoDB.' );
			}
		}
	}

	/**
	 * Atomically changes the authenticated migration marker to complete and audits it.
	 *
	 * A failed audit/guard write leaves the authenticated in-progress marker in
	 * place, so public v0 reads stay blocked and a resume must present the same
	 * baseline fingerprint.
	 *
	 * @param string               $baseline_fingerprint Approved baseline fingerprint.
	 * @param array<string, int>   $counts               Sealed row counts by table.
	 * @param array<string, mixed> $progress_guard       Authenticated in-progress marker.
	 * @param array<string, mixed> $complete_guard       New authenticated complete marker.
	 * @throws \RuntimeException If completion, audit, or commit fails.
	 */
	private function finalize_migration_guard( string $baseline_fingerprint, array $counts, array $progress_guard, array $complete_guard ): void {
		global $wpdb;
		$transaction_started = false;
		$commit_attempted    = false;

		try {
			if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
				throw new \RuntimeException( 'Could not start crypto-header finalization transaction.' );
			}
			$transaction_started = true;

			$stored_guard = $this->load_migration_guard_for_update();
			if ( ! is_array( $stored_guard ) ) {
				throw new \RuntimeException( 'Authenticated migration progress guard disappeared before finalization.' );
			}
			$this->authenticator->verify_migration_progress_guard( $stored_guard );
			if ( ! hash_equals( $baseline_fingerprint, (string) $stored_guard['baseline_fingerprint'] )
				|| ! hash_equals( (string) $progress_guard['mac_root'], (string) $stored_guard['mac_root'] )
			) {
				throw new \RuntimeException( 'Migration baseline guard changed before finalization.' );
			}

			$updated = $wpdb->update(
				$wpdb->options,
				array( 'option_value' => maybe_serialize( $complete_guard ) ),
				array( 'option_name' => CryptoAuthenticator::MIGRATION_GUARD_OPTION ),
				array( '%s' ),
				array( '%s' )
			);
			if ( false === $updated || 0 === $updated ) {
				throw new \RuntimeException( 'Could not store the completed authenticated migration guard.' );
			}

			$this->audit_logger->require_log(
				get_current_user_id(),
				'crypto_header_migration',
				null,
				null,
				sprintf(
					'Authenticated crypto headers sealed: %d forms, %d submissions, %d files; baseline fingerprint %s',
					$counts['forms'],
					$counts['submissions'],
					$counts['files'],
					$baseline_fingerprint
				)
			);

			$commit_attempted = true;
			if ( false === $wpdb->query( 'COMMIT' ) ) {
				throw new \RuntimeException( 'Could not commit crypto-header migration guard and audit event.' );
			}
			$transaction_started = false;
		} catch ( \Throwable $error ) {
			$rollback_result = null;
			if ( $transaction_started ) {
				$rollback_result = $wpdb->query( 'ROLLBACK' );
			}
			if ( $commit_attempted || false === $rollback_result ) {
				throw new \RuntimeException( 'Crypto-header guard finalization outcome is uncertain; independently inspect the signed guard before enabling legacy reads.', 0, $error );
			}
			throw new \RuntimeException( 'Crypto-header finalization failed; the in-progress guard remains and legacy reads stay disabled.', 0, $error );
		}
	}

	/**
	 * Locks and reads the guard option row during finalization.
	 *
	 * @return array<string, mixed>|false Progress guard or false when absent.
	 * @throws \RuntimeException If the option row is malformed.
	 */
	private function load_migration_guard_for_update(): array|false {
		global $wpdb;
		$table = $wpdb->options;

		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT option_value FROM `{$table}` WHERE option_name = %s FOR UPDATE",
				CryptoAuthenticator::MIGRATION_GUARD_OPTION
			),
			ARRAY_A
		);
		if ( null === $row ) {
			return false;
		}
		if ( ! is_array( $row ) || ! isset( $row['option_value'] ) || ! is_string( $row['option_value'] ) ) {
			throw new \RuntimeException( 'Crypto-header migration guard storage is malformed.' );
		}

		$guard = maybe_unserialize( $row['option_value'] );
		if ( ! is_array( $guard ) ) {
			throw new \RuntimeException( 'Crypto-header migration guard value is malformed.' );
		}

		return $guard;
	}

	/**
	 * Confirms all current rows have nonempty authenticated header MACs.
	 *
	 * @param array<string, string> $tables Logical type => table name.
	 * @throws \RuntimeException If an unsealed row remains.
	 */
	private function assert_no_unsealed_rows( array $tables ): void {
		global $wpdb;
		foreach ( $tables as $kind => $table ) {
			$count = (int) $wpdb->get_var(
				$wpdb->prepare( "SELECT COUNT(*) FROM `{$table}` WHERE crypto_mac IS NULL OR crypto_mac = %s", '' )
			);
			if ( $count > 0 ) {
				throw new \RuntimeException( sprintf( 'Migration incomplete: %d %s rows remain unsealed.', $count, $kind ) );
			}
		}
	}
}
