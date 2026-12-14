<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use Brain\Monkey\Functions;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Encryption\CryptoAuthenticator;
use WpDsgvoForm\Encryption\CryptoContext;
use WpDsgvoForm\Encryption\CryptoHeaderMigrationService;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Tests\TestCase;
use Mockery;

/**
 * Unit tests for explicit crypto-header baseline migration.
 *
 * Every DB and filesystem operation below is a test-only in-memory/mock fixture.
 * The tests never invoke a production database, migration command, or key cutover.
 *
 * @package WpDsgvoForm\Tests\Unit\Encryption
 */
#[CoversClass(CryptoHeaderMigrationService::class)]
class CryptoHeaderMigrationServiceTest extends TestCase {

	private KeyManager $key_manager;
	private CryptoAuthenticator $authenticator;
	private AuditLogger $audit_logger;
	private CryptoHeaderMigrationService $migration;
	private object $wpdb;
	private string $temp_root;
	private array $rows = array( 'forms' => array(), 'submissions' => array(), 'files' => array() );
	private mixed $guard = false;
	private array $option_values = array();
	private array $updates = array();
	private ?array $fail_update_for = null;
	private array $transaction_snapshot = array();
	private array $database_events = array();
	private string $maintenance_lock_result = '1';
	private bool $allow_guard_option_insert = true;
	private string $table_engine = 'InnoDB';
	private ?string $fail_scan_for = null;
	private bool $fail_batch_start = false;
	private bool $fail_batch_commit = false;
	private bool $hide_guard_row_for_update = false;
	private bool $fail_guard_update = false;
	private bool $override_final_guard_row = false;
	private ?string $guard_row_mode = null;
	private string|false|null $filesystem_contents_override = null;
	private int $start_transaction_count = 0;
	private ?int $fail_start_transaction_number = null;
	private int $commit_count = 0;
	private ?int $fail_commit_number = null;

	protected function setUp(): void {
		parent::setUp();

		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) ) {
			define( 'DSGVO_FORM_ENCRYPTION_KEY', base64_encode( str_repeat( "\x01", 32 ) ) );
		}
		if ( ! defined( 'WP_CLI' ) ) {
			define( 'WP_CLI', true );
		}

		$this->key_manager   = new KeyManager();
		$this->authenticator = new CryptoAuthenticator( $this->key_manager );
		$this->audit_logger  = Mockery::mock( AuditLogger::class );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();
		$this->migration = new CryptoHeaderMigrationService( $this->key_manager, $this->authenticator, $this->audit_logger );

		$this->temp_root = sys_get_temp_dir() . '/wpdsgvo-crypto-migration-' . bin2hex( random_bytes( 8 ) );
		mkdir( $this->temp_root . '/dsgvo-form-files', 0700, true );

		Functions\when( 'get_option' )->alias(
			function ( string $option, $default = false ) {
				if ( CryptoAuthenticator::MIGRATION_GUARD_OPTION === $option ) {
					return $this->guard;
				}
				return $this->option_values[ $option ] ?? $default;
			}
		);
		Functions\when( 'add_option' )->alias(
			function ( string $option, $value ): bool {
				if ( CryptoAuthenticator::MIGRATION_GUARD_OPTION === $option && ! $this->allow_guard_option_insert ) {
					return false;
				}
				if ( CryptoAuthenticator::MIGRATION_GUARD_OPTION === $option && false !== $this->guard ) {
					return false;
				}
				$this->option_values[ $option ] = $value;
				if ( CryptoAuthenticator::MIGRATION_GUARD_OPTION === $option ) {
					$this->guard = $value;
				}
				return true;
			}
		);
		Functions\when( 'update_option' )->alias(
			function ( string $option, $value ): bool {
				$this->option_values[ $option ] = $value;
				if ( CryptoAuthenticator::MIGRATION_GUARD_OPTION === $option ) {
					$this->guard = $value;
				}
				return true;
			}
		);
		Functions\when( 'delete_option' )->alias(
			function ( string $option ): bool {
				$existed = array_key_exists( $option, $this->option_values ) || CryptoAuthenticator::MIGRATION_GUARD_OPTION === $option && false !== $this->guard;
				unset( $this->option_values[ $option ] );
				if ( CryptoAuthenticator::MIGRATION_GUARD_OPTION === $option ) {
					$this->guard = false;
				}
				return $existed;
			}
		);
		Functions\when( 'maybe_serialize' )->alias(
			static fn ( $value ) => is_array( $value ) ? serialize( $value ) : $value
		);
		Functions\when( 'maybe_unserialize' )->alias(
			static function ( $value ) {
				if ( ! is_string( $value ) ) {
					return $value;
				}
				$decoded = @unserialize( $value ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize
				return false === $decoded ? $value : $decoded;
			}
		);
		Functions\when( 'wp_cache_delete' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => $this->temp_root ) );
		Functions\when( 'trailingslashit' )->alias( static fn ( string $path ): string => rtrim( $path, '/\\' ) . '/' );
		Functions\when( 'WP_Filesystem' )->justReturn( true );

		$filesystem = Mockery::mock( 'WP_Filesystem_Base' );
		$filesystem->shouldReceive( 'get_contents' )->andReturnUsing(
			function ( string $path ) {
				if ( null !== $this->filesystem_contents_override ) {
					return $this->filesystem_contents_override;
				}
				$contents = file_get_contents( $path );
				return false === $contents ? false : $contents;
			}
		);
		$GLOBALS['wp_filesystem'] = $filesystem;

		$this->install_fake_database();
	}

	protected function tearDown(): void {
		$this->remove_tree( $this->temp_root );
		unset( $GLOBALS['wpdb'], $GLOBALS['wp_filesystem'] );
		parent::tearDown();
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_seals_v0_rows_and_verifies_existing_v1_macs_without_changing_payloads(): void {
		$old_kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $old_kek );
		$original_payloads = $this->payload_snapshot( $this->rows );
		$fingerprint = hash( 'sha256', 'externally verified test backup baseline' );
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 7, 'crypto_header_migration', null, null, Mockery::type( 'string' ) )
			->andReturnNull();

		$result = $this->migration->seal_existing_rows( $fingerprint, 1 );

		$this->assertTrue( $result['complete'] );
		$this->assertFalse( $result['already_complete'] );
		$this->assertSame( 2, $result['forms'] );
		$this->assertSame( 2, $result['submissions'] );
		$this->assertSame( 2, $result['files'] );
		$this->assertSame( $fingerprint, $result['baseline_fingerprint'] );
		$this->assertNotFalse( $this->guard );
		$this->authenticator->verify_migration_guard( $this->guard );
		$this->assertSame( $original_payloads, $this->payload_snapshot( $this->rows ) );

		foreach ( $this->rows['forms'] as $form ) {
			$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $form['crypto_mac'] );
			$this->authenticator->verify_form_mac_with_kek(
				$old_kek,
				(int) $form['id'],
				(int) $form['crypto_version'],
				$form['encrypted_dek'],
				$form['dek_iv'],
				$form['crypto_mac']
			);
		}
		foreach ( $this->rows['submissions'] as $submission ) {
			$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $submission['crypto_mac'] );
			$this->authenticator->verify_submission_mac_with_kek(
				$old_kek,
				(int) $submission['form_id'],
				(int) $submission['id'],
				(int) $submission['crypto_version'],
				$submission['encrypted_data'],
				$submission['iv'],
				$submission['auth_tag'],
				$submission['email_lookup_hash'],
				$submission['crypto_mac']
			);
		}
		foreach ( $this->rows['files'] as $file ) {
			$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $file['crypto_mac'] );
			$this->assertSame( hash( 'sha256', $this->file_contents( $file['file_path'] ) ), $file['crypto_cipher_hash'] );
			$this->authenticator->verify_file_row_mac_with_kek(
				$old_kek,
				(int) $file['form_id'],
				(int) $file['submission_id'],
				(int) $file['id'],
				(int) $file['field_id'],
				(int) $file['crypto_version'],
				$file['file_path'],
				$file['original_name'],
				$file['mime_type'],
				(int) $file['file_size'],
				$file['crypto_cipher_hash'],
				$file['encrypted_key'],
				$file['crypto_mac']
			);
		}
	}

	public static function invalid_baseline_or_batch_arguments(): array {
		return array(
			'malformed baseline fingerprint' => array( 'bad-baseline', 10, 'SHA-256 trusted-baseline fingerprint is required' ),
			'zero batch size' => array( str_repeat( 'a', 64 ), 0, 'batch size must be from 1 through 500' ),
			'batch size above maximum' => array( str_repeat( 'a', 64 ), 501, 'batch size must be from 1 through 500' ),
		);
	}

	#[DataProvider( 'invalid_baseline_or_batch_arguments' )]
	public function test_invalid_baseline_or_batch_size_is_rejected_before_lock_or_reads( string $fingerprint, int $batch_size, string $message ): void {
		try {
			$this->migration->seal_existing_rows( $fingerprint, $batch_size );
			$this->fail( 'Invalid migration arguments must be rejected before data access.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( $message, $exception->getMessage() );
		}

		$this->assertSame( array(), $this->database_events, 'Precondition failures must not acquire locks, read rows, or write.' );
		$this->assertSame( array(), $this->updates );
		$this->assertFalse( $this->guard );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_completed_guard_is_idempotent_and_preserves_authenticated_rows(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		foreach ( array( 'forms', 'submissions', 'files' ) as $kind ) {
			$this->rows[ $kind ] = array_values( array_filter( $this->rows[ $kind ], static fn ( array $row ): bool => 1 === (int) $row['crypto_version'] ) );
		}
		$fingerprint = hash( 'sha256', 'already completed fixture baseline' );
		$this->guard = $this->authenticator->create_migration_guard( $fingerprint, 1, 1, 1, '2026-12-14T00:00:00Z' );
		$payloads = $this->payload_snapshot( $this->rows );

		$result = $this->migration->seal_existing_rows( $fingerprint, 10 );

		$this->assertTrue( $result['complete'] );
		$this->assertTrue( $result['already_complete'] );
		$this->assertSame( 1, $result['forms'] );
		$this->assertSame( 1, $result['submissions'] );
		$this->assertSame( 1, $result['files'] );
		$this->assertSame( $payloads, $this->payload_snapshot( $this->rows ) );
		$this->assertSame( array(), $this->updates, 'A completed migration verifies existing headers but never re-signs them.' );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_failed_progress_guard_insert_stops_before_row_reads(): void {
		$this->allow_guard_option_insert = false;
		$fingerprint = hash( 'sha256', 'guard insert failure baseline' );

		try {
			$this->migration->seal_existing_rows( $fingerprint, 10 );
			$this->fail( 'Migration must not scan or seal rows if its initial progress guard cannot be persisted.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Could not record the authenticated initial migration baseline', $exception->getMessage() );
		}

		$this->assertFalse( $this->guard );
		$this->assertSame( array(), $this->updates );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_non_innodb_table_fails_before_migration_row_reads_and_releases_lock(): void {
		$this->table_engine = 'MyISAM';
		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'engine fixture baseline' ), 10 );
			$this->fail( 'Migration must reject storage without transactional semantics.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'must use InnoDB', $exception->getMessage() );
		}

		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_migration_start_transaction_failure_does_not_scan_or_mutate_rows(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::LEGACY_VERSION, $kek ) );
		$original = $this->payload_snapshot( $this->rows );
		$this->fail_batch_start = true;

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'transaction start failure baseline' ), 10 );
			$this->fail( 'Migration must fail when an InnoDB batch cannot start.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Could not start crypto-header migration batch', $exception->getMessage() );
		}

		$this->assertSame( $original, $this->payload_snapshot( $this->rows ) );
		$this->assertSame( array(), $this->updates );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_migration_scan_failure_rolls_back_batch_and_retains_in_progress_guard(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::LEGACY_VERSION, $kek ) );
		$original = $this->payload_snapshot( $this->rows );
		$this->fail_scan_for = 'dsgvo_forms';

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'scan failure baseline' ), 10 );
			$this->fail( 'A failed locked-row scan must abort its migration batch.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Could not scan rows during crypto-header migration', $exception->getPrevious()->getMessage() );
		}

		$this->assertSame( $original, $this->payload_snapshot( $this->rows ) );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => 'ROLLBACK' === $event ) );
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_completed_migration_run_is_idempotent_and_does_not_rewrite_headers(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		foreach ( array( 'forms', 'submissions', 'files' ) as $kind ) {
			$this->rows[ $kind ] = array_values( array_filter( $this->rows[ $kind ], static fn ( array $row ): bool => 1 === (int) $row['crypto_version'] ) );
		}
		$fingerprint = hash( 'sha256', 'idempotent completed migration baseline' );
		$this->guard = $this->authenticator->create_migration_guard( $fingerprint, 1, 1, 1, '2026-12-14T00:00:00Z' );
		$before = $this->payload_snapshot( $this->rows );

		$result = $this->migration->seal_existing_rows( $fingerprint, 10 );

		$this->assertTrue( $result['complete'] );
		$this->assertTrue( $result['already_complete'] );
		$this->assertSame( array( 1, 1, 1 ), array( $result['forms'], $result['submissions'], $result['files'] ) );
		$this->assertSame( $before, $this->payload_snapshot( $this->rows ) );
		$this->assertSame( array(), $this->updates );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_valid_progress_guard_resumes_initial_v0_sealing_with_same_baseline(): void {
		$kek = $this->key_manager->get_kek();
		$fingerprint = hash( 'sha256', 'resumed initial baseline fixture' );
		$this->guard = $this->authenticator->create_migration_progress_guard( $fingerprint, '2026-12-14T00:00:00Z' );
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::LEGACY_VERSION, $kek ) );

		$result = $this->migration->seal_existing_rows( $fingerprint, 10 );

		$this->assertTrue( $result['complete'] );
		$this->assertFalse( $result['already_complete'] );
		$this->assertSame( 1, $result['forms'] );
		$this->assertSame( 'complete', $this->guard['state'] );
		$this->authenticator->verify_migration_guard( $this->guard );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $this->rows['forms'][0]['crypto_mac'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_completed_guard_state_rejects_an_unrecognized_state(): void {
		$guard = $this->authenticator->create_migration_guard( hash( 'sha256', 'bad state fixture' ), 0, 0, 0, '2026-12-14T00:00:00Z' );
		$guard['state'] = 'unknown';
		$this->guard = $guard;

		try {
			$this->migration->seal_existing_rows( $guard['baseline_fingerprint'], 10 );
			$this->fail( 'Unknown migration guard states must fail closed.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'guard state is invalid', $exception->getMessage() );
		}

		$this->assertSame( array(), $this->updates );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_non_array_migration_guard_cannot_be_replaced_or_resumed(): void {
		$this->guard = 'malformed-option-value';
		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'malformed existing guard fixture' ), 10 );
			$this->fail( 'A malformed existing migration guard must not be overwritten.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'refusing to overwrite it', $exception->getMessage() );
		}

		$this->assertSame( 'malformed-option-value', $this->guard );
		$this->assertSame( array(), $this->updates );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_tampered_in_progress_guard_is_rejected_before_migration_rows_are_read(): void {
		$fingerprint = hash( 'sha256', 'tampered progress baseline' );
		$this->guard = $this->authenticator->create_migration_progress_guard( $fingerprint, '2026-12-14T00:00:00Z' );
		$this->guard['mac_root'][0] = '0' === $this->guard['mac_root'][0] ? '1' : '0';
		$before = $this->payload_snapshot( $this->rows );

		try {
			$this->migration->seal_existing_rows( $fingerprint, 10 );
			$this->fail( 'A corrupted progress guard must never authorize a resumed migration.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'progress guard is missing or invalid', $exception->getMessage() );
		}

		$this->assertSame( $before, $this->payload_snapshot( $this->rows ), 'The failed resume must not mutate any migration row.' );
		$this->assertSame( array(), $this->updates );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_resumed_migration_requires_the_original_progress_fingerprint(): void {
		$fingerprint = hash( 'sha256', 'progress original baseline' );
		$this->guard = $this->authenticator->create_migration_progress_guard( $fingerprint, '2026-12-14T00:00:00Z' );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'different progress baseline' ), 10 );
			$this->fail( 'A resumed migration must remain bound to its first trusted baseline.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'resume fingerprint does not match', $exception->getMessage() );
		}

		$this->assertSame( array(), $this->updates );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_unsealed_rows_prevent_complete_migration_result(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::LEGACY_VERSION, $kek ) );
		$method = new \ReflectionMethod( CryptoHeaderMigrationService::class, 'assert_no_unsealed_rows' );
		try {
			$method->invoke( $this->migration, array(
				'forms' => 'wp_dsgvo_forms',
				'submissions' => 'wp_dsgvo_submissions',
				'files' => 'wp_dsgvo_submission_files',
			) );
			$this->fail( 'A persisted row with a missing MAC must block migration completion.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Migration incomplete: 1 forms rows remain unsealed.', $exception->getMessage() );
		}

		$this->assertNull( $this->rows['forms'][0]['crypto_mac'] );
		$this->assertSame( array(), $this->updates );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_malformed_form_mac_type_is_not_coerced_or_repaired(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::AAD_VERSION, $kek, str_repeat( 'a', 64 ) ) );
		$this->rows['forms'][0]['crypto_mac'] = array( 'not-a-mac' );
		$before = $this->payload_snapshot( $this->rows );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'malformed mac fixture' ), 10 );
			$this->fail( 'Malformed MAC metadata must not be replaced by migration.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'malformed crypto_mac metadata', $exception->getPrevious()->getMessage() );
		}

		$this->assertSame( $before, $this->payload_snapshot( $this->rows ) );
		$this->assertSame( array(), $this->updates );
	}

	public static function malformed_form_header_rows(): array {
		return array(
			'missing row ID' => array( 'missing_id', 'Required integer field id is missing.' ),
			'wrong row ID type' => array( 'id_type', 'Required integer field id is missing.' ),
			'zero row ID' => array( 'zero_id', 'Required integer field id is invalid.' ),
			'missing version' => array( 'missing_version', 'Crypto version is missing.' ),
			'unsupported version' => array( 'unsupported_version', 'Crypto version is unsupported.' ),
			'missing wrapper' => array( 'missing_wrapper', 'Required string field encrypted_dek is missing.' ),
			'missing wrapper IV' => array( 'missing_iv', 'Required string field dek_iv is missing.' ),
		);
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	#[DataProvider( 'malformed_form_header_rows' )]
	public function test_malformed_form_header_metadata_fails_closed_without_signing( string $defect, string $message ): void {
		$kek = $this->key_manager->get_kek();
		$row = $this->make_form_row( 1, CryptoContext::LEGACY_VERSION, $kek );
		switch ( $defect ) {
			case 'missing_id':
				unset( $row['id'] );
				break;
			case 'id_type':
				$row['id'] = array( 1 );
				break;
			case 'zero_id':
				$row['id'] = 0;
				break;
			case 'missing_version':
				unset( $row['crypto_version'] );
				break;
			case 'unsupported_version':
				$row['crypto_version'] = 99;
				break;
			case 'missing_wrapper':
				unset( $row['encrypted_dek'] );
				break;
			case 'missing_iv':
				unset( $row['dek_iv'] );
				break;
		}
		$this->rows['forms'] = array( $row );
		$before = $this->payload_snapshot( $this->rows );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'malformed form row baseline' ), 10 );
			$this->fail( 'Malformed crypto-header metadata must not be signed.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( $message, $exception->getPrevious()->getMessage() );
		}

		$this->assertSame( $before, $this->payload_snapshot( $this->rows ) );
		$this->assertSame( array(), $this->updates );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_file_mac_without_cipher_hash_is_rejected_not_repaired(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][1] );
		$this->rows['files'][0]['crypto_cipher_hash'] = null;
		$existing_mac = $this->rows['files'][0]['crypto_mac'];

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'missing file hash fixture' ), 10 );
			$this->fail( 'An existing file MAC without its packed-cipher hash must not be silently repaired.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'has a MAC but no cipher hash', $exception->getPrevious()->getMessage() );
		}

		$this->assertSame( $existing_mac, $this->rows['files'][0]['crypto_mac'] );
		$this->assertNull( $this->rows['files'][0]['crypto_cipher_hash'] );
		$this->assertSame( array(), $this->updates );
	}

	public static function missing_file_header_strings(): array {
		return array(
			'missing encrypted file path' => array( 'file_path', 'Required string field file_path is missing.' ),
			'missing wrapped file key' => array( 'encrypted_key', 'Required string field encrypted_key is missing.' ),
		);
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	#[DataProvider( 'missing_file_header_strings' )]
	public function test_missing_required_file_header_string_is_not_repaired( string $column, string $message ): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		unset( $this->rows['files'][0][ $column ] );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'missing file header field baseline' ), 10 );
			$this->fail( 'A missing file header field must not be normalized or signed.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( $message, $exception->getPrevious()->getMessage() );
		}

		$this->assertSame( array(), array_values( array_filter( $this->updates, static fn ( array $update ): bool => str_contains( $update[0], 'dsgvo_submission_files' ) ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_packed_file_hash_mismatch_aborts_migration_without_signing_the_file(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][1] );
		$file_path = $this->temp_root . '/dsgvo-form-files/' . $this->rows['files'][0]['file_path'];
		file_put_contents( $file_path, 'different packed encrypted bytes for a mismatched digest' );
		$original_mac = $this->rows['files'][0]['crypto_mac'];

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'file hash mismatch baseline' ), 10 );
			$this->fail( 'Migration must not authenticate file metadata over changed packed bytes.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'stored cipher hash does not match', $exception->getPrevious()->getMessage() );
		}

		$this->assertSame( $original_mac, $this->rows['files'][0]['crypto_mac'] );
		$this->assertSame( array(), array_values( array_filter( $this->updates, static fn ( array $update ): bool => str_contains( $update[0], 'dsgvo_submission_files' ) ) ) );
	}

	public static function malformed_file_paths(): array {
		return array(
			'absolute file path' => array( '/etc/passwd', 'absolute or malformed' ),
			'backslash path' => array( 'migration\\file.enc', 'absolute or malformed' ),
			'null byte path' => array( "migration/evil\0.enc", 'absolute or malformed' ),
			'parent traversal' => array( 'migration/../outside.enc', 'unsafe segment' ),
			'missing file' => array( 'migration/not-present.enc', 'missing or outside the protected root' ),
		);
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	#[DataProvider( 'malformed_file_paths' )]
	public function test_untrusted_or_missing_file_path_aborts_only_its_fake_batch( string $file_path, string $expected_message ): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		$this->rows['files'][0]['file_path'] = $file_path;
		$before = $this->payload_snapshot( $this->rows );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'unsafe path fixture' ), 10 );
			$this->fail( 'Migration must reject unsafe or missing encrypted-file paths.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( $expected_message, $exception->getPrevious()->getMessage() );
		}

		$this->assertSame( $before, $this->payload_snapshot( $this->rows ) );
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
	}

	public function test_unsupported_migration_row_kind_is_rejected(): void {
		$method = new \ReflectionMethod( CryptoHeaderMigrationService::class, 'seal_row' );
		$this->expectExceptionMessage( 'Unsupported crypto-header migration table kind.' );
		$method->invoke( $this->migration, 'unknown', 'wp_unknown', array( 'id' => 1, 'crypto_version' => 1 ), $this->key_manager->get_kek(), false );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_file_root_and_upload_directory_fail_closed(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => '' ) );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'upload directory failure fixture' ), 10 );
			$this->fail( 'Migration must not seal file metadata if WordPress uploads are unavailable.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'upload directory is unavailable', $exception->getPrevious()->getMessage() );
		}

		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
		$this->assertSame( array(), array_values( array_filter( $this->updates, static fn ( array $update ): bool => str_contains( $update[0], 'dsgvo_submission_files' ) ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_missing_protected_file_root_is_rejected(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		$this->remove_tree( $this->temp_root . '/dsgvo-form-files' );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'missing file root fixture' ), 10 );
			$this->fail( 'Migration must not read encrypted files from a missing protected root.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Encrypted file root does not exist', $exception->getPrevious()->getMessage() );
		}

		$this->assertNull( $this->rows['files'][0]['crypto_mac'] );
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_short_encrypted_file_is_rejected_without_file_header_update(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		$this->filesystem_contents_override = 'too short';

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'short file fixture' ), 10 );
			$this->fail( 'Malformed packed encrypted files must not be authenticated.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'unreadable or malformed', $exception->getPrevious()->getMessage() );
		}

		$this->assertNull( $this->rows['files'][0]['crypto_mac'] );
		$this->assertSame( array(), array_values( array_filter( $this->updates, static fn ( array $update ): bool => str_contains( $update[0], 'dsgvo_submission_files' ) ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_file_header_update_failure_rolls_back_the_locked_file_batch(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		$this->fail_update_for = array( 'table' => 'wp_dsgvo_submission_files', 'id' => 21 );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'file update failure fixture' ), 10 );
			$this->fail( 'A failed file crypto-header update must abort its transaction batch.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'batch failed', $exception->getMessage() );
			$this->assertStringContainsString( 'Could not seal crypto header', $exception->getPrevious()->getMessage() );
		}

		$this->assertNull( $this->rows['files'][0]['crypto_mac'] );
		$this->assertContains( 'ROLLBACK', $this->database_events );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_malformed_nullable_submission_lookup_metadata_is_rejected(): void {
		$this->rows['submissions'] = array(
			array(
				'id' => 11,
				'form_id' => 1,
				'encrypted_data' => 'fixture-ciphertext',
				'iv' => 'fixture-iv',
				'auth_tag' => 'fixture-tag',
				'email_lookup_hash' => 42,
				'crypto_version' => CryptoContext::LEGACY_VERSION,
				'crypto_mac' => null,
			),
		);

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'malformed nullable metadata baseline' ), 10 );
			$this->fail( 'Non-string lookup metadata must not be coerced while signing legacy rows.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Nullable string field email_lookup_hash is malformed', $exception->getPrevious()->getMessage() );
		}

		$this->assertNull( $this->rows['submissions'][0]['crypto_mac'] );
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
		$this->assertSame( array(), $this->updates );
	}

	public static function finalization_failures(): array {
		return array(
			'final transaction cannot start' => array( 'start', 'finalization failed' ),
			'progress guard disappeared' => array( 'missing_guard', 'finalization failed' ),
			'progress guard changed' => array( 'changed_guard', 'finalization failed' ),
			'guard row shape malformed' => array( 'malformed_row', 'finalization failed' ),
			'guard option value malformed' => array( 'malformed_value', 'finalization failed' ),
			'complete guard update failed' => array( 'guard_update', 'finalization failed' ),
			'final transaction commit failed' => array( 'commit', 'outcome is uncertain' ),
		);
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	#[DataProvider( 'finalization_failures' )]
	public function test_finalization_failure_never_leaves_completed_guard_and_releases_lock( string $failure, string $expected_message ): void {
		if ( 'start' === $failure ) {
			$this->fail_start_transaction_number = 4; // Three empty table batches precede finalization.
		} elseif ( 'missing_guard' === $failure ) {
			$this->hide_guard_row_for_update = true;
		} elseif ( 'changed_guard' === $failure ) {
			$this->override_final_guard_row = true;
		} elseif ( 'malformed_row' === $failure || 'malformed_value' === $failure ) {
			$this->guard_row_mode = $failure;
		} elseif ( 'guard_update' === $failure ) {
			$this->fail_guard_update = true;
		} elseif ( 'commit' === $failure ) {
			$this->fail_commit_number = 4;
		}

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'finalization failure fixture' ), 10 );
			$this->fail( 'Migration finalization failure must not report a completed guard.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( $expected_message, $exception->getMessage() );
		}

		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'], 'Legacy v0 reads must remain blocked after finalization failure.' );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_file_root_symlink_is_rejected_before_reading_packed_ciphertext(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		$root = $this->temp_root . '/dsgvo-form-files';
		$this->remove_tree( $root );
		$target = $this->temp_root . '/symlink-target';
		mkdir( $target, 0700, true );
		$this->assertTrue( symlink( $target, $root ) );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'symlink root fixture' ), 10 );
			$this->fail( 'An encrypted-file storage root symlink must be rejected.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'file root must not be a symbolic link', $exception->getPrevious()->getMessage() );
		}

		$this->assertNull( $this->rows['files'][0]['crypto_mac'] );
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_file_symlink_component_is_rejected(): void {
		$kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $kek );
		$this->rows['forms'] = array();
		$this->rows['submissions'] = array();
		$this->rows['files'] = array( $this->rows['files'][0] );
		$target = $this->temp_root . '/outside-packed-file.enc';
		file_put_contents( $target, str_repeat( 'c', 29 ) );
		$link_path = $this->temp_root . '/dsgvo-form-files/migration/link.enc';
		$this->assertTrue( symlink( $target, $link_path ) );
		$this->rows['files'][0]['file_path'] = 'migration/link.enc';

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'symlink component fixture' ), 10 );
			$this->fail( 'Encrypted-file reads must reject a symlink in the stored path.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'must not traverse symbolic links', $exception->getPrevious()->getMessage() );
		}

		$this->assertNull( $this->rows['files'][0]['crypto_mac'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_v1_row_without_mac_is_rejected_without_mutation(): void {
		$old_kek = $this->key_manager->get_kek();
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::AAD_VERSION, $old_kek ) );
		$original = $this->payload_snapshot( $this->rows );
		$fingerprint = hash( 'sha256', 'trusted test baseline' );

		try {
			$this->migration->seal_existing_rows( $fingerprint, 50 );
			$this->fail( 'A version-1 row without its write-time MAC must never be signed by migration.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertNotEmpty( $exception->getMessage() );
		}

		$this->assertSame( $original, $this->payload_snapshot( $this->rows ) );
		$this->assertNull( $this->rows['forms'][0]['crypto_mac'] );
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_completed_guard_with_missing_v0_mac_is_rejected_without_mutation(): void {
		$old_kek = $this->key_manager->get_kek();
		$fingerprint = hash( 'sha256', 'already completed trusted baseline' );
		$this->guard = $this->authenticator->create_migration_guard( $fingerprint, 1, 0, 0, '2026-12-14T00:00:00Z' );
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::LEGACY_VERSION, $old_kek ) );
		$original = $this->payload_snapshot( $this->rows );

		try {
			$this->migration->seal_existing_rows( $fingerprint, 50 );
			$this->fail( 'A completed baseline guard must not be used to silently sign a missing v0 row MAC.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertNotEmpty( $exception->getMessage() );
		}

		$this->assertSame( $original, $this->payload_snapshot( $this->rows ) );
		$this->assertNull( $this->rows['forms'][0]['crypto_mac'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_completed_guard_with_missing_v1_mac_is_rejected_without_mutation(): void {
		$old_kek = $this->key_manager->get_kek();
		$fingerprint = hash( 'sha256', 'already completed trusted baseline v1' );
		$this->guard = $this->authenticator->create_migration_guard( $fingerprint, 1, 0, 0, '2026-12-14T00:00:00Z' );
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::AAD_VERSION, $old_kek ) );
		$original = $this->payload_snapshot( $this->rows );

		try {
			$this->migration->seal_existing_rows( $fingerprint, 50 );
			$this->fail( 'A completed baseline guard must not be used to sign a version-1 row with a missing MAC.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertNotEmpty( $exception->getMessage() );
		}

		$this->assertSame( $original, $this->payload_snapshot( $this->rows ) );
		$this->assertNull( $this->rows['forms'][0]['crypto_mac'] );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_completed_guard_rejects_different_baseline_fingerprint_without_mutation(): void {
		$old_kek = $this->key_manager->get_kek();
		$fingerprint = hash( 'sha256', 'first approved baseline' );
		$this->guard = $this->authenticator->create_migration_guard( $fingerprint, 0, 0, 0, '2026-12-14T00:00:00Z' );
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::AAD_VERSION, $old_kek, str_repeat( 'f', 64 ) ) );
		$original = $this->payload_snapshot( $this->rows );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'different baseline' ), 50 );
			$this->fail( 'A completed migration guard must reject a different trusted baseline.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'different trusted baseline', $exception->getMessage() );
		}

		$this->assertSame( $original, $this->payload_snapshot( $this->rows ) );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_audit_failure_removes_guard_and_leaves_payloads_unchanged(): void {
		$old_kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $old_kek );
		$original_payloads = $this->payload_snapshot( $this->rows );
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->andThrow( new \RuntimeException( 'audit unavailable' ) );

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'audit test baseline' ), 1 );
			$this->fail( 'Migration must not report success if the required audit event fails.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'in-progress guard remains', $exception->getMessage() );
		}

		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
		$this->assertSame( $original_payloads, $this->payload_snapshot( $this->rows ) );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ), 'A migration failure after lock acquisition must release the shared maintenance lock.' );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_busy_shared_maintenance_lock_prevents_migration_data_reads_and_mutation(): void {
		$old_kek = $this->key_manager->get_kek();
		$this->rows = $this->make_mixed_rows( $old_kek );
		$original = $this->payload_snapshot( $this->rows );
		$this->maintenance_lock_result = '0';

		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'busy maintenance lock fixture' ), 1 );
			$this->fail( 'A busy shared maintenance lock must reject migration.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'already running', $exception->getMessage() );
		}

		$this->assertSame( $original, $this->payload_snapshot( $this->rows ) );
		$this->assertFalse( $this->guard );
		$this->assertSame( array(), $this->updates );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ), 'No migration rows may be loaded while the shared lock is busy.' );
		$lock_events = array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'GET_LOCK' ) ) );
		$this->assertCount( 1, $lock_events );
		$this->assertStringContainsString( $this->expected_maintenance_lock_name(), $lock_events[0] );
		$this->assertStringContainsString( ', 0)', $lock_events[0], 'The shared lock must be acquired without waiting.' );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ) ), 'A busy lock was not acquired and must not be released.' );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_partial_resume_rejects_a_different_original_baseline(): void {
		$old_kek = $this->key_manager->get_kek();
		$this->rows['forms'] = array( $this->make_form_row( 1, CryptoContext::LEGACY_VERSION, $old_kek ) );
		$this->rows['submissions'] = array(
			array(
				'id' => 11, 'form_id' => 1, 'encrypted_data' => 'old-ciphertext', 'iv' => 'old-iv', 'auth_tag' => 'old-tag',
				'email_lookup_hash' => null, 'crypto_version' => 2, 'crypto_mac' => null,
			),
		);
		$original_payloads = $this->payload_snapshot( $this->rows );
		$baseline_a = hash( 'sha256', 'first trusted baseline' );
		try {
			$this->migration->seal_existing_rows( $baseline_a, 50 );
			$this->fail( 'The unsupported submission version must abort the incomplete migration.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'batch failed', $exception->getMessage() );
		}
		$this->assertIsArray( $this->guard, 'An incomplete migration retains its authenticated progress guard.' );
		$this->assertSame( 'in_progress', $this->guard['state'] );
		$this->assertSame( $original_payloads, $this->payload_snapshot( $this->rows ) );

		// Simulate correcting only the bad test fixture. A restart must remain bound to the original baseline A.
		$this->rows['submissions'][0]['crypto_version'] = CryptoContext::LEGACY_VERSION;
		try {
			$this->migration->seal_existing_rows( hash( 'sha256', 'different retry baseline' ), 50 );
			$this->fail( 'A partially resumed migration must reject a different original baseline fingerprint.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'baseline', strtolower( $exception->getMessage() ) );
		}
		$this->assertIsArray( $this->guard );
		$this->assertSame( 'in_progress', $this->guard['state'] );
		$this->assertSame( $baseline_a, $this->guard['baseline_fingerprint'] );
	}

	private function install_fake_database(): void {
		$state = &$this->rows;
		$guard = &$this->guard;
		$updates = &$this->updates;
		$snapshot = &$this->transaction_snapshot;
		$fail_update_for = &$this->fail_update_for;
		$events = &$this->database_events;
		$lock_result = &$this->maintenance_lock_result;
		$engine = &$this->table_engine;
		$fail_scan_for = &$this->fail_scan_for;
		$fail_batch_start = &$this->fail_batch_start;
		$fail_batch_commit = &$this->fail_batch_commit;
		$hide_guard_row_for_update = &$this->hide_guard_row_for_update;
		$fail_guard_update = &$this->fail_guard_update;
		$start_transaction_count = &$this->start_transaction_count;
		$fail_start_transaction_number = &$this->fail_start_transaction_number;
		$commit_count = &$this->commit_count;
		$fail_commit_number = &$this->fail_commit_number;
		$override_final_guard_row = &$this->override_final_guard_row;
		$guard_row_mode = &$this->guard_row_mode;
		$authenticator = $this->authenticator;
		$wpdb = Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->options = 'wp_options';
		$wpdb->last_error = '';
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $query, ...$args ): string {
				$index = 0;
				return preg_replace_callback(
					'/%[ds]/',
					static function ( array $matches ) use ( &$index, $args ): string {
						$value = $args[ $index++ ] ?? '';
						return '%s' === $matches[0] ? "'" . addslashes( (string) $value ) . "'" : (string) $value;
					},
					$query
				) ?? $query;
			}
		);
		$wpdb->shouldReceive( 'get_row' )->byDefault()->andReturnUsing(
			static function ( string $query ) use ( &$guard, &$engine, &$hide_guard_row_for_update, &$override_final_guard_row, &$guard_row_mode, $authenticator ) {
				if ( str_contains( $query, 'SHOW TABLE STATUS' ) ) {
					return array( 'Engine' => $engine );
				}
				if ( str_contains( $query, 'option_value' ) && $hide_guard_row_for_update ) {
					return null;
				}
				if ( str_contains( $query, 'option_value' ) && 'malformed_row' === $guard_row_mode ) {
					return array( 'option_value' => array( 'not-serialized' ) );
				}
				if ( str_contains( $query, 'option_value' ) && 'malformed_value' === $guard_row_mode ) {
					return array( 'option_value' => 'not-a-serialized-array' );
				}
				if ( str_contains( $query, 'option_value' ) && $override_final_guard_row && is_array( $guard ) ) {
					$replacement = $authenticator->create_migration_progress_guard(
						$guard['baseline_fingerprint'],
						$guard['completed_at'] . '-concurrent-replacement'
					);
					return array( 'option_value' => serialize( $replacement ) );
				}
				if ( str_contains( $query, 'option_value' ) && false !== $guard ) {
					return array( 'option_value' => serialize( $guard ) );
				}
				return null;
			}
		);
		$wpdb->shouldReceive( 'get_results' )->byDefault()->andReturnUsing(
			static function ( string $query ) use ( &$state, &$events, &$fail_scan_for ) {
				$events[] = 'READ: ' . $query;
				if ( null !== $fail_scan_for && str_contains( $query, $fail_scan_for ) ) {
					return null;
				}
				$kind = str_contains( $query, 'dsgvo_submission_files' ) ? 'files'
					: ( str_contains( $query, 'dsgvo_submissions' ) ? 'submissions'
					: ( str_contains( $query, 'dsgvo_forms' ) ? 'forms' : '' ) );
				if ( '' === $kind ) {
					return array();
				}
				$rows = $state[ $kind ];
				if ( preg_match( '/LIMIT\s+(\d+)\s+OFFSET\s+(\d+)/i', $query, $matches ) ) {
					return array_slice( $rows, (int) $matches[2], (int) $matches[1] );
				}
				return $rows;
			}
		);
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			static function ( string $query ) use ( &$state, &$events, &$lock_result ): string {
				$events[] = $query;
				if ( str_contains( $query, 'GET_LOCK' ) ) {
					return $lock_result;
				}
				if ( str_contains( $query, 'RELEASE_LOCK' ) ) {
					return '1';
				}
				foreach ( array( 'forms', 'submissions', 'files' ) as $kind ) {
					$table = array( 'forms' => 'dsgvo_forms', 'submissions' => 'dsgvo_submissions', 'files' => 'dsgvo_submission_files' )[ $kind ];
					if ( str_contains( $query, $table ) ) {
						return (string) count( array_filter( $state[ $kind ], static fn ( array $row ): bool => null === ( $row['crypto_mac'] ?? null ) || '' === ( $row['crypto_mac'] ?? null ) ) );
					}
				}
				return '0';
			}
		);
		$wpdb->shouldReceive( 'query' )->byDefault()->andReturnUsing(
			static function ( string $query ) use ( &$state, &$guard, &$snapshot, &$events, &$fail_batch_start, &$fail_batch_commit, &$start_transaction_count, &$fail_start_transaction_number, &$commit_count, &$fail_commit_number ): bool {
				$events[] = $query;
				if ( 'START TRANSACTION' === $query ) {
					++$start_transaction_count;
					if ( $fail_batch_start || $start_transaction_count === $fail_start_transaction_number ) {
						return false;
					}
					$snapshot = unserialize( serialize( array( 'rows' => $state, 'guard' => $guard ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
				} elseif ( 'COMMIT' === $query && $fail_batch_commit ) {
					return false;
				} elseif ( 'COMMIT' === $query ) {
					++$commit_count;
					if ( $commit_count === $fail_commit_number ) {
						return false;
					}
					$snapshot = array();
				} elseif ( 'ROLLBACK' === $query && is_array( $snapshot ) ) {
					$state = $snapshot['rows'];
					$guard = $snapshot['guard'];
					$snapshot = array();
				}
				return true;
			}
		);
		$wpdb->shouldReceive( 'update' )->byDefault()->andReturnUsing(
			function ( string $table, array $data, array $where ) use ( &$state, &$guard, &$updates, &$fail_update_for, &$fail_guard_update, $wpdb ): int|false {
				$kind = str_contains( $table, 'dsgvo_submission_files' ) ? 'files'
					: ( str_contains( $table, 'dsgvo_submissions' ) ? 'submissions'
					: ( str_contains( $table, 'dsgvo_forms' ) ? 'forms' : '' ) );
				$updates[] = array( $table, $data, $where );
				if ( str_contains( $table, 'options' ) && isset( $data['option_value'] ) ) {
					if ( $fail_guard_update ) {
						$wpdb->last_error = 'simulated guard update failure';
						return false;
					}
					$guard = maybe_unserialize( $data['option_value'] );
					return 1;
				}
				if ( null !== $fail_update_for && $table === $fail_update_for['table'] && (int) ( $where['id'] ?? 0 ) === $fail_update_for['id'] ) {
					$wpdb->last_error = 'simulated update failure';
					return false;
				}
				if ( '' === $kind ) {
					return false;
				}
				foreach ( $state[ $kind ] as &$row ) {
					if ( (int) $row['id'] === (int) ( $where['id'] ?? 0 ) ) {
						$row = array_merge( $row, $data );
						unset( $row );
						return 1;
					}
				}
				unset( $row );
				return 0;
			}
		);
		$GLOBALS['wpdb'] = $wpdb;
	}

	private function expected_maintenance_lock_name(): string {
		return 'wpdsgvo_hdrmig_' . substr( hash( 'sha256', 'wp_' ), 0, 48 );
	}

	private function make_mixed_rows( string $old_kek ): array {
		$dek_legacy = random_bytes( 32 );
		$dek_v1     = random_bytes( 32 );
		$legacy_form = $this->key_manager->encrypt_dek_with_kek_and_aad( $old_kek, $dek_legacy, '' );
		$v1_form     = $this->key_manager->encrypt_form_dek_with_kek( $old_kek, 2, $dek_v1, 1 );
		$forms = array(
			array( 'id' => 1, 'title' => 'Legacy form', 'crypto_version' => 0, 'encrypted_dek' => $legacy_form['encrypted_dek'], 'dek_iv' => $legacy_form['dek_iv'], 'crypto_mac' => null ),
			array( 'id' => 2, 'title' => 'V1 form', 'crypto_version' => 1, 'encrypted_dek' => $v1_form['encrypted_dek'], 'dek_iv' => $v1_form['dek_iv'], 'crypto_mac' => $v1_form['crypto_mac'] ),
		);

		$payload_legacy = $this->encrypt_payload_fixture( '{"name":"Legacy Person","email":"legacy@example.test"}', $dek_legacy, '' );
		$payload_v1     = $this->encrypt_payload_fixture( '{"name":"V1 Person","email":"v1@example.test"}', $dek_v1, CryptoContext::submission( 2, 12, 1 ) );
		$submissions = array(
			array( 'id' => 11, 'form_id' => 1, 'encrypted_data' => $payload_legacy['ciphertext'], 'iv' => $payload_legacy['iv'], 'auth_tag' => $payload_legacy['tag'], 'email_lookup_hash' => null, 'crypto_version' => 0, 'crypto_mac' => null ),
			array( 'id' => 12, 'form_id' => 2, 'encrypted_data' => $payload_v1['ciphertext'], 'iv' => $payload_v1['iv'], 'auth_tag' => $payload_v1['tag'], 'email_lookup_hash' => str_repeat( 'c', 64 ), 'crypto_version' => 1, 'crypto_mac' => $this->authenticator->submission_mac_with_kek( $old_kek, 2, 12, 1, $payload_v1['ciphertext'], $payload_v1['iv'], $payload_v1['tag'], str_repeat( 'c', 64 ) ) ),
		);

		$files = array();
		foreach ( array( array( 21, 11, 1, 3, 0 ), array( 22, 12, 2, 4, 1 ) ) as list( $id, $submission_id, $form_id, $field_id, $version ) ) {
			$path = 'migration/file-' . $id . '.enc';
			$blob = chr( $id ) . str_repeat( chr( $id + 1 ), 12 ) . str_repeat( chr( $id + 2 ), 16 );
			$absolute = $this->temp_root . '/dsgvo-form-files/' . $path;
			if ( ! is_dir( dirname( $absolute ) ) ) {
				mkdir( dirname( $absolute ), 0700, true );
			}
			file_put_contents( $absolute, $blob );
			$cipher_hash = hash( 'sha256', $blob );
			$encrypted_key = base64_encode( 'wrapped-file-dek-' . $id );
			$file = array(
				'id' => $id, 'form_id' => $form_id, 'submission_id' => $submission_id, 'field_id' => $field_id,
				'file_path' => $path, 'original_name' => 'file-' . $id . '.pdf', 'mime_type' => 'application/pdf',
				'file_size' => 23, 'encrypted_key' => $encrypted_key, 'crypto_version' => $version,
				'crypto_mac' => null, 'crypto_cipher_hash' => null,
			);
			if ( 1 === $version ) {
				$file['crypto_mac']         = $this->authenticator->file_row_mac_with_kek( $old_kek, $form_id, $submission_id, $id, $field_id, 1, $path, $file['original_name'], $file['mime_type'], 23, $cipher_hash, $encrypted_key );
				$file['crypto_cipher_hash'] = $cipher_hash;
			}
			$files[] = $file;
		}

		$this->rows = array( 'forms' => $forms, 'submissions' => $submissions, 'files' => $files );
		return $this->rows;
	}

	private function make_form_row( int $id, int $version, string $old_kek, ?string $mac = null ): array {
		$dek = random_bytes( 32 );
		$wrapped = CryptoContext::AAD_VERSION === $version
			? $this->key_manager->encrypt_form_dek_with_kek( $old_kek, $id, $dek, $version )
			: $this->key_manager->encrypt_dek_with_kek_and_aad( $old_kek, $dek, '' );
		return array(
			'id' => $id, 'title' => 'Form ' . $id, 'crypto_version' => $version,
			'encrypted_dek' => $wrapped['encrypted_dek'], 'dek_iv' => $wrapped['dek_iv'],
			'crypto_mac' => $mac,
		);
	}

	/** Creates AES-256-GCM fixture components without invoking public decrypt/write APIs. */
	private function encrypt_payload_fixture( string $plaintext, string $dek, string $aad ): array {
		$iv  = random_bytes( 12 );
		$tag = '';
		$ciphertext = openssl_encrypt( $plaintext, 'aes-256-gcm', $dek, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16 );
		$this->assertNotFalse( $ciphertext );
		return array(
			'ciphertext' => base64_encode( $ciphertext ),
			'iv'         => base64_encode( $iv ),
			'tag'        => base64_encode( $tag ),
		);
	}

	private function payload_snapshot( array $rows ): array {
		return array(
			'forms' => array_map( static fn ( array $row ): array => array_intersect_key( $row, array_flip( array( 'id', 'crypto_version', 'encrypted_dek', 'dek_iv' ) ) ), $rows['forms'] ),
			'submissions' => array_map( static fn ( array $row ): array => array_intersect_key( $row, array_flip( array( 'id', 'form_id', 'crypto_version', 'encrypted_data', 'iv', 'auth_tag', 'email_lookup_hash' ) ) ), $rows['submissions'] ),
			'files' => array_map( static fn ( array $row ): array => array_intersect_key( $row, array_flip( array( 'id', 'form_id', 'submission_id', 'field_id', 'file_path', 'original_name', 'mime_type', 'file_size', 'encrypted_key', 'crypto_version' ) ) ), $rows['files'] ),
		);
	}

	private function file_contents( string $path ): string {
		return (string) file_get_contents( $this->temp_root . '/dsgvo-form-files/' . $path );
	}

	private function remove_tree( string $path ): void {
		if ( is_link( $path ) || is_file( $path ) ) {
			unlink( $path );
			return;
		}
		if ( ! is_dir( $path ) ) {
			return;
		}
		foreach ( scandir( $path ) ?: array() as $entry ) {
			if ( '.' !== $entry && '..' !== $entry ) {
				$this->remove_tree( $path . '/' . $entry );
			}
		}
		rmdir( $path );
	}
}
