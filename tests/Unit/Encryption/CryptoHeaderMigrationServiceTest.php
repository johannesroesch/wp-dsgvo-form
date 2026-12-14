<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use Brain\Monkey\Functions;
use PHPUnit\Framework\Attributes\CoversClass;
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
	private array|false $guard = false;
	private array $option_values = array();
	private array $updates = array();
	private ?array $fail_update_for = null;
	private array $transaction_snapshot = array();
	private array $database_events = array();
	private string $maintenance_lock_result = '1';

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
			static function ( string $path ) {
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
			static function ( string $query ) use ( &$guard ) {
				if ( str_contains( $query, 'SHOW TABLE STATUS' ) ) {
					return array( 'Engine' => 'InnoDB' );
				}
				if ( str_contains( $query, 'option_value' ) && false !== $guard ) {
					return array( 'option_value' => serialize( $guard ) );
				}
				return null;
			}
		);
		$wpdb->shouldReceive( 'get_results' )->byDefault()->andReturnUsing(
			static function ( string $query ) use ( &$state, &$events ): array {
				$events[] = 'READ: ' . $query;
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
			static function ( string $query ) use ( &$state, &$guard, &$snapshot, &$events ): bool {
				$events[] = $query;
				if ( 'START TRANSACTION' === $query ) {
					$snapshot = unserialize( serialize( array( 'rows' => $state, 'guard' => $guard ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
				} elseif ( 'ROLLBACK' === $query && is_array( $snapshot ) ) {
					$state = $snapshot['rows'];
					$guard = $snapshot['guard'];
					$snapshot = array();
				} elseif ( 'COMMIT' === $query ) {
					$snapshot = array();
				}
				return true;
			}
		);
		$wpdb->shouldReceive( 'update' )->byDefault()->andReturnUsing(
			function ( string $table, array $data, array $where ) use ( &$state, &$guard, &$updates, &$fail_update_for, $wpdb ): int|false {
				$kind = str_contains( $table, 'dsgvo_submission_files' ) ? 'files'
					: ( str_contains( $table, 'dsgvo_submissions' ) ? 'submissions'
					: ( str_contains( $table, 'dsgvo_forms' ) ? 'forms' : '' ) );
				$updates[] = array( $table, $data, $where );
				if ( str_contains( $table, 'options' ) && isset( $data['option_value'] ) ) {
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
