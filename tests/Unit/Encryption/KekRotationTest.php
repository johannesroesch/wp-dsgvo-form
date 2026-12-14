<?php
/**
 * Unit tests for KekRotation (Key Encryption Key rotation).
 *
 * Covers SEC-SOLL-02: KEK rotation mechanism.
 * Tests: validate_and_decode_kek, generate_kek, rotate (dry-run + real),
 * execute_rotate (transaction + rollback), has_lookup_hashes.
 *
 * @package WpDsgvoForm\Tests\Unit\Encryption
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use PHPUnit\Framework\Attributes\CoversClass;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Encryption\CryptoAuthenticator;
use WpDsgvoForm\Encryption\CryptoContext;
use WpDsgvoForm\Encryption\KekRotation;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for KekRotation — KEK rotation mechanism (SEC-SOLL-02).
 */
#[CoversClass(KekRotation::class)]
class KekRotationTest extends TestCase {

	private KeyManager $key_manager;
	private KeyManager $fixture_key_manager;
	private AuditLogger $audit_logger;
	private KekRotation $rotation;
	private object $wpdb;
	private array $form_rows = array();
	private array $submission_rows = array();
	private array $file_rows = array();
	private array|false $migration_guard = false;
	private array $database_snapshot = array();
	private array $updates = array();
	private array $database_events = array();
	private array $fixture_deks = array();
	private bool $tamper_rewrapped_form_mac = false;
	private bool $audit_insert_succeeds = true;
	private string $maintenance_lock_result = '1';
	private int $form_dek_decrypt_calls = 0;

	protected function setUp(): void {
		parent::setUp();

		$this->key_manager  = Mockery::mock( KeyManager::class );
		$this->fixture_key_manager = new KeyManager();
		$this->key_manager->shouldReceive( 'derive_crypto_header_mac_key_from_kek' )->byDefault()->andReturnUsing(
			fn ( string $kek ): string => $this->fixture_key_manager->derive_crypto_header_mac_key_from_kek( $kek )
		);
		$this->key_manager->shouldReceive( 'derive_hmac_key_from_kek' )->byDefault()->andReturnUsing(
			fn ( string $kek ): string => $this->fixture_key_manager->derive_hmac_key_from_kek( $kek )
		);
		$this->key_manager->shouldReceive( 'calculate_lookup_hash_with_key' )->byDefault()->andReturnUsing(
			fn ( string $key, string $email ): string => $this->fixture_key_manager->calculate_lookup_hash_with_key( $key, $email )
		);
		$this->key_manager->shouldReceive( 'decrypt_form_dek_with_kek' )->byDefault()->andReturnUsing(
			function ( string $kek, int $form_id, string $encrypted_dek, string $dek_iv, int $version, string $mac ): string {
				++$this->form_dek_decrypt_calls;
				return $this->fixture_key_manager->decrypt_form_dek_with_kek( $kek, $form_id, $encrypted_dek, $dek_iv, $version, $mac );
			}
		);
		$this->key_manager->shouldReceive( 'encrypt_form_dek_with_kek' )->byDefault()->andReturnUsing(
			function ( string $kek, int $form_id, string $dek, int $version ): array {
				$wrapped = $this->fixture_key_manager->encrypt_form_dek_with_kek( $kek, $form_id, $dek, $version );
				if ( $this->tamper_rewrapped_form_mac ) {
					$wrapped['crypto_mac'] = str_repeat( '0', 64 );
				}
				return $wrapped;
			}
		);
		$this->audit_logger = Mockery::mock( AuditLogger::class );
		$this->audit_logger->shouldReceive( 'log' )->byDefault()->andReturn( true );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();
		$this->rotation     = new KekRotation( $this->key_manager, $this->audit_logger );

		$this->wpdb         = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix = 'wp_';
		$this->wpdb->options = 'wp_options';
		$this->wpdb->insert_id  = 0;
		$this->wpdb->last_error = '';
		$this->wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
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
		$this->wpdb->shouldReceive( 'get_row' )->byDefault()->andReturnUsing(
			function ( string $query ) {
				if ( str_contains( $query, 'SHOW TABLE STATUS' ) ) {
					return array( 'Engine' => 'InnoDB' );
				}
				if ( str_contains( $query, 'option_value' ) && false !== $this->migration_guard ) {
					return array( 'option_value' => maybe_serialize( $this->migration_guard ) );
				}
				return null;
			}
		);
		$this->wpdb->shouldReceive( 'get_results' )->byDefault()->andReturnUsing(
			function ( string $query ): array {
				$this->database_events[] = 'READ: ' . $query;
				if ( str_contains( $query, 'dsgvo_forms' ) ) {
					return $this->form_rows;
				}
				if ( str_contains( $query, 'dsgvo_submission_files' ) ) {
					return $this->file_rows;
				}
				if ( str_contains( $query, 'dsgvo_submissions' ) ) {
					$rows = $this->submission_rows;
					if ( str_contains( $query, 'email_lookup_hash IS NOT NULL' ) ) {
						$rows = array_values( array_filter( $rows, static fn ( array $row ): bool => null !== ( $row['email_lookup_hash'] ?? null ) && '' !== ( $row['email_lookup_hash'] ?? '' ) ) );
					}
					if ( preg_match( '/LIMIT\s+(\d+)\s+OFFSET\s+(\d+)/i', $query, $matches ) ) {
						return array_slice( $rows, (int) $matches[2], (int) $matches[1] );
					}
					return $rows;
				}
				return array();
			}
		);
		$this->wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			function ( string $query ): string {
				$this->database_events[] = $query;
				if ( str_contains( $query, 'GET_LOCK' ) ) {
					return $this->maintenance_lock_result;
				}
				if ( str_contains( $query, 'RELEASE_LOCK' ) ) {
					return '1';
				}
				if ( str_contains( $query, 'COUNT(*)' ) && str_contains( $query, 'dsgvo_submissions' ) ) {
					return (string) count( array_filter( $this->submission_rows, static fn ( array $row ): bool => null !== ( $row['email_lookup_hash'] ?? null ) && '' !== ( $row['email_lookup_hash'] ?? '' ) ) );
				}
				return '0';
			}
		);
		$this->wpdb->shouldReceive( 'query' )->byDefault()->andReturnUsing(
			function ( string $query ): bool {
				$this->database_events[] = $query;
				if ( 'START TRANSACTION' === $query ) {
					$this->database_snapshot = unserialize( serialize( array( $this->form_rows, $this->submission_rows, $this->file_rows, $this->migration_guard ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
				} elseif ( 'ROLLBACK' === $query && ! empty( $this->database_snapshot ) ) {
					[ $this->form_rows, $this->submission_rows, $this->file_rows, $this->migration_guard ] = $this->database_snapshot;
					$this->database_snapshot = array();
				} elseif ( 'COMMIT' === $query ) {
					$this->database_snapshot = array();
				}
				return true;
			}
		);
		$this->wpdb->shouldReceive( 'update' )->byDefault()->andReturnUsing(
			function ( string $table, array $data, array $where ): int|false {
				$this->updates[] = array( $table, $data, $where );
				if ( str_contains( $table, 'options' ) ) {
					$this->migration_guard = maybe_unserialize( $data['option_value'] ?? '' );
					return 1;
				}
				$kind = str_contains( $table, 'dsgvo_forms' ) ? 'form_rows'
					: ( str_contains( $table, 'dsgvo_submissions' ) ? 'submission_rows'
					: ( str_contains( $table, 'dsgvo_submission_files' ) ? 'file_rows' : '' ) );
				if ( '' === $kind ) {
					return false;
				}
				foreach ( $this->{$kind} as &$row ) {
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
		$this->wpdb->shouldReceive( 'insert' )->byDefault()->andReturnUsing(
			function ( string $table, array $data, array $formats ): int|false {
				return str_contains( $table, 'dsgvo_audit_log' ) && ! $this->audit_insert_succeeds ? false : 1;
			}
		);
		$GLOBALS['wpdb'] = $this->wpdb;

		Functions\when( '__' )->returnArg( 1 );
		Functions\when( 'esc_html' )->returnArg( 1 );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'delete_transient' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2026-12-14 12:00:00' );
		unset( $_SERVER['REMOTE_ADDR'] );
		Functions\when( 'is_email' )->alias( static fn ( string $email ): bool => false !== filter_var( $email, FILTER_VALIDATE_EMAIL ) );
		Functions\when( 'get_option' )->alias(
			function ( string $option, $default = false ) {
				return 'wpdsgvo_crypto_header_migration_guard' === $option ? $this->migration_guard : $default;
			}
		);
		Functions\when( 'maybe_serialize' )->alias( static fn ( $value ) => is_array( $value ) ? serialize( $value ) : $value );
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
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	/**
	 * Helper: generates a valid 32-byte KEK, base64-encoded.
	 */
	private function generate_kek(): string {
		return base64_encode( random_bytes( 32 ) );
	}

	/**
	 * Helper: creates a Form with encrypted_dek and dek_iv set.
	 */
	private function make_form( int $id = 1, string $title = 'Test Form', ?string $kek = null, int $version = CryptoContext::AAD_VERSION ): Form {
		$kek ??= str_repeat( "\x01", 32 );
		$dek = random_bytes( 32 );
		if ( CryptoContext::AAD_VERSION === $version ) {
			$wrapped = $this->fixture_key_manager->encrypt_form_dek_with_kek( $kek, $id, $dek, $version );
		} else {
			$wrapped = $this->fixture_key_manager->encrypt_dek_with_kek_and_aad( $kek, $dek, '' );
			$wrapped['crypto_mac'] = ( new CryptoAuthenticator( $this->fixture_key_manager ) )->form_mac_with_kek(
				$kek,
				$id,
				$version,
				$wrapped['encrypted_dek'],
				$wrapped['dek_iv']
			);
		}
		$this->fixture_deks[ $id ] = $dek;

		$form                = new Form();
		$form->id            = $id;
		$form->title         = $title;
		$form->slug          = 'test-form-' . $id;
		$form->is_active     = true;
		$form->legal_basis   = 'consent';
		$form->encrypted_dek = $wrapped['encrypted_dek'];
		$form->dek_iv        = $wrapped['dek_iv'];
		$form->crypto_version = $version;
		$form->crypto_mac     = $wrapped['crypto_mac'];
		return $form;
	}

	/** @return array<string, mixed> */
	private function make_form_row( Form $form ): array {
		return array(
			'id' => (string) $form->id, 'title' => $form->title, 'slug' => $form->slug,
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => '', 'consent_version' => '1', 'consent_locale' => 'de_DE',
			'recipient_email' => null, 'encrypted_dek' => $form->encrypted_dek, 'dek_iv' => $form->dek_iv,
			'crypto_version' => (string) $form->crypto_version, 'crypto_mac' => $form->crypto_mac,
			'created_at' => '2026-01-01', 'updated_at' => '2026-01-01',
		);
	}

	/**
	 * Builds an AES-GCM submission fixture plus old-KEK MAC and lookup hash.
	 *
	 * @return array<string, int|string|null>
	 */
	private function make_submission_row( Form $form, int $submission_id, int $version, string $old_kek, string $email ): array {
		$dek = $this->fixture_deks[ $form->id ];
		$json = json_encode( array( 'name' => 'Rotation Fixture', 'email' => $email ), JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR );
		$iv = random_bytes( 12 );
		$tag = '';
		$ciphertext = openssl_encrypt(
			$json,
			'aes-256-gcm',
			$dek,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			CryptoContext::submission( $form->id, $submission_id, $version ),
			16
		);
		$this->assertNotFalse( $ciphertext );
		$encrypted_data = base64_encode( $ciphertext );
		$iv_base64 = base64_encode( $iv );
		$tag_base64 = base64_encode( $tag );
		$lookup_key = $this->fixture_key_manager->derive_hmac_key_from_kek( $old_kek );
		$lookup_hash = $this->fixture_key_manager->calculate_lookup_hash_with_key( $lookup_key, $email );
		$mac = ( new CryptoAuthenticator( $this->fixture_key_manager ) )->submission_mac_with_kek(
			$old_kek,
			$form->id,
			$submission_id,
			$version,
			$encrypted_data,
			$iv_base64,
			$tag_base64,
			$lookup_hash
		);

		return array(
			'id' => $submission_id,
			'form_id' => $form->id,
			'encrypted_data' => $encrypted_data,
			'iv' => $iv_base64,
			'auth_tag' => $tag_base64,
			'email_lookup_hash' => $lookup_hash,
			'crypto_version' => $version,
			'crypto_mac' => $mac,
		);
	}

	/**
	 * Builds file metadata whose per-row MAC binds its row IDs and packed-byte digest.
	 *
	 * @return array<string, int|string>
	 */
	private function make_file_row( int $file_id, Form $form, int $submission_id, int $field_id, int $version, string $old_kek ): array {
		$path = 'fixture/' . $file_id . '.enc';
		$name = 'rotation-file-' . $file_id . '.pdf';
		$mime = 'application/pdf';
		$size = 23;
		$cipher_hash = hash( 'sha256', 'packed ciphertext fixture ' . $file_id );
		$encrypted_key = base64_encode( 'wrapped-key-' . $file_id );
		$mac = ( new CryptoAuthenticator( $this->fixture_key_manager ) )->file_row_mac_with_kek(
			$old_kek, $form->id, $submission_id, $file_id, $field_id, $version,
			$path, $name, $mime, $size, $cipher_hash, $encrypted_key
		);

		return array(
			'id' => $file_id,
			'form_id' => $form->id,
			'submission_id' => $submission_id,
			'field_id' => $field_id,
			'file_path' => $path,
			'original_name' => $name,
			'mime_type' => $mime,
			'file_size' => $size,
			'encrypted_key' => $encrypted_key,
			'crypto_version' => $version,
			'crypto_cipher_hash' => $cipher_hash,
			'crypto_mac' => $mac,
		);
	}

	private function snapshot_rotatable_rows(): array {
		return array( $this->form_rows, $this->submission_rows, $this->file_rows, $this->migration_guard );
	}

	private function expected_maintenance_lock_name(): string {
		return 'wpdsgvo_hdrmig_' . substr( hash( 'sha256', 'wp_' ), 0, 48 );
	}

	// ──────────────────────────────────────────────────
	// generate_kek() — Static key generation
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Generated KEK is valid base64, 32 bytes raw.
	 */
	public function test_generate_kek_returns_valid_base64_32_bytes(): void {
		$kek_b64 = KekRotation::generate_kek();
		$kek_raw = base64_decode( $kek_b64, true );

		$this->assertNotFalse( $kek_raw );
		$this->assertSame( 32, strlen( $kek_raw ) );
		$this->assertSame( 44, strlen( $kek_b64 ) );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Each call generates unique key material.
	 */
	public function test_generate_kek_returns_unique_keys(): void {
		$kek1 = KekRotation::generate_kek();
		$kek2 = KekRotation::generate_kek();

		$this->assertNotSame( $kek1, $kek2 );
	}

	// ──────────────────────────────────────────────────
	// validate_and_decode_kek() — Key validation
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Invalid base64 rejected.
	 */
	public function test_validate_rejects_invalid_base64(): void {
		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( random_bytes( 32 ) );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/base64/i' );

		$this->rotation->rotate( '!!!not-valid-base64!!!', false );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Short key (< 32 bytes) rejected.
	 */
	public function test_validate_rejects_short_key(): void {
		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( random_bytes( 32 ) );

		$short_key = base64_encode( random_bytes( 16 ) ); // Only 16 bytes.

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/32 bytes/i' );

		$this->rotation->rotate( $short_key, false );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Same KEK (old = new) is rejected.
	 */
	public function test_rotate_rejects_same_kek(): void {
		$kek = random_bytes( 32 );
		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $kek );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/different/i' );

		$this->rotation->rotate( base64_encode( $kek ), false );
	}

	// ──────────────────────────────────────────────────
	// rotate() — Empty forms edge case
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — No forms → immediate success.
	 */
	public function test_rotate_empty_forms_returns_success(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		$this->form_rows = array();

		$result = $this->rotation->rotate( $new_kek, false );

		$this->assertTrue( $result['success'], implode( ' | ', $result['errors'] ) );
		$this->assertSame( 0, $result['forms_total'] );
		$this->assertSame( 0, $result['forms_rotated'] );
		$this->assertEmpty( $result['errors'] );
	}

	/**
	 * @test
	 * @security-relevant A busy shared maintenance lock prevents rotation data reads and all writes.
	 */
	public function test_rotation_busy_maintenance_lock_prevents_data_reads_and_mutation(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = random_bytes( 32 );
		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );
		$form = $this->make_form( 1, 'Busy-lock form', $old_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form ) );
		$this->maintenance_lock_result = '0';

		$error = null;
		try {
			$result = $this->rotation->rotate( base64_encode( $new_kek ), false );
			if ( is_array( $result ) ) {
				$this->assertFalse( $result['success'] ?? true, 'A lock-busy rotation must not report success.' );
			}
		} catch ( \Throwable $caught ) {
			$error = $caught;
		}

		$this->assertNotNull( $error, 'A busy maintenance lock must stop rotation.' );
		$this->assertMatchesRegularExpression( '/lock|running/i', $error->getMessage() );
		$lock_event = array_search( true, array_map( static fn ( string $event ): bool => str_contains( $event, 'GET_LOCK' ), $this->database_events ), true );
		$this->assertNotFalse( $lock_event, 'Rotation must acquire the shared lock before reading forms.' );
		$this->assertStringContainsString( $this->expected_maintenance_lock_name(), $this->database_events[ $lock_event ] );
		$this->assertStringContainsString( ', 0)', $this->database_events[ $lock_event ], 'The shared lock must be acquired without waiting.' );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
		$this->assertSame( array(), $this->updates );
		$this->assertNotContains( 'START TRANSACTION', $this->database_events );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ) ), 'A lock not acquired must not be released.' );
	}

	// ──────────────────────────────────────────────────
	// rotate() — Dry-run mode
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Dry-run validates without DB writes.
	 */
	public function test_dry_run_validates_without_writes(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		// Form::find_all — one form.
		$form     = $this->make_form( 1, 'Test Form', $old_kek );
		$form_row = [
			'id'            => '1',
			'title'         => 'Test Form',
			'slug'          => 'test-form-1',
			'is_active'     => '1',
			'retention_days' => '90',
			'legal_basis'   => 'consent',
			'consent_text'  => '',
			'consent_text_version' => '1',
			'consent_locale' => 'de_DE',
			'recipient_email' => null,
			'encrypted_dek' => $form->encrypted_dek,
			'dek_iv'        => $form->dek_iv,
			'crypto_version' => $form->crypto_version,
			'crypto_mac' => $form->crypto_mac,
			'created_at'    => '2026-01-01',
			'updated_at'    => '2026-01-01',
		];
		$this->form_rows = [ $form_row ];

		// Decrypt old → re-encrypt new → decrypt new (round-trip verification).
		// The fixture key manager performs real header-MAC verification and rewrapping.

		// Dry-run: NO wpdb->update, NO wpdb->query('START TRANSACTION'), NO audit log.
		$this->wpdb->shouldNotReceive( 'update' );
		$this->wpdb->shouldNotReceive( 'query' );

		$result = $this->rotation->rotate( $new_kek, true );

		$this->assertTrue( $result['success'] );
		$this->assertSame( 1, $result['forms_total'] );
		$this->assertSame( 1, $result['forms_rotated'] );
		$this->assertEmpty( $result['errors'] );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Dry-run detects round-trip verification failure.
	 */
	public function test_dry_run_detects_verification_failure(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		$form     = $this->make_form( 1, 'Test Form', $old_kek );
		$form_row = [
			'id' => '1', 'title' => 'Test Form', 'slug' => 'test-form-1',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => '', 'consent_text_version' => '1', 'consent_locale' => 'de_DE',
			'recipient_email' => null, 'encrypted_dek' => $form->encrypted_dek,
			'dek_iv' => $form->dek_iv, 'crypto_version' => $form->crypto_version, 'crypto_mac' => $form->crypto_mac, 'created_at' => '2026-01-01', 'updated_at' => '2026-01-01',
		];
		$this->form_rows = [ $form_row ];

		// Return a re-wrapped DEK with a tampered MAC to exercise round-trip fail-closed behavior.
		$this->tamper_rewrapped_form_mac = true;

		$result = $this->rotation->rotate( $new_kek, true );

		$this->assertFalse( $result['success'], implode( ' | ', $result['errors'] ) );
		$this->assertNotEmpty( $result['errors'] );
		$this->assertStringContainsString( 'authentication failed', strtolower( $result['errors'][0] ) );
	}

	// ──────────────────────────────────────────────────
	// rotate() — Execute (real rotation with transaction)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Successful rotation uses transaction and commits.
	 */
	public function test_execute_rotate_uses_transaction_and_commits(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		$form     = $this->make_form( 1, 'Test Form', $old_kek );
		$form_row = [
			'id' => '1', 'title' => 'Test Form', 'slug' => 'test-form-1',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => '', 'consent_text_version' => '1', 'consent_locale' => 'de_DE',
			'recipient_email' => null, 'encrypted_dek' => $form->encrypted_dek,
			'dek_iv' => $form->dek_iv, 'crypto_version' => $form->crypto_version, 'crypto_mac' => $form->crypto_mac, 'created_at' => '2026-01-01', 'updated_at' => '2026-01-01',
		];
		$this->form_rows = [ $form_row ];

		// The fixture key manager verifies and rewraps the DEK using real v1 headers.

		// Transaction: START → UPDATE → COMMIT.
		$this->wpdb->shouldReceive( 'query' )
			->with( 'START TRANSACTION' )->once()->andReturn( true );
		$this->wpdb->shouldReceive( 'update' )->once()->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )
			->with( 'COMMIT' )->once()->andReturn( true );

		// Required success audit is part of the rotation transaction.
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 1, 'kek_rotation', null, null, Mockery::pattern( '/KEK rotated:/' ) )
			->andReturnNull();

		$result = $this->rotation->rotate( $new_kek, false );

		$this->assertTrue( $result['success'] );
		$this->assertSame( 1, $result['forms_rotated'] );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — DB update failure triggers ROLLBACK.
	 */
	public function test_execute_rotate_rolls_back_on_db_error(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		$form     = $this->make_form( 1, 'Test Form', $old_kek );
		$form_row = [
			'id' => '1', 'title' => 'Test Form', 'slug' => 'test-form-1',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => '', 'consent_text_version' => '1', 'consent_locale' => 'de_DE',
			'recipient_email' => null, 'encrypted_dek' => $form->encrypted_dek,
			'dek_iv' => $form->dek_iv, 'crypto_version' => $form->crypto_version, 'crypto_mac' => $form->crypto_mac, 'created_at' => '2026-01-01', 'updated_at' => '2026-01-01',
		];
		$this->form_rows = [ $form_row ];

		// Transaction: START → UPDATE fails → ROLLBACK.
		$this->wpdb->shouldReceive( 'query' )
			->with( 'START TRANSACTION' )->once()->andReturn( true );
		$this->wpdb->shouldReceive( 'update' )->once()->andReturn( false );
		$this->wpdb->shouldReceive( 'query' )
			->with( 'ROLLBACK' )->once()->andReturn( true );

		// Audit log for FAILED rotation.
		$this->audit_logger->shouldReceive( 'log' )
			->once()
			->with( 1, 'kek_rotation', null, null, Mockery::pattern( '/FAILED/' ) )
			->andReturn( true );

		$result = $this->rotation->rotate( $new_kek, false );

		$this->assertFalse( $result['success'] );
		$this->assertNotEmpty( $result['errors'] );
	}

	// ──────────────────────────────────────────────────
	// has_lookup_hashes()
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 */
	public function test_has_lookup_hashes_returns_true_when_hashes_exist(): void {
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '5' );

		$this->assertTrue( $this->rotation->has_lookup_hashes() );
	}

	/**
	 * @test
	 */
	public function test_has_lookup_hashes_returns_false_when_no_hashes(): void {
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '0' );

		$this->assertFalse( $this->rotation->has_lookup_hashes() );
	}

	// ──────────────────────────────────────────────────
	// rotate() — Multiple forms
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — All forms rotated in single transaction.
	 */
	public function test_rotate_handles_multiple_forms(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		$form_rows = [];
		for ( $i = 1; $i <= 3; $i++ ) {
			$form         = $this->make_form( $i, 'Form ' . $i, $old_kek );
			$form_rows[] = [
				'id' => (string) $i, 'title' => 'Form ' . $i, 'slug' => 'form-' . $i,
				'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
				'consent_text' => '', 'consent_text_version' => '1', 'consent_locale' => 'de_DE',
				'recipient_email' => null, 'encrypted_dek' => $form->encrypted_dek,
				'dek_iv' => $form->dek_iv, 'crypto_version' => $form->crypto_version, 'crypto_mac' => $form->crypto_mac, 'created_at' => '2026-01-01', 'updated_at' => '2026-01-01',
			];
		}
		$this->form_rows = $form_rows;

		$this->wpdb->shouldReceive( 'query' )->with( 'START TRANSACTION' )->once()->andReturn( true );
		$this->wpdb->shouldReceive( 'update' )->times( 3 )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->with( 'COMMIT' )->once()->andReturn( true );

		$result = $this->rotation->rotate( $new_kek, false );

		$this->assertTrue( $result['success'] );
		$this->assertSame( 3, $result['forms_total'] );
		$this->assertSame( 3, $result['forms_rotated'] );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-02 — Partial failure rolls back ALL forms.
	 */
	public function test_rotate_rollback_on_partial_failure(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		$form_rows = [];
		$form2 = null;
		for ( $i = 1; $i <= 2; $i++ ) {
			$form         = $this->make_form( $i, 'Form ' . $i, $old_kek );
			if ( 2 === $i ) {
				$form2 = $form;
			}
			$form_rows[] = [
				'id' => (string) $i, 'title' => 'Form ' . $i, 'slug' => 'form-' . $i,
				'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
				'consent_text' => '', 'consent_text_version' => '1', 'consent_locale' => 'de_DE',
				'recipient_email' => null, 'encrypted_dek' => $form->encrypted_dek,
				'dek_iv' => $form->dek_iv, 'crypto_version' => $form->crypto_version, 'crypto_mac' => $form->crypto_mac, 'created_at' => '2026-01-01', 'updated_at' => '2026-01-01',
			];
		}
		$this->form_rows = $form_rows;

		// First form is rewrapped; explicit MAC-authenticated DEK decryption fails for form 2.
		$this->key_manager->shouldReceive( 'decrypt_form_dek_with_kek' )
			->with( $old_kek, 2, $form2->encrypted_dek, $form2->dek_iv, 1, $form2->crypto_mac )
			->andThrow( new \RuntimeException( 'Decryption failed for form 2' ) );

		$this->wpdb->shouldReceive( 'query' )->with( 'START TRANSACTION' )->once()->andReturn( true );
		$this->wpdb->shouldReceive( 'update' )->andReturn( 1 ); // First form succeeds.
		$this->wpdb->shouldReceive( 'query' )->with( 'ROLLBACK' )->once()->andReturn( true );

		$result = $this->rotation->rotate( $new_kek, false );

		$this->assertFalse( $result['success'] );
		$this->assertNotEmpty( $result['errors'] );
	}

	/**
	 * @test
	 * @security-relevant KEK rotation re-MACs v0/v1 rows and guard atomically without re-encrypting payloads.
	 */
	public function test_rotation_rewraps_forms_remacs_all_rows_and_rehashes_lookup_metadata(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = random_bytes( 32 );
		$new_key = base64_encode( $new_kek );
		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );

		$form_v0 = $this->make_form( 1, 'Legacy form', $old_kek, CryptoContext::LEGACY_VERSION );
		$form_v1 = $this->make_form( 2, 'Current form', $old_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form_v0 ), $this->make_form_row( $form_v1 ) );
		$this->submission_rows = array(
			$this->make_submission_row( $form_v0, 11, CryptoContext::LEGACY_VERSION, $old_kek, 'legacy@example.test' ),
			$this->make_submission_row( $form_v1, 12, CryptoContext::AAD_VERSION, $old_kek, 'v1@example.test' ),
		);
		$this->file_rows = array(
			$this->make_file_row( 21, $form_v0, 11, 3, CryptoContext::LEGACY_VERSION, $old_kek ),
			$this->make_file_row( 22, $form_v1, 12, 4, CryptoContext::AAD_VERSION, $old_kek ),
		);
		$fingerprint = hash( 'sha256', 'externally verified rotation baseline' );
		$this->migration_guard = ( new CryptoAuthenticator( $this->fixture_key_manager ) )->create_migration_guard_with_kek(
			$old_kek,
			$fingerprint,
			2,
			2,
			2,
			'2026-12-14T00:00:00Z'
		);
		$original_submissions = $this->submission_rows;
		$original_files = $this->file_rows;
		$original_form_deks = $this->fixture_deks;
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 1, 'kek_rotation', null, null, Mockery::pattern( '/all crypto headers re-MACed/' ) )
			->andReturnUsing( function (): void {
				$this->database_events[] = 'required-audit';
			} );

		$result = $this->rotation->rotate( $new_key, false );

		$this->assertTrue( $result['success'] );
		$this->assertSame( 'committed', $result['state'] );
		$this->assertSame( 2, $result['forms_total'] );
		$this->assertSame( 2, $result['forms_rotated'] );
		$commit_index = array_search( 'COMMIT', $this->database_events, true );
		$audit_index = array_search( 'required-audit', $this->database_events, true );
		$this->assertNotFalse( $commit_index );
		$this->assertNotFalse( $audit_index );
		$this->assertLessThan( $commit_index, $audit_index, 'The required audit event must happen inside the transaction before commit.' );

		foreach ( $this->form_rows as $row ) {
			$this->assertSame( CryptoContext::AAD_VERSION, (int) $row['crypto_version'], 'Every form DEK wrapper is rewrapped as v1.' );
			$this->fixture_key_manager->decrypt_form_dek_with_kek(
				$new_kek,
				(int) $row['id'],
				$row['encrypted_dek'],
				$row['dek_iv'],
				(int) $row['crypto_version'],
				$row['crypto_mac']
			);
			$this->assertSame( $original_form_deks[ (int) $row['id'] ], $this->fixture_key_manager->decrypt_form_dek_with_kek(
				$new_kek, (int) $row['id'], $row['encrypted_dek'], $row['dek_iv'], 1, $row['crypto_mac']
			) );
		}

		$authenticator = new CryptoAuthenticator( $this->fixture_key_manager );
		foreach ( $this->submission_rows as $index => $row ) {
			$this->assertSame( $original_submissions[ $index ]['encrypted_data'], $row['encrypted_data'] );
			$this->assertSame( $original_submissions[ $index ]['iv'], $row['iv'] );
			$this->assertSame( $original_submissions[ $index ]['auth_tag'], $row['auth_tag'] );
			$this->assertSame( $original_submissions[ $index ]['email_lookup_hash'], $row['email_lookup_hash'] );
			$authenticator->verify_submission_mac_with_kek(
				$new_kek, (int) $row['form_id'], (int) $row['id'], (int) $row['crypto_version'],
				$row['encrypted_data'], $row['iv'], $row['auth_tag'], $row['email_lookup_hash'], $row['crypto_mac']
			);
		}
		foreach ( $this->file_rows as $index => $row ) {
			$this->assertSame( $original_files[ $index ]['encrypted_key'], $row['encrypted_key'] );
			$this->assertSame( $original_files[ $index ]['crypto_cipher_hash'], $row['crypto_cipher_hash'] );
			$authenticator->verify_file_row_mac_with_kek(
				$new_kek, (int) $row['form_id'], (int) $row['submission_id'], (int) $row['id'],
				(int) $row['field_id'], (int) $row['crypto_version'], $row['file_path'],
				$row['original_name'], $row['mime_type'], (int) $row['file_size'],
				$row['crypto_cipher_hash'], $row['encrypted_key'], $row['crypto_mac']
			);
		}
		$authenticator->verify_migration_guard_with_kek( $new_kek, $this->migration_guard );
		$this->assertSame( $fingerprint, $this->migration_guard['baseline_fingerprint'] );

		// Lookup rehash is one row update binding the new lookup hash and its row MAC together.
		$update_start = count( $this->updates );
		$rehash = $this->rotation->rehash_lookups( $new_key );
		$this->assertTrue( $rehash['success'] );
		$this->assertSame( 2, $rehash['submissions_rehashed'] );
		$this->assertSame( 0, $rehash['submissions_skipped'] );
		$rehash_updates = array_values( array_filter(
			array_slice( $this->updates, $update_start ),
			static fn ( array $update ): bool => str_contains( $update[0], 'dsgvo_submissions' )
		) );
		$this->assertCount( 2, $rehash_updates );
		foreach ( $rehash_updates as $update ) {
			$this->assertArrayHasKey( 'email_lookup_hash', $update[1] );
			$this->assertArrayHasKey( 'crypto_mac', $update[1] );
		}
		foreach ( $this->submission_rows as $index => $row ) {
			$this->assertSame( $original_submissions[ $index ]['encrypted_data'], $row['encrypted_data'] );
			$authenticator->verify_submission_mac_with_kek(
				$new_kek, (int) $row['form_id'], (int) $row['id'], (int) $row['crypto_version'],
				$row['encrypted_data'], $row['iv'], $row['auth_tag'], $row['email_lookup_hash'], $row['crypto_mac']
			);
		}
	}

	/**
	 * @test
	 * @security-relevant A required audit failure before COMMIT rolls back every wrapper/MAC/guard update.
	 */
	public function test_rotation_audit_failure_rolls_back_all_headers_before_commit(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = random_bytes( 32 );
		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );
		$form = $this->make_form( 1, 'Audit rollback form', $old_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form ) );
		$this->audit_insert_succeeds = false;
		$this->audit_logger = new AuditLogger();
		$this->rotation = new KekRotation( $this->key_manager, $this->audit_logger );
		$original_rows = $this->snapshot_rotatable_rows();

		$result = $this->rotation->rotate( base64_encode( $new_kek ), false );

		$this->assertFalse( $result['success'] );
		$this->assertSame( 'rolled_back', $result['state'] );
		$this->assertSame( 0, $result['forms_rotated'] );
		$this->assertNotEmpty( $result['errors'] );
		$this->assertContains( 'START TRANSACTION', $this->database_events );
		$this->assertContains( 'ROLLBACK', $this->database_events );
		$this->assertNotContains( 'COMMIT', $this->database_events );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ), 'A failed rotation must release its shared maintenance lock.' );
		$this->assertSame( $original_rows, $this->snapshot_rotatable_rows(), 'No new form wrapper, row MAC, or migration guard may persist.' );
	}

	/**
	 * @test
	 * @security-relevant Version-0 KEK rotation is blocked without its signed completed-baseline guard.
	 */
	public function test_rotation_fails_closed_on_v0_rows_without_completed_guard(): void {
		$old_kek = random_bytes( 32 );
		$new_kek = random_bytes( 32 );
		$this->key_manager->shouldReceive( 'get_kek' )->andReturn( $old_kek );
		$form = $this->make_form( 1, 'Legacy guarded form', $old_kek, CryptoContext::LEGACY_VERSION );
		$this->form_rows = array( $this->make_form_row( $form ) );
		$original_rows = $this->snapshot_rotatable_rows();

		$result = $this->rotation->rotate( base64_encode( $new_kek ), false );

		$this->assertFalse( $result['success'] );
		$this->assertSame( 'rolled_back', $result['state'] );
		$this->assertSame( 0, $result['forms_rotated'] );
		$this->assertNotEmpty( $result['errors'] );
		$this->assertNotContains( 'COMMIT', $this->database_events );
		$this->assertSame( $original_rows, $this->snapshot_rotatable_rows() );
	}

	/**
	 * @test
	 * @security-relevant Rehash reports a committed prefix on row failure and changes lookup hash + MAC together.
	 */
	public function test_lookup_rehash_reports_partial_row_failure_without_mutating_failed_row(): void {
		$new_kek = random_bytes( 32 );
		$old_kek = random_bytes( 32 );
		$form1 = $this->make_form( 1, 'Rehash form 1', $new_kek, CryptoContext::AAD_VERSION );
		$form2 = $this->make_form( 2, 'Rehash form 2', $new_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form1 ), $this->make_form_row( $form2 ) );
		$this->migration_guard = ( new CryptoAuthenticator( $this->fixture_key_manager ) )->create_migration_guard_with_kek(
			$new_kek, hash( 'sha256', 'rehash trusted baseline' ), 2, 2, 0, '2026-12-14T00:00:00Z'
		);

		$rows = array(
			$this->make_submission_row( $form1, 11, CryptoContext::AAD_VERSION, $new_kek, 'first@example.test' ),
			$this->make_submission_row( $form2, 12, CryptoContext::AAD_VERSION, $new_kek, 'second@example.test' ),
		);
		$old_lookup_key = $this->fixture_key_manager->derive_hmac_key_from_kek( $old_kek );
		foreach ( $rows as &$row ) {
			$email = 11 === (int) $row['id'] ? 'first@example.test' : 'second@example.test';
			$row['email_lookup_hash'] = $this->fixture_key_manager->calculate_lookup_hash_with_key( $old_lookup_key, $email );
			$row['crypto_mac'] = ( new CryptoAuthenticator( $this->fixture_key_manager ) )->submission_mac_with_kek(
				$new_kek,
				(int) $row['form_id'],
				(int) $row['id'],
				(int) $row['crypto_version'],
				$row['encrypted_data'],
				$row['iv'],
				$row['auth_tag'],
				$row['email_lookup_hash']
			);
		}
		unset( $row );
		$rows[1]['crypto_mac'] = str_repeat( '0', 64 ); // Second row fails old-MAC verification.
		$this->submission_rows = $rows;
		$failed_row_before = $this->submission_rows[1];
		$first_ciphertext = $this->submission_rows[0]['encrypted_data'];

		$result = $this->rotation->rehash_lookups( base64_encode( $new_kek ), 1 );

		$this->assertFalse( $result['success'] );
		$this->assertFalse( $result['complete'] );
		$this->assertTrue( $result['incomplete'] );
		$this->assertSame( 'partial', $result['state'] );
		$this->assertSame( 1, $result['submissions_updated'] );
		$this->assertSame( 1, $result['submissions_rehashed'] );
		$this->assertGreaterThan( 0, $result['submissions_updated'], 'Committed row updates determine partial state.' );
		$this->assertSame( 1, $result['submissions_skipped'] );
		$this->assertGreaterThan( 0, $result['submissions_errors'] );
		$this->assertSame( $failed_row_before, $this->submission_rows[1], 'The row whose MAC failed must be untouched.' );
		$this->assertSame( $first_ciphertext, $this->submission_rows[0]['encrypted_data'], 'Ciphertext is not re-encrypted during lookup rehash.' );

		$rehash_updates = array_values( array_filter(
			$this->updates,
			static fn ( array $update ): bool => str_contains( $update[0], 'dsgvo_submissions' )
		) );
		$this->assertCount( 1, $rehash_updates );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ), 'A row failure must still release the shared maintenance lock.' );
		$this->assertSame( 11, (int) $rehash_updates[0][2]['id'] );
		$this->assertArrayHasKey( 'email_lookup_hash', $rehash_updates[0][1] );
		$this->assertArrayHasKey( 'crypto_mac', $rehash_updates[0][1] );
	}

	/**
	 * @test
	 * @security-relevant Rehash intent audit failure prevents all lookup/MAC mutation.
	 */
	public function test_lookup_rehash_audit_failure_before_mutation_returns_incomplete_without_updates(): void {
		$new_kek = random_bytes( 32 );
		$new_key = base64_encode( $new_kek );
		$form = $this->make_form( 1, 'Rehash audit form', $new_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form ) );
		$this->submission_rows = array(
			$this->make_submission_row( $form, 11, CryptoContext::AAD_VERSION, $new_kek, 'person@example.test' ),
		);
		$this->audit_logger->shouldReceive( 'require_log' )->once()->andThrow( new \RuntimeException( 'intent audit rejected' ) );

		$result = $this->rotation->rehash_lookups( $new_key, 10 );

		$this->assertFalse( $result['success'] );
		$this->assertFalse( $result['complete'] );
		$this->assertTrue( $result['incomplete'] );
		$this->assertSame( 'not_started', $result['state'] );
		$this->assertSame( 0, $result['submissions_updated'] );
		$this->assertSame( 0, $result['submissions_rehashed'] );
		$this->assertSame( 1, $result['audit_errors'] );
		$this->assertSame( array(), $this->updates, 'No lookup hash or row MAC may be written before required intent audit succeeds.' );
	}

	/**
	 * @test
	 * @security-relevant A v0 form without the completed signed guard is rejected before any DEK decryption or rehash update.
	 */
	public function test_lookup_rehash_missing_v0_guard_fails_before_decrypt_or_update(): void {
		$new_kek = random_bytes( 32 );
		$form = $this->make_form( 1, 'Guard-required rehash form', $new_kek, CryptoContext::LEGACY_VERSION );
		$this->form_rows = array( $this->make_form_row( $form ) );
		$this->submission_rows = array(
			$this->make_submission_row( $form, 11, CryptoContext::AAD_VERSION, $new_kek, 'person@example.test' ),
		);
		$this->migration_guard = false;

		$result = $this->rotation->rehash_lookups( base64_encode( $new_kek ), 10 );

		$this->assertFalse( $result['success'] );
		$this->assertSame( 0, $this->form_dek_decrypt_calls, 'The completed v0 guard must be checked before loading/decrypting form wrappers.' );
		$this->assertSame( array(), $this->updates, 'A missing completed guard must block every lookup-hash and MAC update.' );
		$this->assertNotEmpty( $result['errors'] );
	}

	/**
	 * @test
	 * @security-relevant A failed first candidate leaves zero committed updates and reports incomplete, not partial.
	 */
	public function test_lookup_rehash_with_zero_updates_reports_incomplete_state(): void {
		$new_kek = random_bytes( 32 );
		$form = $this->make_form( 1, 'Zero-update rehash form', $new_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form ) );
		$row = $this->make_submission_row( $form, 11, CryptoContext::AAD_VERSION, $new_kek, 'person@example.test' );
		$row['crypto_mac'] = str_repeat( '0', 64 );
		$this->submission_rows = array( $row );
		$original_row = $row;

		$result = $this->rotation->rehash_lookups( base64_encode( $new_kek ), 10 );

		$this->assertFalse( $result['success'] );
		$this->assertFalse( $result['complete'] );
		$this->assertTrue( $result['incomplete'] );
		$this->assertSame( 0, $result['submissions_updated'] );
		$this->assertSame( 'incomplete', $result['state'] );
		$this->assertSame( $original_row, $this->submission_rows[0], 'The unauthenticated candidate must remain byte-for-byte unchanged.' );
		$this->assertSame( array(), $this->updates );
		$this->assertNotEmpty( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ), 'A failed rehash must release its shared maintenance lock.' );
	}

	/**
	 * @test
	 * @security-relevant A busy shared maintenance lock stops lookup rehash before any data read or write.
	 */
	public function test_rehash_busy_maintenance_lock_prevents_data_reads_and_mutation(): void {
		$new_kek = random_bytes( 32 );
		$form = $this->make_form( 1, 'Busy-lock rehash form', $new_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form ) );
		$this->maintenance_lock_result = '0';

		$error = null;
		try {
			$result = $this->rotation->rehash_lookups( base64_encode( $new_kek ), 10 );
			if ( is_array( $result ) ) {
				$this->assertFalse( $result['success'] ?? true, 'A lock-busy rehash must not report success.' );
			}
		} catch ( \Throwable $caught ) {
			$error = $caught;
		}

		$lock_event = array_search( true, array_map( static fn ( string $event ): bool => str_contains( $event, 'GET_LOCK' ), $this->database_events ), true );
		$this->assertNotFalse( $lock_event, 'Rehash must attempt the shared lock before loading form rows.' );
		$this->assertStringContainsString( $this->expected_maintenance_lock_name(), $this->database_events[ $lock_event ] );
		$this->assertStringContainsString( ', 0)', $this->database_events[ $lock_event ], 'The shared lock must be acquired without waiting.' );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_starts_with( $event, 'READ: ' ) ) ) );
		$this->assertSame( 0, $this->form_dek_decrypt_calls );
		$this->assertSame( array(), $this->updates );
		$this->assertNotContains( 'START TRANSACTION', $this->database_events );
		$this->assertSame( array(), array_values( array_filter( $this->database_events, static fn ( string $event ): bool => str_contains( $event, 'RELEASE_LOCK' ) ) ), 'A lock not acquired must not be released.' );
		if ( null !== $error ) {
			$this->assertMatchesRegularExpression( '/lock|running/i', $error->getMessage() );
		}
	}

	/**
	 * @test
	 * @security-relevant Final audit failure reports already-committed per-row rehashes as partial, not complete.
	 */
	public function test_lookup_rehash_completion_audit_failure_reports_committed_partial_state(): void {
		$new_kek = random_bytes( 32 );
		$old_kek = random_bytes( 32 );
		$new_key = base64_encode( $new_kek );
		$form1 = $this->make_form( 1, 'Rehash form 1', $new_kek, CryptoContext::AAD_VERSION );
		$form2 = $this->make_form( 2, 'Rehash form 2', $new_kek, CryptoContext::AAD_VERSION );
		$this->form_rows = array( $this->make_form_row( $form1 ), $this->make_form_row( $form2 ) );
		$this->submission_rows = array(
			$this->make_submission_row( $form1, 11, CryptoContext::AAD_VERSION, $new_kek, 'first@example.test' ),
			$this->make_submission_row( $form2, 12, CryptoContext::AAD_VERSION, $new_kek, 'second@example.test' ),
		);
		$old_lookup_key = $this->fixture_key_manager->derive_hmac_key_from_kek( $old_kek );
		foreach ( $this->submission_rows as &$row ) {
			$email = 11 === (int) $row['id'] ? 'first@example.test' : 'second@example.test';
			$row['email_lookup_hash'] = $this->fixture_key_manager->calculate_lookup_hash_with_key( $old_lookup_key, $email );
			$row['crypto_mac'] = ( new CryptoAuthenticator( $this->fixture_key_manager ) )->submission_mac_with_kek(
				$new_kek,
				(int) $row['form_id'],
				(int) $row['id'],
				(int) $row['crypto_version'],
				$row['encrypted_data'],
				$row['iv'],
				$row['auth_tag'],
				$row['email_lookup_hash']
			);
		}
		unset( $row );
		$original_ciphertexts = array_column( $this->submission_rows, 'encrypted_data', 'id' );
		$audit_call = 0;
		$this->audit_logger->shouldReceive( 'require_log' )->times( 2 )->andReturnUsing(
			function () use ( &$audit_call ): void {
				++$audit_call;
				if ( 2 === $audit_call ) {
					throw new \RuntimeException( 'completion audit failed after row updates' );
				}
			}
		);

		$result = $this->rotation->rehash_lookups( $new_key, 1 );

		$this->assertFalse( $result['success'] );
		$this->assertFalse( $result['complete'] );
		$this->assertTrue( $result['incomplete'] );
		$this->assertSame( 2, $result['submissions_updated'] );
		$this->assertGreaterThan( 0, $result['submissions_updated'], 'Committed updates require the partial state even when completion audit fails.' );
		$this->assertSame( 'partial', $result['state'] );
		$this->assertSame( 2, $result['submissions_rehashed'] );
		$this->assertSame( 1, $result['audit_errors'] );
		$this->assertCount( 2, array_filter( $this->updates, static fn ( array $update ): bool => str_contains( $update[0], 'dsgvo_submissions' ) ) );
		foreach ( $this->submission_rows as $row ) {
			$this->assertSame( $original_ciphertexts[ $row['id'] ], $row['encrypted_data'] );
		}
	}

	// ──────────────────────────────────────────────────
	// SEC-SOLL-05/06: sodium_memzero, batch_size, rehash_lookups
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * SEC-SOLL-06: rehash_lookups() accepts custom batch_size parameter.
	 */
	public function test_rehash_lookups_uses_custom_batch_size(): void {
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'derive_hmac_key_from_kek' )
			->once()
			->andReturn( random_bytes( 32 ) );

		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->wpdb->shouldReceive( 'get_var' )->andReturnUsing(
			static fn ( string $query ): string => str_contains( $query, 'GET_LOCK' ) || str_contains( $query, 'RELEASE_LOCK' ) ? '1' : '0'
		);

		$result = $this->rotation->rehash_lookups( $new_kek, 50 );

		$this->assertTrue( $result['success'] );
		$this->assertSame( 0, $result['submissions_total'] );
		$this->assertSame( 0, $result['submissions_rehashed'] );
		$this->assertSame( 0, $result['submissions_skipped'] );
		$this->assertEmpty( $result['errors'] );
	}

	/**
	 * @test
	 * SEC-SOLL-06: rehash_lookups() accepts optional progress callback.
	 */
	public function test_rehash_lookups_accepts_progress_callback(): void {
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'derive_hmac_key_from_kek' )
			->once()
			->andReturn( random_bytes( 32 ) );

		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->wpdb->shouldReceive( 'get_var' )->andReturnUsing(
			static fn ( string $query ): string => str_contains( $query, 'GET_LOCK' ) || str_contains( $query, 'RELEASE_LOCK' ) ? '1' : '0'
		);

		$callback_called = false;
		$result = $this->rotation->rehash_lookups( $new_kek, 100, function () use ( &$callback_called ): void {
			$callback_called = true;
		} );

		// No submissions → callback never invoked.
		$this->assertFalse( $callback_called );
		$this->assertTrue( $result['success'] );
	}

	/**
	 * @test
	 * SEC-SOLL-06: rehash_lookups() result array has all expected keys.
	 */
	public function test_rehash_lookups_result_structure(): void {
		$new_kek = $this->generate_kek();

		$this->key_manager->shouldReceive( 'derive_hmac_key_from_kek' )
			->once()
			->andReturn( random_bytes( 32 ) );

		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->wpdb->shouldReceive( 'get_var' )->andReturnUsing(
			static fn ( string $query ): string => str_contains( $query, 'GET_LOCK' ) || str_contains( $query, 'RELEASE_LOCK' ) ? '1' : '0'
		);

		$result = $this->rotation->rehash_lookups( $new_kek );

		$this->assertArrayHasKey( 'success', $result );
		$this->assertArrayHasKey( 'submissions_total', $result );
		$this->assertArrayHasKey( 'submissions_rehashed', $result );
		$this->assertArrayHasKey( 'submissions_skipped', $result );
		$this->assertArrayHasKey( 'errors', $result );
		$this->assertIsBool( $result['success'] );
		$this->assertIsInt( $result['submissions_total'] );
		$this->assertIsArray( $result['errors'] );
	}
}
