<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use Brain\Monkey\Functions;
use WpDsgvoForm\Encryption\CryptoAuthenticator;
use WpDsgvoForm\Encryption\CryptoContext;
use WpDsgvoForm\Encryption\CryptoHeaderMigrationRequired;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Tests\TestCase;

/**
 * Unit tests for KeyManager.
 *
 * Coverage target: 100% (Security-critical code per QUALITY_STANDARDS.md Section 5).
 *
 * Tests KEK access from wp-config.php, DEK envelope encryption,
 * HMAC key derivation, and email lookup hash (SEC-ENC-01 through SEC-ENC-15).
 */
#[CoversClass(KeyManager::class)]
class KeyManagerTest extends TestCase
{

	private KeyManager $key_manager;

	protected function setUp(): void
	{
		parent::setUp();
		Functions\when( 'get_option' )->justReturn( null );

		// Do NOT define KEK here — separate-process tests need it absent.
		$this->key_manager = new KeyManager();
	}

	/** Installs a signed, test-only trusted baseline for explicit legacy-v0 fixtures. */
	private function trust_test_legacy_baseline(): void
	{
		$guard = ( new CryptoAuthenticator( $this->key_manager ) )->create_migration_guard(
			hash( 'sha256', 'test-only trusted legacy baseline fixture' ),
			1,
			1,
			0,
			'2026-12-14T00:00:00Z'
		);
		Functions\when( 'get_option' )->justReturn( $guard );
	}

	/**
	 * Defines the test KEK constant if not already defined.
	 *
	 * Uses a fixed 32-byte key for deterministic tests.
	 * Test data only — no real encryption keys.
	 */
	private static function define_test_kek(): void
	{
		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) ) {
			define( 'DSGVO_FORM_ENCRYPTION_KEY', base64_encode( str_repeat( "\x01", 32 ) ) );
		}
	}

	// ─── KEK availability (SEC-ENC-04: fail-closed) ─────────

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_is_kek_available_returns_false_when_not_configured(): void
	{
		$km = new KeyManager();
		$this->assertFalse( $km->is_kek_available() );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_is_kek_available_returns_false_for_empty_string(): void
	{
		define( 'DSGVO_FORM_ENCRYPTION_KEY', '' );
		$km = new KeyManager();
		$this->assertFalse( $km->is_kek_available() );
	}

	public function test_is_kek_available_returns_true_when_configured(): void
	{
		self::define_test_kek();
		$this->assertTrue( $this->key_manager->is_kek_available() );
	}

	// ─── KEK retrieval (SEC-ENC-01, SEC-ENC-03) ─────────────

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_get_kek_throws_runtime_exception_when_not_configured(): void
	{
		$km = new KeyManager();
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/not defined in wp-config\.php/' );
		$km->get_kek();
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_get_kek_throws_on_invalid_base64_key(): void
	{
		define( 'DSGVO_FORM_ENCRYPTION_KEY', '!!!not-valid-base64!!!' );
		$km = new KeyManager();
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/valid base64-encoded 256-bit key/' );
		$km->get_kek();
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_get_kek_throws_on_wrong_length_key(): void
	{
		define( 'DSGVO_FORM_ENCRYPTION_KEY', base64_encode( str_repeat( "\x01", 16 ) ) );
		$km = new KeyManager();
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/valid base64-encoded 256-bit key/' );
		$km->get_kek();
	}

	public function test_get_kek_returns_raw_32_byte_key(): void
	{
		self::define_test_kek();
		$kek = $this->key_manager->get_kek();
		$this->assertSame( 32, strlen( $kek ) );
		$this->assertSame( str_repeat( "\x01", 32 ), $kek );
	}

	public function test_get_kek_constant_name_returns_expected_value(): void
	{
		$this->assertSame( 'DSGVO_FORM_ENCRYPTION_KEY', $this->key_manager->get_kek_constant_name() );
	}

	// ─── DEK generation (SEC-ENC-03) ────────────────────────

	public function test_generate_dek_returns_32_random_bytes(): void
	{
		$dek = $this->key_manager->generate_dek();
		$this->assertSame( 32, strlen( $dek ) );
	}

	public function test_generate_dek_produces_unique_keys_per_call(): void
	{
		$dek1 = $this->key_manager->generate_dek();
		$dek2 = $this->key_manager->generate_dek();
		$this->assertNotSame( $dek1, $dek2 );
	}

	// ─── DEK envelope encryption (SEC-ENC-05/06) ────────────

	public function test_encrypt_dek_returns_base64_encoded_components(): void
	{
		self::define_test_kek();
		$dek    = $this->key_manager->generate_dek();
		$result = $this->key_manager->encrypt_dek( $dek );

		$this->assertArrayHasKey( 'encrypted_dek', $result );
		$this->assertArrayHasKey( 'dek_iv', $result );
		$this->assertNotFalse( base64_decode( $result['encrypted_dek'], true ) );
		$this->assertNotFalse( base64_decode( $result['dek_iv'], true ) );
	}

	public function test_encrypt_dek_iv_is_12_bytes(): void
	{
		self::define_test_kek();
		$dek    = $this->key_manager->generate_dek();
		$result = $this->key_manager->encrypt_dek( $dek );
		$iv     = base64_decode( $result['dek_iv'], true );

		$this->assertSame( 12, strlen( $iv ) );
	}

	public function test_encrypt_dek_generates_unique_iv_per_call(): void
	{
		self::define_test_kek();
		$dek     = $this->key_manager->generate_dek();
		$result1 = $this->key_manager->encrypt_dek( $dek );
		$result2 = $this->key_manager->encrypt_dek( $dek );

		$this->assertNotSame( $result1['dek_iv'], $result2['dek_iv'] );
	}

	public function test_unbound_dek_decryption_is_disabled(): void
	{
		self::define_test_kek();
		$dek       = $this->key_manager->generate_dek();
		$encrypted = $this->key_manager->encrypt_dek( $dek );

		$this->expectExceptionMessage( 'Unbound DEK decryption is disabled' );
		$this->key_manager->decrypt_dek( $encrypted['encrypted_dek'], $encrypted['dek_iv'] );
	}

	public function test_form_dek_wrapper_roundtrips_for_explicit_v0_and_v1_versions(): void
	{
		self::define_test_kek();
		$dek = $this->key_manager->generate_dek();

		$this->trust_test_legacy_baseline();
		$legacy = $this->key_manager->encrypt_dek( $dek );
		$legacy_mac = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek(
			$this->key_manager->get_kek(),
			9,
			0,
			$legacy['encrypted_dek'],
			$legacy['dek_iv']
		);
		$this->assertSame(
			$dek,
			$this->key_manager->decrypt_form_dek( 9, $legacy['encrypted_dek'], $legacy['dek_iv'], 0, $legacy_mac )
		);

		$current = $this->key_manager->encrypt_form_dek( 9, $dek, 1 );
		$this->assertSame(
			$dek,
			$this->key_manager->decrypt_form_dek( 9, $current['encrypted_dek'], $current['dek_iv'], 1, $current['crypto_mac'] )
		);
	}

	public function test_v1_form_dek_wrapper_is_bound_to_form_id(): void
	{
		self::define_test_kek();
		$dek     = $this->key_manager->generate_dek();
		$wrapped = $this->key_manager->encrypt_form_dek( 9, $dek, 1 );

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->key_manager->decrypt_form_dek( 10, $wrapped['encrypted_dek'], $wrapped['dek_iv'], 1, $wrapped['crypto_mac'] );
	}

	public function test_form_dek_wrapper_rejects_unknown_crypto_version(): void
	{
		self::define_test_kek();
		$dek     = $this->key_manager->generate_dek();
		$wrapped = $this->key_manager->encrypt_form_dek( 9, $dek, 1 );

		$this->expectExceptionMessage( 'Unsupported crypto version in authenticated header.' );
		$this->key_manager->decrypt_form_dek( 9, $wrapped['encrypted_dek'], $wrapped['dek_iv'], 99, $wrapped['crypto_mac'] );
	}

	public function test_form_wrapper_mac_binds_version_form_id_and_encrypted_components(): void
	{
		self::define_test_kek();
		$wrapped = $this->key_manager->encrypt_form_dek( 9, $this->key_manager->generate_dek(), 1 );
		$auth    = new CryptoAuthenticator( $this->key_manager );
		$legacy_mac = $auth->form_mac_with_kek( $this->key_manager->get_kek(), 9, 0, $wrapped['encrypted_dek'], $wrapped['dek_iv'] );

		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $wrapped['crypto_mac'] );
		$this->assertNotSame( $wrapped['crypto_mac'], $auth->form_mac( 10, 1, $wrapped['encrypted_dek'], $wrapped['dek_iv'] ) );
		$this->assertNotSame( $wrapped['crypto_mac'], $legacy_mac );
		$this->assertNotSame( $wrapped['crypto_mac'], $auth->form_mac( 9, 1, base64_encode( 'different wrapper' ), $wrapped['dek_iv'] ) );
	}

	public function test_crypto_header_mac_key_is_hkdf_context_separated_from_other_hmac_keys(): void
	{
		self::define_test_kek();
		$kek        = $this->key_manager->get_kek();
		$header_key = $this->key_manager->derive_crypto_header_mac_key();

		$this->assertSame( 32, strlen( $header_key ) );
		$this->assertNotSame( $kek, $header_key );
		$this->assertNotSame( $this->key_manager->derive_hmac_key(), $header_key );
		$this->assertSame( $header_key, $this->key_manager->derive_crypto_header_mac_key_from_kek( $kek ) );
		$this->assertNotSame(
			$header_key,
			$this->key_manager->derive_crypto_header_mac_key_from_kek( str_repeat( "\x02", 32 ) )
		);
	}

	public function test_decrypt_dek_with_tampered_data_throws_exception(): void
	{
		self::define_test_kek();
		$this->trust_test_legacy_baseline();
		$dek       = $this->key_manager->generate_dek();
		$encrypted = $this->key_manager->encrypt_dek( $dek );

		$tampered    = base64_decode( $encrypted['encrypted_dek'], true );
		$tampered[0] = chr( ord( $tampered[0] ) ^ 0xFF );
		$tampered    = base64_encode( $tampered );
		$mac         = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $this->key_manager->get_kek(), 9, 0, $tampered, $encrypted['dek_iv'] );

		$this->expectExceptionMessageMatches( '/DEK decryption failed/i' );
		$this->key_manager->decrypt_form_dek( 9, $tampered, $encrypted['dek_iv'], 0, $mac );
	}

	public function test_decrypt_dek_with_invalid_base64_throws_exception(): void
	{
		self::define_test_kek();
		$this->trust_test_legacy_baseline();
		$encrypted_dek = '!!!invalid!!!';
		$dek_iv        = base64_encode( str_repeat( "\x00", 12 ) );
		$mac           = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $this->key_manager->get_kek(), 9, 0, $encrypted_dek, $dek_iv );
		$this->expectExceptionMessageMatches( '/Invalid base64/' );
		$this->key_manager->decrypt_form_dek( 9, $encrypted_dek, $dek_iv, 0, $mac );
	}

	public function test_decrypt_dek_with_wrong_iv_length_throws_exception(): void
	{
		self::define_test_kek();
		$this->trust_test_legacy_baseline();
		$dek       = $this->key_manager->generate_dek();
		$encrypted = $this->key_manager->encrypt_dek( $dek );
		$invalid_iv = base64_encode( str_repeat( "\x00", 8 ) );
		$mac         = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $this->key_manager->get_kek(), 9, 0, $encrypted['encrypted_dek'], $invalid_iv );

		$this->expectExceptionMessageMatches( '/Invalid IV length/' );
		$this->key_manager->decrypt_form_dek( 9, $encrypted['encrypted_dek'], $invalid_iv, 0, $mac );
	}

	public function test_decrypt_dek_with_short_data_throws_exception(): void
	{
		self::define_test_kek();
		$this->trust_test_legacy_baseline();
		$encrypted_dek = base64_encode( str_repeat( "\x00", 10 ) );
		$dek_iv        = base64_encode( str_repeat( "\x00", 12 ) );
		$mac           = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $this->key_manager->get_kek(), 9, 0, $encrypted_dek, $dek_iv );
		$this->expectExceptionMessageMatches( '/too short/' );
		$this->key_manager->decrypt_form_dek( 9, $encrypted_dek, $dek_iv, 0, $mac );
	}

	public function test_encrypt_dek_rejects_invalid_length_dek(): void
	{
		self::define_test_kek();
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/exactly 32 bytes/' );
		$this->key_manager->encrypt_dek( str_repeat( "\x01", 16 ) );
	}

	public function test_form_dek_encryption_rejects_legacy_write_version(): void
	{
		$this->expectExceptionMessage( 'New form DEK wrappers must use crypto version 1.' );
		$this->key_manager->encrypt_form_dek( 9, $this->key_manager->generate_dek(), CryptoContext::LEGACY_VERSION );
	}

	public function test_self_test_performs_a_dek_roundtrip(): void
	{
		self::define_test_kek();
		$this->assertTrue( $this->key_manager->self_test() );
	}

	public function test_explicit_kek_form_wrapper_encrypts_authenticates_and_decrypts(): void
	{
		$kek = random_bytes( 32 );
		$dek = $this->key_manager->generate_dek();
		$wrapped = $this->key_manager->encrypt_form_dek_with_kek( $kek, 27, $dek, CryptoContext::AAD_VERSION );

		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $wrapped['crypto_mac'] );
		$this->assertSame(
			$dek,
			$this->key_manager->decrypt_form_dek_with_kek( $kek, 27, $wrapped['encrypted_dek'], $wrapped['dek_iv'], CryptoContext::AAD_VERSION, $wrapped['crypto_mac'] )
		);
	}

	public function test_explicit_kek_form_wrapper_rejects_legacy_write_version(): void
	{
		$this->expectExceptionMessage( 'New form DEK wrappers must use crypto version 1.' );
		$this->key_manager->encrypt_form_dek_with_kek( random_bytes( 32 ), 9, $this->key_manager->generate_dek(), CryptoContext::LEGACY_VERSION );
	}

	public function test_explicit_kek_unbound_decryption_is_disabled(): void
	{
		$this->expectExceptionMessage( 'Unbound DEK decryption is disabled' );
		$this->key_manager->decrypt_dek_with_kek( random_bytes( 32 ), 'wrapper', 'iv' );
	}

	public function test_explicit_key_derivations_reject_short_keks(): void
	{
		$this->expectExceptionMessage( 'KEK must be exactly 32 bytes.' );
		$this->key_manager->derive_crypto_header_mac_key_from_kek( str_repeat( "\x01", 16 ) );
	}

	public function test_explicit_lookup_hash_uses_the_supplied_key_and_normalizes_email(): void
	{
		$key = random_bytes( 32 );
		$first = $this->key_manager->calculate_lookup_hash_with_key( $key, ' Person@Example.Test ' );
		$this->assertSame( $first, $this->key_manager->calculate_lookup_hash_with_key( $key, 'person@example.test' ) );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $first );
	}

	public function test_legacy_explicit_kek_decryption_fails_closed_without_signed_guard(): void
	{
		$kek = random_bytes( 32 );
		$dek = $this->key_manager->generate_dek();
		$wrapped = $this->key_manager->encrypt_dek_with_kek( $kek, $dek );
		$mac = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $kek, 9, CryptoContext::LEGACY_VERSION, $wrapped['encrypted_dek'], $wrapped['dek_iv'] );

		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->key_manager->decrypt_form_dek_with_kek( $kek, 9, $wrapped['encrypted_dek'], $wrapped['dek_iv'], CryptoContext::LEGACY_VERSION, $mac );
	}

	public function test_legacy_explicit_kek_decryption_succeeds_only_with_signed_completed_guard(): void
	{
		$kek = random_bytes( 32 );
		$dek = $this->key_manager->generate_dek();
		$wrapped = $this->key_manager->encrypt_dek_with_kek( $kek, $dek );
		$mac = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $kek, 9, CryptoContext::LEGACY_VERSION, $wrapped['encrypted_dek'], $wrapped['dek_iv'] );
		$guard = ( new CryptoAuthenticator( $this->key_manager ) )->create_migration_guard_with_kek( $kek, hash( 'sha256', 'explicit legacy baseline' ), 1, 0, 0, '2026-12-14T00:00:00Z' );
		Functions\when( 'get_option' )->justReturn( $guard );

		$this->assertSame(
			$dek,
			$this->key_manager->decrypt_form_dek_with_kek( $kek, 9, $wrapped['encrypted_dek'], $wrapped['dek_iv'], CryptoContext::LEGACY_VERSION, $mac )
		);
	}

	public static function malformed_explicit_dek_wrappers(): array
	{
		return array(
			'invalid ciphertext base64' => array( '!!!invalid!!!', base64_encode( str_repeat( "\0", 12 ) ), 'Invalid base64 encoding in DEK data.' ),
			'invalid IV length' => array( base64_encode( str_repeat( "\0", 48 ) ), base64_encode( str_repeat( "\0", 8 ) ), 'Invalid IV length' ),
			'wrapped data too short' => array( base64_encode( str_repeat( "\0", 10 ) ), base64_encode( str_repeat( "\0", 12 ) ), 'Encrypted DEK data is too short.' ),
		);
	}

	#[DataProvider( 'malformed_explicit_dek_wrappers' )]
	public function test_explicit_kek_form_decrypt_rejects_malformed_authenticated_wrapper( string $encrypted, string $iv, string $message ): void
	{
		$kek = random_bytes( 32 );
		$mac = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $kek, 9, CryptoContext::AAD_VERSION, $encrypted, $iv );
		$this->expectExceptionMessage( $message );
		$this->key_manager->decrypt_form_dek_with_kek( $kek, 9, $encrypted, $iv, CryptoContext::AAD_VERSION, $mac );
	}

	public function test_explicit_kek_form_decrypt_rejects_gcm_tampering_after_valid_header_mac(): void
	{
		$kek = random_bytes( 32 );
		$other_kek = random_bytes( 32 );
		$dek = $this->key_manager->generate_dek();
		$aad = CryptoContext::form_dek_wrapper( 9, CryptoContext::AAD_VERSION );
		$wrapped = $this->key_manager->encrypt_dek_with_kek_and_aad( $other_kek, $dek, $aad );
		$mac = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek( $kek, 9, CryptoContext::AAD_VERSION, $wrapped['encrypted_dek'], $wrapped['dek_iv'] );

		$this->expectExceptionMessage( 'DEK decryption failed.' );
		$this->key_manager->decrypt_form_dek_with_kek( $kek, 9, $wrapped['encrypted_dek'], $wrapped['dek_iv'], CryptoContext::AAD_VERSION, $mac );
	}

	// ─── HMAC key derivation (SEC-ENC-14) ───────────────────

	public function test_derive_hmac_key_returns_32_bytes(): void
	{
		self::define_test_kek();
		$hmac_key = $this->key_manager->derive_hmac_key();
		$this->assertSame( 32, strlen( $hmac_key ) );
	}

	public function test_derive_hmac_key_is_different_from_kek(): void
	{
		self::define_test_kek();
		$kek      = $this->key_manager->get_kek();
		$hmac_key = $this->key_manager->derive_hmac_key();
		$this->assertNotSame( $kek, $hmac_key );
	}

	public function test_derive_hmac_key_is_deterministic(): void
	{
		self::define_test_kek();
		$key1 = $this->key_manager->derive_hmac_key();
		$key2 = $this->key_manager->derive_hmac_key();
		$this->assertSame( $key1, $key2 );
	}

	public function test_rate_limit_hash_is_stable_purpose_separated_and_scoped_by_form(): void
	{
		self::define_test_kek();
		$first = $this->key_manager->calculate_rate_limit_hash( 4, '203.0.113.8' );

		$this->assertSame( $first, $this->key_manager->calculate_rate_limit_hash( 4, '203.0.113.8' ) );
		$this->assertNotSame( $first, $this->key_manager->calculate_rate_limit_hash( 5, '203.0.113.8' ) );
		$this->assertNotSame( $first, $this->key_manager->calculate_rate_limit_hash( 4, '203.0.113.9' ) );
		$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $first );
		$this->assertNotSame( $this->key_manager->calculate_lookup_hash( '203.0.113.8' ), $first );
	}

	// ─── Lookup hash (SEC-ENC-13, DSGVO Art. 15/17) ────────

	public function test_calculate_lookup_hash_is_deterministic_for_same_email(): void
	{
		self::define_test_kek();
		$hash1 = $this->key_manager->calculate_lookup_hash( 'test@example.com' );
		$hash2 = $this->key_manager->calculate_lookup_hash( 'test@example.com' );
		$this->assertSame( $hash1, $hash2 );
	}

	public function test_calculate_lookup_hash_is_hex_encoded_64_chars(): void
	{
		self::define_test_kek();
		$hash = $this->key_manager->calculate_lookup_hash( 'test@example.com' );
		$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $hash );
	}

	public function test_calculate_lookup_hash_normalizes_email_case(): void
	{
		self::define_test_kek();
		$hash_lower = $this->key_manager->calculate_lookup_hash( 'test@example.com' );
		$hash_upper = $this->key_manager->calculate_lookup_hash( 'TEST@EXAMPLE.COM' );
		$hash_mixed = $this->key_manager->calculate_lookup_hash( 'Test@Example.COM' );
		$this->assertSame( $hash_lower, $hash_upper );
		$this->assertSame( $hash_lower, $hash_mixed );
	}

	public function test_calculate_lookup_hash_trims_whitespace(): void
	{
		self::define_test_kek();
		$hash_clean   = $this->key_manager->calculate_lookup_hash( 'test@example.com' );
		$hash_trimmed = $this->key_manager->calculate_lookup_hash( '  test@example.com  ' );
		$this->assertSame( $hash_clean, $hash_trimmed );
	}

	public function test_calculate_lookup_hash_differs_for_different_emails(): void
	{
		self::define_test_kek();
		$hash1 = $this->key_manager->calculate_lookup_hash( 'alice@example.com' );
		$hash2 = $this->key_manager->calculate_lookup_hash( 'bob@example.com' );
		$this->assertNotSame( $hash1, $hash2 );
	}
}
