<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use Brain\Monkey\Functions;
use WpDsgvoForm\Encryption\CryptoAuthenticator;
use WpDsgvoForm\Encryption\CryptoContext;
use WpDsgvoForm\Encryption\CryptoHeaderMigrationRequired;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Tests\TestCase;

/**
 * Unit tests for EncryptionService.
 *
 * Coverage target: 100% (Security-critical code per QUALITY_STANDARDS.md Section 5).
 *
 * Tests AES-256-GCM encryption/decryption, submission envelope encryption,
 * file per-DEK encryption, and email lookup hash delegation (SEC-ENC-05 through SEC-ENC-12).
 */
#[CoversClass(EncryptionService::class)]
class EncryptionServiceTest extends TestCase
{

	private EncryptionService $service;
	private KeyManager $key_manager;

	protected function setUp(): void
	{
		parent::setUp();
		Functions\when( 'get_option' )->justReturn( null );

		// Do NOT define KEK here — separate-process tests need it absent.
		$this->key_manager = new KeyManager();
		$this->service     = new EncryptionService( $this->key_manager );
	}

	/**
	 * Defines the test KEK constant if not already defined.
	 */
	private static function define_test_kek(): void
	{
		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) ) {
			define( 'DSGVO_FORM_ENCRYPTION_KEY', base64_encode( str_repeat( "\x01", 32 ) ) );
		}
	}

	/**
	 * Returns a random 32-byte encryption key for testing.
	 */
	private function generate_test_key(): string
	{
		return random_bytes( 32 );
	}

	/**
	 * Exercises the private AES primitive directly; this is not a public persisted-row decrypt path.
	 *
	 * @return array{ciphertext: string, iv: string, tag: string}
	 */
	private function encrypt_primitive( string $plaintext, string $key, string $aad = '' ): array
	{
		$method = new \ReflectionMethod( EncryptionService::class, 'encrypt' );
		return $method->invoke( $this->service, $plaintext, $key, $aad );
	}

	/**
	 * Exercises the private AES primitive directly; public row reads use authenticated versioned APIs below.
	 */
	private function decrypt_primitive( string $ciphertext, string $iv, string $tag, string $key, string $aad = '' ): string
	{
		$method = new \ReflectionMethod( EncryptionService::class, 'decrypt' );
		return $method->invoke( $this->service, $ciphertext, $iv, $tag, $key, $aad );
	}

	/**
	 * Creates encrypted DEK components for testing envelope encryption.
	 *
	 * @return array{encrypted_dek: string, dek_iv: string, raw_dek: string, crypto_mac: string, form_id: int, crypto_version: int}
	 */
	private function create_test_dek( int $form_id = 7, int $crypto_version = CryptoContext::AAD_VERSION ): array
	{
		self::define_test_kek();
		$dek = $this->key_manager->generate_dek();
		if ( CryptoContext::LEGACY_VERSION === $crypto_version ) {
			$encrypted = $this->key_manager->encrypt_dek( $dek );
			$crypto_mac = ( new CryptoAuthenticator( $this->key_manager ) )->form_mac_with_kek(
				$this->key_manager->get_kek(),
				$form_id,
				$crypto_version,
				$encrypted['encrypted_dek'],
				$encrypted['dek_iv']
			);
		} else {
			$encrypted   = $this->key_manager->encrypt_form_dek( $form_id, $dek, $crypto_version );
			$crypto_mac = $encrypted['crypto_mac'];
		}
		return [
			'encrypted_dek' => $encrypted['encrypted_dek'],
			'dek_iv'        => $encrypted['dek_iv'],
			'raw_dek'       => $dek,
			'crypto_mac'    => $crypto_mac,
			'form_id'       => $form_id,
			'crypto_version' => $crypto_version,
		];
	}

	/**
	 * Encrypts a new v1 submission row with an authenticated lookup-hash context.
	 *
	 * @param array<string, mixed> $data Field values.
	 * @param array<string, mixed> $test_dek Authenticated form-key fixture.
	 * @param int $submission_id Stable reserved row ID.
	 * @param string|null $email_lookup_hash Stored lookup hash.
	 * @return array<string, string|int> Ciphertext tuple and row MAC.
	 */
	private function encrypt_test_submission( array $data, array $test_dek, int $submission_id = 41, ?string $email_lookup_hash = null ): array
	{
		return $this->service->encrypt_submission_versioned(
			$data,
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			$submission_id,
			$test_dek['crypto_version'],
			$test_dek['crypto_mac'],
			$email_lookup_hash
		);
	}

	/**
	 * Decrypts a fixture with the row's explicit versions and both row MACs.
	 *
	 * @param array<string, mixed> $encrypted Ciphertext tuple and submission MAC.
	 * @param array<string, mixed> $test_dek Authenticated form-key fixture.
	 * @param int $submission_id Stable row ID used by the MAC and AAD.
	 * @param int $submission_version Explicit stored submission version.
	 * @param string|null $email_lookup_hash Stored lookup hash.
	 * @return array<string, mixed>
	 */
	private function decrypt_test_submission(
		array $encrypted,
		array $test_dek,
		int $submission_id = 41,
		int $submission_version = CryptoContext::AAD_VERSION,
		?string $email_lookup_hash = null
	): array {
		return $this->service->decrypt_submission_versioned(
			$encrypted['encrypted_data'],
			$encrypted['iv'],
			$encrypted['auth_tag'],
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			$submission_id,
			$test_dek['crypto_version'],
			$submission_version,
			$test_dek['crypto_mac'],
			$encrypted['crypto_mac'],
			$email_lookup_hash
		);
	}

	/**
	 * Creates a legacy empty-AAD ciphertext with an explicit authenticated v0 baseline MAC.
	 *
	 * @param array<string, mixed> $data Field values.
	 * @param array<string, mixed> $test_dek Version-0 authenticated form fixture.
	 * @param int $submission_id Stable original row ID.
	 * @param string|null $email_lookup_hash Stored lookup hash.
	 * @return array<string, string|int> Authenticated legacy tuple.
	 */
	private function create_legacy_v0_submission( array $data, array $test_dek, int $submission_id = 41, ?string $email_lookup_hash = null ): array
	{
		$json      = json_encode( $data, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR );
		$encrypted = $this->encrypt_primitive( $json, $test_dek['raw_dek'], CryptoContext::submission( $test_dek['form_id'], $submission_id, 0 ) );
		$mac       = ( new CryptoAuthenticator( $this->key_manager ) )->submission_mac_with_kek(
			$this->key_manager->get_kek(),
			$test_dek['form_id'],
			$submission_id,
			0,
			$encrypted['ciphertext'],
			$encrypted['iv'],
			$encrypted['tag'],
			$email_lookup_hash
		);

		return array(
			'encrypted_data' => $encrypted['ciphertext'],
			'iv'             => $encrypted['iv'],
			'auth_tag'       => $encrypted['tag'],
			'crypto_version' => 0,
			'crypto_mac'     => $mac,
		);
	}

	/**
	 * Installs a signed, test-only baseline manifest for the legacy-v0 read fixtures.
	 */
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
	 * Calculates authenticated file-row metadata for a versioned encrypted file fixture.
	 *
	 * @param array<string, string|int> $file Versioned file encryption result.
	 * @param array<string, mixed> $test_dek Authenticated form-key fixture.
	 * @param array<string, int|string> $row Stable file-row metadata.
	 * @return array{crypto_mac: string, crypto_cipher_hash: string}
	 */
	private function authenticate_test_file( array $file, array $test_dek, array $row ): array
	{
		$ciphertext = base64_decode( $file['encrypted_content'], true );
		$iv         = base64_decode( $file['iv'], true );
		$tag        = base64_decode( $file['tag'], true );
		$cipher_hash = hash( 'sha256', $ciphertext . $iv . $tag );
		$crypto_mac  = ( new CryptoAuthenticator( $this->key_manager ) )->file_mac(
			$test_dek['form_id'],
			$row['submission_id'],
			$row['file_id'],
			$row['field_id'],
			$file['crypto_version'],
			$row['file_path'],
			$row['original_name'],
			$row['mime_type'],
			$row['file_size'],
			$file['encrypted_content'],
			$file['iv'],
			$file['tag'],
			$cipher_hash,
			$file['encrypted_key']
		);

		return array(
			'crypto_mac'        => $crypto_mac,
			'crypto_cipher_hash' => $cipher_hash,
		);
	}

	/**
	 * Decrypts a file fixture using its authenticated stored row tuple.
	 *
	 * @param array<string, string|int> $file Encrypted file data.
	 * @param array<string, mixed> $test_dek Authenticated form-key fixture.
	 * @param array<string, int|string> $row Stable file-row metadata.
	 * @param array{crypto_mac: string, crypto_cipher_hash: string} $auth Authenticated file-row metadata.
	 */
	private function decrypt_test_file( array $file, array $test_dek, array $row, array $auth ): string
	{
		return $this->service->decrypt_file_versioned(
			$file['encrypted_content'],
			$file['iv'],
			$file['tag'],
			$file['encrypted_key'],
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			$row['submission_id'],
			$row['file_id'],
			$row['field_id'],
			$test_dek['crypto_version'],
			$test_dek['crypto_mac'],
			$file['crypto_version'],
			$auth['crypto_mac'],
			$auth['crypto_cipher_hash'],
			$row['file_path'],
			$row['original_name'],
			$row['mime_type'],
			$row['file_size']
		);
	}

	// ─── Availability check (SEC-ENC-04: fail-closed) ───────

	public function test_is_available_returns_true_with_kek_and_openssl(): void
	{
		self::define_test_kek();
		$this->assertTrue( $this->service->is_available() );
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_is_available_returns_false_without_kek(): void
	{
		$km  = new KeyManager();
		$svc = new EncryptionService( $km );
		$this->assertFalse( $svc->is_available() );
	}

	// ─── Basic encrypt: output format ───────────────────────

	public function test_encrypt_returns_base64_encoded_components(): void
	{
		$key    = $this->generate_test_key();
		$result = $this->encrypt_primitive( 'test data', $key );

		$this->assertArrayHasKey( 'ciphertext', $result );
		$this->assertArrayHasKey( 'iv', $result );
		$this->assertArrayHasKey( 'tag', $result );
		$this->assertNotFalse( base64_decode( $result['ciphertext'], true ) );
		$this->assertNotFalse( base64_decode( $result['iv'], true ) );
		$this->assertNotFalse( base64_decode( $result['tag'], true ) );
	}

	public function test_encrypt_generates_12_byte_iv(): void
	{
		$key    = $this->generate_test_key();
		$result = $this->encrypt_primitive( 'test', $key );
		$iv     = base64_decode( $result['iv'], true );

		$this->assertSame( 12, strlen( $iv ) );
	}

	public function test_encrypt_generates_16_byte_auth_tag(): void
	{
		$key    = $this->generate_test_key();
		$result = $this->encrypt_primitive( 'test', $key );
		$tag    = base64_decode( $result['tag'], true );

		$this->assertSame( 16, strlen( $tag ) );
	}

	// ─── Encrypt/decrypt roundtrip (SEC-ENC-06) ─────────────

	public function test_encrypt_decrypt_roundtrip_preserves_plaintext(): void
	{
		$key       = $this->generate_test_key();
		$plaintext = 'Sensitive form data with Umlaute: äöüß';

		$encrypted = $this->encrypt_primitive( $plaintext, $key );
		$decrypted = $this->decrypt_primitive(
			$encrypted['ciphertext'],
			$encrypted['iv'],
			$encrypted['tag'],
			$key
		);

		$this->assertSame( $plaintext, $decrypted );
	}

	public function test_encrypt_generates_unique_iv_per_call(): void
	{
		$key     = $this->generate_test_key();
		$result1 = $this->encrypt_primitive( 'same data', $key );
		$result2 = $this->encrypt_primitive( 'same data', $key );

		$this->assertNotSame( $result1['iv'], $result2['iv'] );
	}

	public function test_encrypt_produces_different_ciphertext_for_same_plaintext(): void
	{
		$key     = $this->generate_test_key();
		$result1 = $this->encrypt_primitive( 'same data', $key );
		$result2 = $this->encrypt_primitive( 'same data', $key );

		$this->assertNotSame( $result1['ciphertext'], $result2['ciphertext'] );
	}

	public function test_encrypt_with_empty_string_roundtrips(): void
	{
		$key       = $this->generate_test_key();
		$encrypted = $this->encrypt_primitive( '', $key );
		$decrypted = $this->decrypt_primitive(
			$encrypted['ciphertext'],
			$encrypted['iv'],
			$encrypted['tag'],
			$key
		);

		$this->assertSame( '', $decrypted );
	}

	public function test_encrypt_with_unicode_data_roundtrips_correctly(): void
	{
		$key       = $this->generate_test_key();
		$plaintext = "日本語テスト Ünïcödé Ñoño";

		$encrypted = $this->encrypt_primitive( $plaintext, $key );
		$decrypted = $this->decrypt_primitive(
			$encrypted['ciphertext'],
			$encrypted['iv'],
			$encrypted['tag'],
			$key
		);

		$this->assertSame( $plaintext, $decrypted );
	}

	public function test_encrypt_with_large_data_roundtrips(): void
	{
		$key       = $this->generate_test_key();
		$plaintext = str_repeat( 'A', 1024 * 1024 );

		$encrypted = $this->encrypt_primitive( $plaintext, $key );
		$decrypted = $this->decrypt_primitive(
			$encrypted['ciphertext'],
			$encrypted['iv'],
			$encrypted['tag'],
			$key
		);

		$this->assertSame( $plaintext, $decrypted );
	}

	// ─── Encrypt error handling ─────────────────────────────

	public function test_encrypt_with_invalid_key_length_throws_exception(): void
	{
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/exactly 32 bytes/' );
		$this->encrypt_primitive( 'test', str_repeat( "\x01", 16 ) );
	}

	public function test_encrypt_with_empty_key_throws_exception(): void
	{
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/exactly 32 bytes/' );
		$this->encrypt_primitive( 'test', '' );
	}

	// ─── Decrypt error handling (tamper detection) ──────────

	public function test_decrypt_with_wrong_key_throws_exception(): void
	{
		$key1      = $this->generate_test_key();
		$key2      = $this->generate_test_key();
		$encrypted = $this->encrypt_primitive( 'secret', $key1 );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/Decryption failed/' );
		$this->decrypt_primitive(
			$encrypted['ciphertext'],
			$encrypted['iv'],
			$encrypted['tag'],
			$key2
		);
	}

	public function test_decrypt_with_tampered_ciphertext_throws_exception(): void
	{
		$key       = $this->generate_test_key();
		$encrypted = $this->encrypt_primitive( 'secret data', $key );

		$ciphertext    = base64_decode( $encrypted['ciphertext'], true );
		$ciphertext[0] = chr( ord( $ciphertext[0] ) ^ 0xFF );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/Decryption failed/' );
		$this->decrypt_primitive(
			base64_encode( $ciphertext ),
			$encrypted['iv'],
			$encrypted['tag'],
			$key
		);
	}

	public function test_decrypt_with_tampered_auth_tag_throws_exception(): void
	{
		$key       = $this->generate_test_key();
		$encrypted = $this->encrypt_primitive( 'secret data', $key );

		$tag    = base64_decode( $encrypted['tag'], true );
		$tag[0] = chr( ord( $tag[0] ) ^ 0xFF );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/Decryption failed/' );
		$this->decrypt_primitive(
			$encrypted['ciphertext'],
			$encrypted['iv'],
			base64_encode( $tag ),
			$key
		);
	}

	public function test_decrypt_with_invalid_iv_length_throws_exception(): void
	{
		$key       = $this->generate_test_key();
		$encrypted = $this->encrypt_primitive( 'test', $key );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/Invalid IV length/' );
		$this->decrypt_primitive(
			$encrypted['ciphertext'],
			base64_encode( str_repeat( "\x00", 8 ) ),
			$encrypted['tag'],
			$key
		);
	}

	public function test_decrypt_with_invalid_tag_length_throws_exception(): void
	{
		$key       = $this->generate_test_key();
		$encrypted = $this->encrypt_primitive( 'test', $key );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/Invalid authentication tag length/' );
		$this->decrypt_primitive(
			$encrypted['ciphertext'],
			$encrypted['iv'],
			base64_encode( str_repeat( "\x00", 8 ) ),
			$key
		);
	}

	public function test_decrypt_with_invalid_base64_throws_exception(): void
	{
		$key = $this->generate_test_key();

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessageMatches( '/Invalid base64/' );
		$this->decrypt_primitive(
			'!!!invalid!!!',
			base64_encode( str_repeat( "\x00", 12 ) ),
			base64_encode( str_repeat( "\x00", 16 ) ),
			$key
		);
	}

	// ─── Versioned submission encryption with authenticated row metadata ───

	public function test_encrypt_decrypt_submission_roundtrip(): void
	{
		$test_dek = $this->create_test_dek();
		$data     = [
			'name'    => 'Max Mustermann',
			'email'   => 'max@example.com',
			'message' => 'Test-Nachricht mit Ümlauten',
		];

		$encrypted = $this->encrypt_test_submission( $data, $test_dek );

		$this->assertArrayHasKey( 'encrypted_data', $encrypted );
		$this->assertArrayHasKey( 'iv', $encrypted );
		$this->assertArrayHasKey( 'auth_tag', $encrypted );

		$this->assertArrayHasKey( 'crypto_mac', $encrypted );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $encrypted['crypto_mac'] );
		$decrypted = $this->decrypt_test_submission( $encrypted, $test_dek );

		$this->assertSame( $data, $decrypted );
	}

	public function test_encrypt_submission_produces_unique_iv_per_call(): void
	{
		$test_dek = $this->create_test_dek();
		$data     = [ 'field' => 'value' ];

		$result1 = $this->encrypt_test_submission( $data, $test_dek, 41 );
		$result2 = $this->encrypt_test_submission( $data, $test_dek, 42 );

		$this->assertNotSame( $result1['iv'], $result2['iv'] );
		$this->assertNotSame( $result1['encrypted_data'], $result2['encrypted_data'] );
	}

	public function test_decrypt_submission_returns_associative_array(): void
	{
		$test_dek = $this->create_test_dek();
		$data     = [ 'key1' => 'val1', 'key2' => 42, 'key3' => true ];

		$encrypted = $this->encrypt_test_submission( $data, $test_dek );
		$decrypted = $this->decrypt_test_submission( $encrypted, $test_dek );

		$this->assertIsArray( $decrypted );
		$this->assertArrayHasKey( 'key1', $decrypted );
		$this->assertSame( 'val1', $decrypted['key1'] );
	}

	public function test_encrypted_submission_data_does_not_contain_plaintext(): void
	{
		$test_dek = $this->create_test_dek();
		$data     = [
			'email' => 'secret@example.com',
			'name'  => 'Secret Name',
		];

		$encrypted     = $this->encrypt_test_submission( $data, $test_dek );
		$raw_encrypted = base64_decode( $encrypted['encrypted_data'], true );

		$this->assertStringNotContainsString( 'secret@example.com', $raw_encrypted );
		$this->assertStringNotContainsString( 'Secret Name', $raw_encrypted );
	}

	// ─── Versioned submission encryption (row-bound AAD) ─────

	public function test_versioned_decrypt_reads_legacy_v0_submission(): void
	{
		$this->trust_test_legacy_baseline();
		$form_dek = $this->create_test_dek( 7, CryptoContext::LEGACY_VERSION );
		$data     = array( 'email' => 'legacy@example.com', 'message' => 'Trusted legacy payload' );
		$legacy   = $this->create_legacy_v0_submission( $data, $form_dek );

		$this->assertSame( $data, $this->decrypt_test_submission( $legacy, $form_dek, 41, CryptoContext::LEGACY_VERSION ) );
	}

	/** @security-relevant A copied legacy tuple must not authenticate in a different/new row. */
	public function test_legacy_v0_tuple_transplant_to_new_row_requires_context_mac(): void
	{
		$this->trust_test_legacy_baseline();
		$form_dek = $this->create_test_dek( 7, CryptoContext::LEGACY_VERSION );
		$legacy   = $this->create_legacy_v0_submission( array( 'field' => 'old row' ), $form_dek, 41 );

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->decrypt_test_submission( $legacy, $form_dek, 42, CryptoContext::LEGACY_VERSION );
	}

	public function test_public_v0_decryption_fails_closed_without_trusted_baseline_mac(): void
	{
		$this->trust_test_legacy_baseline();
		$form_dek = $this->create_test_dek( 7, CryptoContext::LEGACY_VERSION );
		$legacy   = $this->create_legacy_v0_submission( array( 'field' => 'legacy' ), $form_dek );

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->service->decrypt_submission_versioned(
			$legacy['encrypted_data'],
			$legacy['iv'],
			$legacy['auth_tag'],
			$form_dek['encrypted_dek'],
			$form_dek['dek_iv'],
			$form_dek['form_id'],
			41,
			$form_dek['crypto_version'],
			CryptoContext::LEGACY_VERSION,
			$form_dek['crypto_mac'],
			'',
			null
		);
	}

	public function test_public_v0_decryption_fails_closed_when_signed_migration_guard_is_missing(): void
	{
		$form_dek = $this->create_test_dek( 7, CryptoContext::LEGACY_VERSION );
		$legacy   = $this->create_legacy_v0_submission( array( 'field' => 'legacy' ), $form_dek );

		$this->expectExceptionMessage( 'Authenticated crypto-header migration is required before reading legacy data.' );
		$this->decrypt_test_submission( $legacy, $form_dek, 41, CryptoContext::LEGACY_VERSION );
	}

	public function test_v1_decryption_fails_closed_without_row_mac(): void
	{
		$form_dek = $this->create_test_dek();
		$encrypted = $this->encrypt_test_submission( array( 'field' => 'v1' ), $form_dek );

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->service->decrypt_submission_versioned(
			$encrypted['encrypted_data'],
			$encrypted['iv'],
			$encrypted['auth_tag'],
			$form_dek['encrypted_dek'],
			$form_dek['dek_iv'],
			$form_dek['form_id'],
			41,
			$form_dek['crypto_version'],
			1,
			$form_dek['crypto_mac'],
			'',
			null
		);
	}

	public function test_versioned_submission_roundtrip_binds_form_and_submission_ids(): void
	{
		$test_dek = $this->create_test_dek( 7, CryptoContext::AAD_VERSION );
		$data    = array( 'email' => 'v1@example.com', 'message' => 'Bound payload' );
		$encrypted = $this->encrypt_test_submission( $data, $test_dek );

		$this->assertSame( 1, $encrypted['crypto_version'] );
		$this->assertSame( $data, $this->decrypt_test_submission( $encrypted, $test_dek ) );

		// The exact same authenticated ciphertext cannot be moved to another row.
		foreach ( array( array( 7, 42 ), array( 8, 41 ) ) as list( $form_id, $submission_id ) ) {
			try {
				$this->service->decrypt_submission_versioned(
					$encrypted['encrypted_data'],
					$encrypted['iv'],
					$encrypted['auth_tag'],
					$test_dek['encrypted_dek'],
					$test_dek['dek_iv'],
					$form_id,
					$submission_id,
					1,
					1,
					$test_dek['crypto_mac'],
					$encrypted['crypto_mac'],
					null
				);
				$this->fail( 'Ciphertext moved to another form/submission must fail authentication.' );
			} catch ( \RuntimeException $exception ) {
				$this->assertStringContainsString( 'authentication failed', strtolower( $exception->getMessage() ) );
			}
		}
	}

	public function test_submission_mac_binds_email_lookup_hash_metadata(): void
	{
		$test_dek = $this->create_test_dek();
		$data     = array( 'email' => 'person@example.test' );
		$lookup_hash = str_repeat( '1', 64 );
		$encrypted = $this->encrypt_test_submission( $data, $test_dek, 41, $lookup_hash );

		$this->assertSame( $data, $this->decrypt_test_submission( $encrypted, $test_dek, 41, 1, $lookup_hash ) );
		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->decrypt_test_submission( $encrypted, $test_dek, 41, 1, null );
	}

	public function test_v1_submission_ciphertext_cannot_be_relabelled_as_legacy_v0(): void
	{
		$this->trust_test_legacy_baseline();
		$test_dek = $this->create_test_dek();
		$encrypted = $this->encrypt_test_submission( array( 'field' => 'value' ), $test_dek );

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->service->decrypt_submission_versioned(
			$encrypted['encrypted_data'],
			$encrypted['iv'],
			$encrypted['auth_tag'],
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			7,
			41,
			1,
			0,
			$test_dek['crypto_mac'],
			$encrypted['crypto_mac'],
			null
		);
	}

	public function test_legacy_v0_ciphertext_cannot_be_opened_as_a_v1_record(): void
	{
		$test_dek = $this->create_test_dek( 7, CryptoContext::LEGACY_VERSION );
		$legacy   = $this->create_legacy_v0_submission( array( 'field' => 'legacy' ), $test_dek );

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->service->decrypt_submission_versioned(
			$legacy['encrypted_data'],
			$legacy['iv'],
			$legacy['auth_tag'],
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			7,
			41,
			0,
			1,
			$test_dek['crypto_mac'],
			$legacy['crypto_mac'],
			null
		);
	}

	public function test_versioned_submission_rejects_tampered_gcm_tag_after_valid_mac_without_fallback(): void
	{
		$test_dek = $this->create_test_dek();
		$encrypted = $this->encrypt_test_submission( array( 'field' => 'value' ), $test_dek );
		$tag    = base64_decode( $encrypted['auth_tag'], true );
		$tag[0] = chr( ord( $tag[0] ) ^ 0x01 );
		$encrypted['auth_tag'] = base64_encode( $tag );
		$encrypted['crypto_mac'] = ( new CryptoAuthenticator( $this->key_manager ) )->submission_mac(
			7,
			41,
			1,
			$encrypted['encrypted_data'],
			$encrypted['iv'],
			$encrypted['auth_tag'],
			null
		);

		try {
			$this->decrypt_test_submission( $encrypted, $test_dek );
			$this->fail( 'A v1 authentication failure must not fall back to legacy decryption.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Decryption failed', $exception->getMessage() );
		}
	}

	public function test_versioned_submission_rejects_tampered_mac_before_decryption(): void
	{
		$test_dek = $this->create_test_dek();
		$encrypted = $this->encrypt_test_submission( array( 'field' => 'value' ), $test_dek );
		$encrypted['crypto_mac'][0] = '0' === $encrypted['crypto_mac'][0] ? '1' : '0';

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->decrypt_test_submission( $encrypted, $test_dek );
	}

	public function test_versioned_submission_rejects_unknown_version_without_fallback(): void
	{
		$test_dek  = $this->create_test_dek();
		$encrypted = $this->encrypt_test_submission( array( 'field' => 'value' ), $test_dek );

		$this->expectExceptionMessage( 'Unsupported crypto version in authenticated header.' );
		$this->service->decrypt_submission_versioned(
			$encrypted['encrypted_data'],
			$encrypted['iv'],
			$encrypted['auth_tag'],
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			7,
			41,
			1,
			99,
			$test_dek['crypto_mac'],
			$encrypted['crypto_mac'],
			null
		);
	}

	// ─── File encryption (per-file DEK, Architecture §3.4) ─

	public function test_encrypt_decrypt_file_roundtrip(): void
	{
		$test_dek     = $this->create_test_dek();
		$file_content = 'PDF file content simulation: ' . str_repeat( 'X', 256 );
		$file = $this->service->encrypt_file_versioned(
			$file_content,
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			41,
			50,
			12,
			$test_dek['crypto_version'],
			$test_dek['crypto_mac']
		);

		$this->assertArrayHasKey( 'encrypted_content', $file );
		$this->assertArrayHasKey( 'iv', $file );
		$this->assertArrayHasKey( 'tag', $file );
		$this->assertArrayHasKey( 'encrypted_key', $file );
		$row = array(
			'submission_id' => 41,
			'file_id'       => 50,
			'field_id'      => 12,
			'file_path'     => '7/41/50.enc',
			'original_name' => 'document.pdf',
			'mime_type'     => 'application/pdf',
			'file_size'     => strlen( $file_content ),
		);
		$auth = $this->authenticate_test_file( $file, $test_dek, $row );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $auth['crypto_mac'] );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $auth['crypto_cipher_hash'] );
		$decrypted = $this->decrypt_test_file( $file, $test_dek, $row, $auth );

		$this->assertSame( $file_content, $decrypted );
	}

	public function test_file_encryption_uses_unique_per_file_dek(): void
	{
		$test_dek = $this->create_test_dek();

		$result1 = $this->service->encrypt_file_versioned( 'file1', $test_dek['encrypted_dek'], $test_dek['dek_iv'], $test_dek['form_id'], 41, 50, 12, $test_dek['crypto_version'], $test_dek['crypto_mac'] );
		$result2 = $this->service->encrypt_file_versioned( 'file1', $test_dek['encrypted_dek'], $test_dek['dek_iv'], $test_dek['form_id'], 41, 50, 12, $test_dek['crypto_version'], $test_dek['crypto_mac'] );

		$this->assertNotSame( $result1['encrypted_key'], $result2['encrypted_key'] );
	}

	public function test_encrypted_file_content_does_not_contain_plaintext(): void
	{
		$test_dek     = $this->create_test_dek();
		$file_content = 'This is a recognizable secret file content string';

		$encrypted = $this->service->encrypt_file_versioned(
			$file_content,
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			41,
			50,
			12,
			$test_dek['crypto_version'],
			$test_dek['crypto_mac']
		);

		$raw = base64_decode( $encrypted['encrypted_content'], true );
		$this->assertStringNotContainsString( 'recognizable secret', $raw );
	}

	public function test_decrypt_file_with_tampered_key_throws_exception(): void
	{
		$test_dek = $this->create_test_dek();
		$file = $this->service->encrypt_file_versioned(
			'secret file',
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			41,
			50,
			12,
			$test_dek['crypto_version'],
			$test_dek['crypto_mac']
		);

		$packed    = base64_decode( $file['encrypted_key'], true );
		$packed[0] = chr( ord( $packed[0] ) ^ 0xFF );
		$file['encrypted_key'] = base64_encode( $packed );
		$row = array(
			'submission_id' => 41, 'file_id' => 50, 'field_id' => 12,
			'file_path' => '7/41/50.enc', 'original_name' => 'secret.pdf',
			'mime_type' => 'application/pdf', 'file_size' => strlen( 'secret file' ),
		);
		// Re-MAC the modified wrapper so this reaches the AES-GCM file-key check.
		$auth = $this->authenticate_test_file( $file, $test_dek, $row );

		$this->expectExceptionMessage( 'Key decryption failed.' );
		$this->decrypt_test_file( $file, $test_dek, $row, $auth );
	}

	public function test_versioned_file_encrypts_content_and_wraps_file_dek_for_its_row_and_field(): void
	{
		$test_dek = $this->create_test_dek();
		$content = 'private file payload';
		$file = $this->service->encrypt_file_versioned(
			$content,
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			41,
			50,
			12,
			$test_dek['crypto_version'],
			$test_dek['crypto_mac']
		);

		$this->assertSame( 1, $file['crypto_version'] );
		$row = array(
			'submission_id' => 41, 'file_id' => 50, 'field_id' => 12,
			'file_path' => '7/41/50.enc', 'original_name' => 'private.pdf',
			'mime_type' => 'application/pdf', 'file_size' => strlen( $content ),
		);
		$auth = $this->authenticate_test_file( $file, $test_dek, $row );
		$this->assertSame( $content, $this->decrypt_test_file( $file, $test_dek, $row, $auth ) );

		foreach ( array( array( 'submission_id' => 42 ), array( 'field_id' => 13 ), array( 'file_id' => 51 ) ) as $overrides ) {
			try {
				$this->decrypt_test_file( $file, $test_dek, array_merge( $row, $overrides ), $auth );
				$this->fail( 'A file tuple moved to another file row or field must fail authentication.' );
			} catch ( \RuntimeException $exception ) {
				$this->assertStringContainsString( 'authentication failed', strtolower( $exception->getMessage() ) );
			}
		}

		$other_form = $test_dek;
		$other_form['form_id'] = 8;
		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->decrypt_test_file( $file, $other_form, $row, $auth );
	}

	public function test_file_mac_rejects_packed_cipher_hash_mismatch(): void
	{
		$test_dek = $this->create_test_dek();
		$file = $this->service->encrypt_file_versioned(
			'file hash binding',
			$test_dek['encrypted_dek'],
			$test_dek['dek_iv'],
			$test_dek['form_id'],
			41,
			50,
			12,
			$test_dek['crypto_version'],
			$test_dek['crypto_mac']
		);
		$row = array(
			'submission_id' => 41, 'file_id' => 50, 'field_id' => 12,
			'file_path' => '7/41/50.enc', 'original_name' => 'file.pdf',
			'mime_type' => 'application/pdf', 'file_size' => strlen( 'file hash binding' ),
		);
		$auth = $this->authenticate_test_file( $file, $test_dek, $row );
		$auth['crypto_cipher_hash'][0] = '0' === $auth['crypto_cipher_hash'][0] ? '1' : '0';

		$this->expectExceptionMessage( 'File ciphertext hash does not match its encrypted components.' );
		$this->decrypt_test_file( $file, $test_dek, $row, $auth );
	}

	// ─── Email lookup hash delegation (SEC-ENC-13/14) ───────

	public function test_calculate_email_lookup_hash_delegates_to_key_manager(): void
	{
		self::define_test_kek();
		$email         = 'test@example.com';
		$expected_hash = $this->key_manager->calculate_lookup_hash( $email );
		$actual_hash   = $this->service->calculate_email_lookup_hash( $email );

		$this->assertSame( $expected_hash, $actual_hash );
	}

	// ─── KeyManager accessor ────────────────────────────────

	public function test_get_key_manager_returns_injected_instance(): void
	{
		$this->assertSame( $this->key_manager, $this->service->get_key_manager() );
	}

	public function test_unbound_submission_encryption_is_disabled(): void
	{
		$this->expectExceptionMessage( 'Unbound submission encryption is disabled; reserve row IDs and use versioned encryption.' );
		$this->service->encrypt_submission( array( 'email' => 'person@example.test' ), 'wrapper', 'iv' );
	}

	public function test_unbound_submission_decrypt_requires_authenticated_context(): void
	{
		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->expectExceptionMessage( 'Authenticated submission MAC context is required before decryption.' );
		$this->service->decrypt_submission( 'cipher', 'iv', 'tag', 'wrapper', 'iv', null );
	}

	public function test_authenticated_submission_context_delegates_to_versioned_decrypt(): void
	{
		$test_dek = $this->create_test_dek();
		$data = array( 'email' => 'context@example.test', 'message' => 'Authenticated adapter path' );
		$encrypted = $this->encrypt_test_submission( $data, $test_dek );
		$context = array(
			'form_id' => $test_dek['form_id'],
			'submission_id' => 41,
			'form_crypto_version' => $test_dek['crypto_version'],
			'submission_crypto_version' => $encrypted['crypto_version'],
			'form_crypto_mac' => $test_dek['crypto_mac'],
			'submission_crypto_mac' => $encrypted['crypto_mac'],
			'email_lookup_hash' => null,
		);

		$this->assertSame(
			$data,
			$this->service->decrypt_submission(
				$encrypted['encrypted_data'],
				$encrypted['iv'],
				$encrypted['auth_tag'],
				$test_dek['encrypted_dek'],
				$test_dek['dek_iv'],
				$context
			)
		);
	}

	public static function malformed_submission_contexts(): array
	{
		$valid = array(
			'form_crypto_mac' => str_repeat( 'a', 64 ),
			'submission_crypto_mac' => str_repeat( 'b', 64 ),
			'form_id' => 7,
			'submission_id' => 41,
			'form_crypto_version' => 1,
			'submission_crypto_version' => 1,
			'email_lookup_hash' => null,
		);
		$missing_form_id = $valid;
		unset( $missing_form_id['form_id'] );
		$string_submission_id = $valid;
		$string_submission_id['submission_id'] = '41';
		$missing_lookup_hash = $valid;
		unset( $missing_lookup_hash['email_lookup_hash'] );
		$array_lookup_hash = $valid;
		$array_lookup_hash['email_lookup_hash'] = array();

		return array(
			'missing form ID' => array( $missing_form_id ),
			'submission ID wrong type' => array( $string_submission_id ),
			'lookup hash absent' => array( $missing_lookup_hash ),
			'lookup hash wrong type' => array( $array_lookup_hash ),
		);
	}

	#[\PHPUnit\Framework\Attributes\DataProvider( 'malformed_submission_contexts' )]
	public function test_unbound_submission_decrypt_rejects_malformed_authenticated_context( array $context ): void
	{
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Submission authenticated decrypt context is malformed.' );
		$this->service->decrypt_submission( 'cipher', 'iv', 'tag', 'wrapper', 'iv', $context );
	}

	public function test_unbound_file_encrypt_and_decrypt_are_disabled(): void
	{
		try {
			$this->service->encrypt_file( 'secret', 'form-wrapper', 'form-iv' );
			$this->fail( 'Unbound file encryption must stay disabled.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Unbound file encryption is disabled', $exception->getMessage() );
		}

		$this->expectExceptionMessage( 'Unbound file decryption is disabled; verify the row MACs and use versioned decryption.' );
		$this->service->decrypt_file( 'cipher', 'iv', 'tag', 'wrapped-key', 'form-wrapper', 'form-iv' );
	}

	public function test_versioned_writers_reject_legacy_crypto_versions(): void
	{
		$this->expectExceptionMessage( 'New submissions must use crypto version 1.' );
		$this->service->encrypt_submission_versioned( array( 'email' => 'person@example.test' ), 'wrapper', 'iv', 7, 41, 1, str_repeat( 'a', 64 ), null, CryptoContext::LEGACY_VERSION );
	}

	public function test_explicit_kek_decrypt_roundtrips_v1_submission(): void
	{
		$test_dek = $this->create_test_dek();
		$data = array( 'email' => 'rehash@example.test', 'message' => 'explicit KEK path' );
		$encrypted = $this->encrypt_test_submission( $data, $test_dek );

		$this->assertSame(
			$data,
			$this->service->decrypt_submission_with_kek(
				$encrypted['encrypted_data'],
				$encrypted['iv'],
				$encrypted['auth_tag'],
				$test_dek['encrypted_dek'],
				$test_dek['dek_iv'],
				$test_dek['form_id'],
				41,
				CryptoContext::AAD_VERSION,
				CryptoContext::AAD_VERSION,
				$test_dek['crypto_mac'],
				$encrypted['crypto_mac'],
				null,
				$this->key_manager->get_kek()
			)
		);
	}

	public function test_explicit_kek_decrypt_requires_guard_for_v0_before_mac_or_payload_read(): void
	{
		$form_dek = $this->create_test_dek( 7, CryptoContext::LEGACY_VERSION );
		$legacy = $this->create_legacy_v0_submission( array( 'field' => 'legacy' ), $form_dek );

		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->service->decrypt_submission_with_kek(
			$legacy['encrypted_data'],
			$legacy['iv'],
			$legacy['auth_tag'],
			$form_dek['encrypted_dek'],
			$form_dek['dek_iv'],
			$form_dek['form_id'],
			41,
			CryptoContext::LEGACY_VERSION,
			CryptoContext::LEGACY_VERSION,
			$form_dek['crypto_mac'],
			$legacy['crypto_mac'],
			null,
			$this->key_manager->get_kek()
		);
	}

	public function test_explicit_kek_decrypt_reads_v0_only_with_signed_completed_guard(): void
	{
		$this->trust_test_legacy_baseline();
		$form_dek = $this->create_test_dek( 7, CryptoContext::LEGACY_VERSION );
		$data = array( 'email' => 'trusted-legacy@example.test', 'message' => 'signed baseline' );
		$legacy = $this->create_legacy_v0_submission( $data, $form_dek );

		$this->assertSame(
			$data,
			$this->service->decrypt_submission_with_kek(
				$legacy['encrypted_data'],
				$legacy['iv'],
				$legacy['auth_tag'],
				$form_dek['encrypted_dek'],
				$form_dek['dek_iv'],
				$form_dek['form_id'],
				41,
				CryptoContext::LEGACY_VERSION,
				CryptoContext::LEGACY_VERSION,
				$form_dek['crypto_mac'],
				$legacy['crypto_mac'],
				null,
				$this->key_manager->get_kek()
			)
		);
	}

	public function test_explicit_kek_decrypt_rejects_tampered_row_mac(): void
	{
		$test_dek = $this->create_test_dek();
		$encrypted = $this->encrypt_test_submission( array( 'field' => 'v1' ), $test_dek );
		$encrypted['crypto_mac'][0] = '0' === $encrypted['crypto_mac'][0] ? '1' : '0';

		$this->expectExceptionMessage( 'Crypto header authentication failed.' );
		$this->service->decrypt_submission_with_kek(
			$encrypted['encrypted_data'], $encrypted['iv'], $encrypted['auth_tag'],
			$test_dek['encrypted_dek'], $test_dek['dek_iv'], 7, 41, 1, 1,
			$test_dek['crypto_mac'], $encrypted['crypto_mac'], null, $this->key_manager->get_kek()
		);
	}

	public function test_explicit_kek_decrypt_rejects_authenticated_non_object_json(): void
	{
		$test_dek = $this->create_test_dek();
		$submission_id = 41;
		$aad = CryptoContext::submission( $test_dek['form_id'], $submission_id, CryptoContext::AAD_VERSION );
		$encrypted = $this->encrypt_primitive( 'null', $test_dek['raw_dek'], $aad );
		$mac = ( new CryptoAuthenticator( $this->key_manager ) )->submission_mac_with_kek(
			$this->key_manager->get_kek(), $test_dek['form_id'], $submission_id, 1,
			$encrypted['ciphertext'], $encrypted['iv'], $encrypted['tag'], null
		);

		$this->expectExceptionMessage( 'Decrypted submission data is not a valid JSON object.' );
		$this->service->decrypt_submission_with_kek(
			$encrypted['ciphertext'], $encrypted['iv'], $encrypted['tag'],
			$test_dek['encrypted_dek'], $test_dek['dek_iv'], $test_dek['form_id'], $submission_id,
			1, 1, $test_dek['crypto_mac'], $mac, null, $this->key_manager->get_kek()
		);
	}

	public function test_versioned_file_writer_rejects_legacy_file_crypto_version(): void
	{
		$this->expectExceptionMessage( 'New files must use crypto version 1.' );
		$this->service->encrypt_file_versioned( 'payload', 'wrapper', 'iv', 7, 41, 50, 12, 1, str_repeat( 'a', 64 ), CryptoContext::LEGACY_VERSION );
	}
}
