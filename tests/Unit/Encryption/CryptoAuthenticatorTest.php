<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use Brain\Monkey\Functions;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use WpDsgvoForm\Encryption\CryptoAuthenticator;
use WpDsgvoForm\Encryption\CryptoHeaderMigrationRequired;
use WpDsgvoForm\Encryption\CryptoContext;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Tests\TestCase;

#[CoversClass(CryptoAuthenticator::class)]
class CryptoAuthenticatorTest extends TestCase {

	private KeyManager $key_manager;
	private CryptoAuthenticator $authenticator;
	private string $kek;
	private string $configured_kek;

	protected function setUp(): void {
		parent::setUp();
		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) ) {
			define( 'DSGVO_FORM_ENCRYPTION_KEY', base64_encode( str_repeat( "\x01", 32 ) ) );
		}
		$this->key_manager = new KeyManager();
		$this->authenticator = new CryptoAuthenticator( $this->key_manager );
		$this->kek = str_repeat( "\x01", 32 );
		$this->configured_kek = $this->key_manager->get_kek();
		Functions\when( 'get_option' )->justReturn( null );
	}

	private function file_components(): array {
		$content = base64_encode( 'ciphertext fixture' );
		$iv = base64_encode( str_repeat( "i", 12 ) );
		$tag = base64_encode( str_repeat( "t", 16 ) );
		$hash = hash( 'sha256', base64_decode( $content, true ) . base64_decode( $iv, true ) . base64_decode( $tag, true ) );
		return array( $content, $iv, $tag, $hash, base64_encode( 'wrapped-file-key' ) );
	}

	private function completed_guard(): array {
		return $this->authenticator->create_migration_guard_with_kek(
			$this->kek,
			hash( 'sha256', 'approved fixture baseline' ),
			2,
			3,
			4,
			'2026-12-14T00:00:00Z'
		);
	}

	private function completed_current_key_guard(): array {
		return $this->authenticator->create_migration_guard(
			hash( 'sha256', 'approved current-key fixture baseline' ),
			2,
			3,
			4,
			'2026-12-14T00:00:00Z'
		);
	}

	public function test_current_form_and_submission_macs_authenticate_the_exact_tuple(): void {
		$form_mac = $this->authenticator->form_mac( 4, 1, 'wrapped-dek', 'dek-iv' );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $form_mac );
		$this->authenticator->verify_form_mac( 4, 1, 'wrapped-dek', 'dek-iv', $form_mac );

		$submission_mac = $this->authenticator->submission_mac( 4, 9, 1, 'cipher', 'iv', 'tag', null );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $submission_mac );
		$this->authenticator->verify_submission_mac( 4, 9, 1, 'cipher', 'iv', 'tag', null, $submission_mac );
		$this->assertNotSame( $submission_mac, $this->authenticator->submission_mac( 4, 9, 1, 'cipher', 'iv', 'tag', str_repeat( 'a', 64 ) ) );
	}

	public function test_explicit_kek_form_submission_and_file_macs_verify(): void {
		$form_mac = $this->authenticator->form_mac_with_kek( $this->kek, 4, 1, 'wrapped-dek', 'dek-iv' );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $form_mac );
		$this->authenticator->verify_form_mac_with_kek( $this->kek, 4, 1, 'wrapped-dek', 'dek-iv', $form_mac );
		$submission_mac = $this->authenticator->submission_mac_with_kek( $this->kek, 4, 9, 1, 'cipher', 'iv', 'tag', null );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $submission_mac );
		$this->authenticator->verify_submission_mac_with_kek( $this->kek, 4, 9, 1, 'cipher', 'iv', 'tag', null, $submission_mac );

		[ $content, $iv, $tag, $hash, $wrapped_key ] = $this->file_components();
		$file_mac = $this->authenticator->file_mac_with_kek( $this->kek, 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $content, $iv, $tag, $hash, $wrapped_key );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $file_mac );
		$this->authenticator->verify_file_mac_with_kek( $this->kek, 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $content, $iv, $tag, $hash, $wrapped_key, $file_mac );
		$row_mac = $this->authenticator->file_row_mac_with_kek( $this->kek, 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $hash, $wrapped_key );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $row_mac );
		$this->authenticator->verify_file_row_mac_with_kek( $this->kek, 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $hash, $wrapped_key, $row_mac );
	}

	public function test_file_mac_requires_complete_base64_components_and_matching_packed_hash(): void {
		[ $content, $iv, $tag, $hash, $wrapped_key ] = $this->file_components();
		$file_mac = $this->authenticator->file_mac( 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $content, $iv, $tag, $hash, $wrapped_key );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $file_mac );
		$this->authenticator->verify_file_mac( 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $content, $iv, $tag, $hash, $wrapped_key, $file_mac );

		$this->expectExceptionMessage( 'File ciphertext hash does not match its encrypted components.' );
		$this->authenticator->verify_file_mac( 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $content, $iv, $tag, str_repeat( '0', 64 ), $wrapped_key, $file_mac );
	}

	public function test_legacy_verification_requires_signed_completed_guard(): void {
		$guard = $this->completed_current_key_guard();
		Functions\when( 'get_option' )->justReturn( $guard );
		$form_mac = $this->authenticator->form_mac_with_kek( $this->configured_kek, 4, 0, 'legacy-wrap', 'legacy-iv' );
		$this->authenticator->verify_form_mac( 4, 0, 'legacy-wrap', 'legacy-iv', $form_mac );
		$submission_mac = $this->authenticator->submission_mac_with_kek( $this->configured_kek, 4, 9, 0, 'legacy-cipher', 'legacy-iv', 'legacy-tag', null );
		$this->authenticator->verify_submission_mac( 4, 9, 0, 'legacy-cipher', 'legacy-iv', 'legacy-tag', null, $submission_mac );

		$progress = $this->authenticator->create_migration_progress_guard( hash( 'sha256', 'baseline' ), 'start' );
		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->authenticator->verify_migration_guard( $progress );
	}

	public function test_legacy_file_mac_verification_requires_completed_guard(): void {
		[ $content, $iv, $tag, $hash, $wrapped_key ] = $this->file_components();
		$mac = $this->authenticator->file_mac_with_kek( $this->configured_kek, 4, 9, 13, 7, 0, '4/9/13.enc', 'legacy.pdf', 'application/pdf', 32, $content, $iv, $tag, $hash, $wrapped_key );
		Functions\when( 'get_option' )->justReturn( $this->completed_current_key_guard() );

		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $mac );
		$this->authenticator->verify_file_mac( 4, 9, 13, 7, 0, '4/9/13.enc', 'legacy.pdf', 'application/pdf', 32, $content, $iv, $tag, $hash, $wrapped_key, $mac );
	}

	public function test_completed_and_progress_guards_are_authenticated_and_resignable(): void {
		$fingerprint = hash( 'sha256', 'current-key guard fixture' );
		$guard = $this->authenticator->create_migration_guard( $fingerprint, 2, 3, 4, '2026-12-14T00:00:00Z' );
		$this->authenticator->verify_migration_guard( $guard );
		$this->authenticator->verify_migration_guard_with_kek( $this->kek, $guard );
		$this->assertSame( $guard['mac_root'], $this->authenticator->migration_guard_mac( $fingerprint, 2, 3, 4, '2026-12-14T00:00:00Z' ) );
		$this->assertSame( $guard['mac_root'], $this->authenticator->migration_guard_mac_with_kek( $this->kek, $guard['baseline_fingerprint'], 2, 3, 4, '2026-12-14T00:00:00Z' ) );

		$progress = $this->authenticator->create_migration_progress_guard( hash( 'sha256', 'baseline' ), 'started' );
		$this->authenticator->verify_migration_progress_guard( $progress );
		$this->authenticator->verify_migration_progress_guard_with_kek( $this->kek, $progress );

		$new_kek = str_repeat( "\x42", 32 );
		$resigned = $this->authenticator->resign_migration_guard( $this->kek, $new_kek, $guard );
		$this->assertSame( $guard['baseline_fingerprint'], $resigned['baseline_fingerprint'] );
		$this->authenticator->verify_migration_guard_with_kek( $new_kek, $resigned );
		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->authenticator->verify_migration_guard_with_kek( $this->kek, $resigned );
	}

	public function test_tampered_progress_guards_are_rejected_with_current_and_explicit_keys(): void {
		$progress = $this->authenticator->create_migration_progress_guard( hash( 'sha256', 'progress fixture' ), '2026-12-14T00:00:00Z' );
		$progress['mac_root'][0] = '0' === $progress['mac_root'][0] ? '1' : '0';

		try {
			$this->authenticator->verify_migration_progress_guard( $progress );
			$this->fail( 'A tampered in-progress guard must not validate under the current key.' );
		} catch ( CryptoHeaderMigrationRequired $exception ) {
			$this->assertStringContainsString( 'progress guard is missing or invalid', $exception->getMessage() );
		}

		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->authenticator->verify_migration_progress_guard_with_kek( $this->kek, $progress );
	}

	public static function malformed_guards(): array {
		return array(
			'missing required field' => array( 'missing' ),
			'wrong format version' => array( 'format_version' ),
			'wrong state' => array( 'state' ),
			'malformed baseline fingerprint' => array( 'baseline' ),
			'negative counts' => array( 'negative_count' ),
			'wrong count type' => array( 'count_type' ),
			'wrong completed timestamp type' => array( 'timestamp_type' ),
			'wrong MAC type' => array( 'mac_type' ),
			'tampered MAC' => array( 'tampered_mac' ),
		);
	}

	#[DataProvider( 'malformed_guards' )]
	public function test_malformed_or_tampered_completed_guard_is_rejected( string $defect ): void {
		$guard = $this->completed_current_key_guard();
		switch ( $defect ) {
			case 'missing':
				unset( $guard['files'] );
				break;
			case 'format_version':
				$guard['format_version'] = '1';
				break;
			case 'state':
				$guard['state'] = 'in_progress';
				break;
			case 'baseline':
				$guard['baseline_fingerprint'] = 'not-a-sha256';
				break;
			case 'negative_count':
				$guard['submissions'] = -1;
				break;
			case 'count_type':
				$guard['forms'] = '2';
				break;
			case 'timestamp_type':
				$guard['completed_at'] = 42;
				break;
			case 'mac_type':
				$guard['mac_root'] = array();
				break;
			case 'tampered_mac':
				$guard['mac_root'][0] = '0' === $guard['mac_root'][0] ? '1' : '0';
				break;
		}

		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->authenticator->verify_migration_guard( $guard );
	}

	public function test_explicit_legacy_guard_rejects_missing_and_invalid_options(): void {
		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->authenticator->require_migration_guard_with_kek( $this->kek );
	}

	public function test_explicit_legacy_guard_rejects_tampered_completed_manifest(): void {
		$guard = $this->completed_guard();
		$guard['forms']++;
		Functions\when( 'get_option' )->justReturn( $guard );
		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->authenticator->require_migration_guard_with_kek( $this->kek );
	}

	public static function invalid_versions_for_new_mac(): array {
		return array(
			'legacy form writes' => array( 'form', 0 ),
			'unknown form writes' => array( 'form', 2 ),
			'legacy submission writes' => array( 'submission', 0 ),
			'unknown submission writes' => array( 'submission', 2 ),
		);
	}

	#[DataProvider( 'invalid_versions_for_new_mac' )]
	public function test_current_key_mac_writes_reject_non_v1_versions( string $domain, int $version ): void {
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'New crypto headers must use version 1.' );
		if ( 'form' === $domain ) {
			$this->authenticator->form_mac( 1, $version, 'wrapper', 'iv' );
			return;
		}
		$this->authenticator->submission_mac( 1, 2, $version, 'cipher', 'iv', 'tag', null );
	}

	public function test_bad_mac_encodings_and_tuple_identifiers_fail_closed(): void {
		$this->expectException( \RuntimeException::class );
		$this->authenticator->verify_form_mac_with_kek( $this->kek, 1, 1, 'wrapped', 'iv', 'not-hex' );
	}

	public function test_explicit_key_mac_paths_reject_unknown_versions_and_unsupported_domains(): void {
		try {
			$this->authenticator->form_mac_with_kek( $this->kek, 1, 99, 'wrapped', 'iv' );
			$this->fail( 'Unknown persisted versions must not be authenticated as legacy.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertSame( 'Unsupported crypto version in authenticated header.', $exception->getMessage() );
		}

		$this->expectExceptionMessage( 'Unsupported crypto header table domain.' );
		$method = new \ReflectionMethod( CryptoAuthenticator::class, 'encode_header' );
		$method->invoke( $this->authenticator, 'unrecognized-domain', array( 1 ) );
	}

	public function test_file_row_mac_requires_a_well_formed_packed_cipher_hash(): void {
		$this->expectExceptionMessage( 'File crypto header is missing its packed-cipher hash.' );
		$this->authenticator->file_row_mac_with_kek( $this->kek, 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, 'not-a-sha256-hash', base64_encode( 'wrapped-file-key' ) );
	}

	public function test_current_key_legacy_form_verification_requires_completed_guard(): void {
		$legacy_mac = $this->authenticator->form_mac_with_kek( $this->kek, 4, CryptoContext::LEGACY_VERSION, 'legacy-wrap', 'legacy-iv' );
		$this->expectException( CryptoHeaderMigrationRequired::class );
		$this->authenticator->verify_form_mac( 4, CryptoContext::LEGACY_VERSION, 'legacy-wrap', 'legacy-iv', $legacy_mac );
	}

	public static function invalid_row_tuples(): array {
		return array(
			'form id zero' => array( 'form', array( 1, 0, 'wrapped', 'iv' ), 'row IDs must be positive' ),
			'submission id zero' => array( 'submission', array( 1, 0, 2, 'cipher', 'iv', 'tag', null ), 'row IDs must be positive' ),
			'file id zero' => array( 'file', array( 1, 2, 3, 0, 5, 'path', 'name', 'mime', 4 ), 'row IDs must be positive' ),
			'file size negative' => array( 'file', array( 1, 2, 3, 4, 5, 'path', 'name', 'mime', -1 ), 'non-negative integer' ),
		);
	}

	#[DataProvider( 'invalid_row_tuples' )]
	public function test_header_encoder_rejects_invalid_row_identifiers_and_file_sizes( string $domain, array $values, string $message ): void {
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( $message );
		if ( 'form' === $domain ) {
			$this->authenticator->form_mac_with_kek( $this->kek, $values[1], $values[0], $values[2], $values[3] );
			return;
		}
		if ( 'submission' === $domain ) {
			$this->authenticator->submission_mac_with_kek( $this->kek, $values[1], $values[2], $values[0], $values[3], $values[4], $values[5], $values[6] );
			return;
		}
		$this->authenticator->file_row_mac_with_kek( $this->kek, $values[1], $values[2], $values[3], $values[4], $values[0], $values[5], $values[6], $values[7], $values[8], str_repeat( 'a', 64 ), 'wrapped-key' );
	}

	public static function invalid_file_components(): array {
		return array(
			'bad ciphertext base64' => array( '%%%bad-base64%%%', base64_encode( str_repeat( 'i', 12 ) ), base64_encode( str_repeat( 't', 16 ) ), 'invalid base64 components' ),
			'bad IV base64' => array( base64_encode( 'ciphertext' ), '%%%bad-base64%%%', base64_encode( str_repeat( 't', 16 ) ), 'invalid base64 components' ),
			'bad tag base64' => array( base64_encode( 'ciphertext' ), base64_encode( str_repeat( 'i', 12 ) ), '%%%bad-base64%%%', 'invalid base64 components' ),
			'malformed digest' => array( base64_encode( 'ciphertext' ), base64_encode( str_repeat( 'i', 12 ) ), base64_encode( str_repeat( 't', 16 ) ), 'missing encrypted components or cipher hash', 'bad-hash' ),
		);
	}

	#[DataProvider( 'invalid_file_components' )]
	public function test_file_mac_rejects_malformed_encoded_components_or_digest( string $content, string $iv, string $tag, string $message, ?string $hash = null ): void {
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( $message );
		$this->authenticator->file_mac( 4, 9, 13, 7, 1, '4/9/13.enc', 'form.pdf', 'application/pdf', 32, $content, $iv, $tag, $hash ?? hash( 'sha256', 'not-the-packed-file' ), base64_encode( 'wrapped-file-key' ) );
	}
}
