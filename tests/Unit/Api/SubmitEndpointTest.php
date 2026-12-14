<?php
/**
 * Unit tests for SubmitEndpoint REST API.
 *
 * Covers the full submission flow per SEC-VAL-12 validation order:
 * Nonce → Consent → CAPTCHA → Honeypot → Fields → Encrypt → Save → Email.
 *
 * Also tests: encryption unavailability, inactive forms, consent_locale
 * fail-closed (DPO-FINDING-13), honeypot silent rejection, lookup_hash
 * generation, and expires_at calculation from retention_days.
 *
 * @package WpDsgvoForm\Tests\Unit\Api
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Api;

use WpDsgvoForm\Api\SubmitEndpoint;
use WpDsgvoForm\Captcha\CaptchaVerifier;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Models\ConsentVersion;
use WpDsgvoForm\Models\Field;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Notification\NotificationService;
use WpDsgvoForm\Security\IpResolver;
use WpDsgvoForm\Upload\FileHandler;
use WpDsgvoForm\Validation\FieldValidator;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for the SubmitEndpoint.
 */
class SubmitEndpointTest extends TestCase {

	private EncryptionService $encryption;
	private CaptchaVerifier $captcha;
	private FieldValidator $validator;
	private NotificationService $notification;
	private FileHandler $file_handler;
	private IpResolver $ip_resolver;
	private KeyManager $key_manager;
	private ?Form $form_for_db_reads = null;
	private ?array $consent_row_for_db_reads = null;
	private array $locked_form_overrides = [];
	private ?\Closure $row_query_observer = null;
	private ?\Closure $locked_row_provider = null;
	private ?\Closure $consent_row_provider = null;
	private SubmitEndpoint $endpoint;

	protected function setUp(): void {
		parent::setUp();

		$this->encryption   = Mockery::mock( EncryptionService::class );
		$this->captcha      = Mockery::mock( CaptchaVerifier::class );
		$this->validator    = Mockery::mock( FieldValidator::class );
		$this->notification = Mockery::mock( NotificationService::class );
		$this->file_handler = Mockery::mock( FileHandler::class );
		$this->ip_resolver   = Mockery::mock( IpResolver::class );
		$this->ip_resolver->shouldReceive( 'resolve' )->byDefault()->andReturn( '127.0.0.1' );
		$this->key_manager = Mockery::mock( KeyManager::class );
		$this->key_manager->shouldReceive( 'calculate_rate_limit_hash' )->byDefault()->andReturnUsing(
			static fn ( int $form_id, string $ip ): string => hash( 'sha256', $form_id . ':' . $ip )
		);
		$this->encryption->shouldReceive( 'get_key_manager' )->byDefault()->andReturn( $this->key_manager );

		$this->endpoint = new SubmitEndpoint(
			$this->encryption,
			$this->captcha,
			$this->validator,
			$this->notification,
			$this->file_handler,
			$this->ip_resolver
		);

		// Default mocks for WordPress functions.
		Functions\when( '__' )->returnArg( 1 );
		Functions\when( 'is_wp_error' )->alias( static fn ( $value ): bool => $value instanceof \WP_Error );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );

		// Rate-limiting WP function stubs (SEC-SOLL-03).
		Functions\when( 'sanitize_text_field' )->returnArg( 1 );
		Functions\when( 'wp_unslash' )->returnArg( 1 );
		Functions\when( 'wp_salt' )->justReturn( 'test-salt' );
		Functions\when( 'get_option' )->justReturn( '' );
		Functions\when( 'sanitize_key' )->returnArg( 1 );

		// Endpoint tests use a known valid client IP unless a case explicitly overrides it.
		unset( $_SERVER['REMOTE_ADDR'] );

		// Mock wpdb for Submission/Form models.
		$wpdb         = Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			function ( string $query, ...$args ): string {
				return vsprintf( str_replace( [ '%d', '%s' ], [ '%s', "'%s'" ], $query ), $args );
			}
		);
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturn( '1' );
		$wpdb->shouldReceive( 'query' )->byDefault()->andReturn( true );
		$wpdb->shouldReceive( 'get_row' )->byDefault()->andReturnUsing(
			function ( string $query ) {
				if ( null !== $this->row_query_observer ) {
					( $this->row_query_observer )( $query );
				}
				if ( str_contains( $query, 'SHOW TABLE STATUS' ) ) {
					return array( 'Engine' => 'InnoDB' );
				}
				if ( str_contains( $query, 'FOR UPDATE' ) && null !== $this->form_for_db_reads ) {
					$row = array_merge( $this->make_locked_form_row( $this->form_for_db_reads ), $this->locked_form_overrides );
					return null === $this->locked_row_provider ? $row : ( $this->locked_row_provider )( $row );
				}
				if ( str_contains( $query, 'dsgvo_consent_versions' ) && null !== $this->form_for_db_reads ) {
					if ( null !== $this->consent_row_provider ) {
						return ( $this->consent_row_provider )( $query );
					}
					if ( array() === $this->consent_row_for_db_reads ) {
						return null;
					}
					return $this->consent_row_for_db_reads ?? array(
						'id'                 => '1',
						'form_id'            => (string) $this->form_for_db_reads->id,
						'locale'             => 'de_DE',
						'version'            => (string) $this->form_for_db_reads->consent_version,
						'consent_text'       => 'Consent text',
						'privacy_policy_url' => null,
						'valid_from'         => '2026-04-17 00:00:00',
						'created_at'         => '2026-04-17 00:00:00',
					);
				}
				return null;
			}
		);
		$GLOBALS['wpdb'] = $wpdb;
	}

	/**
	 * Creates a mock WP_REST_Request with the given JSON params.
	 */
	private function make_request( array $params ): \WP_REST_Request {
		$request = Mockery::mock( \WP_REST_Request::class );
		$request->shouldReceive( 'get_json_params' )->andReturn( [] );
		$request->shouldReceive( 'get_body_params' )->andReturn( $params );
		$request->shouldReceive( 'get_file_params' )->andReturn( [] );
		return $request;
	}

	/**
	 * Creates a Form object configured for testing.
	 */
	private function make_form( array $overrides = [] ): Form {
		$form                  = new Form();
		$form->id              = $overrides['id'] ?? 1;
		$form->title           = $overrides['title'] ?? 'Test Form';
		$form->is_active       = $overrides['is_active'] ?? true;
		$form->legal_basis     = $overrides['legal_basis'] ?? 'consent';
		$form->consent_version = $overrides['consent_version'] ?? 3;
		$form->consent_text    = $overrides['consent_text'] ?? 'Consent text';
		$form->retention_days  = $overrides['retention_days'] ?? 90;
		$form->success_message = $overrides['success_message'] ?? 'Danke!';
		$form->captcha_enabled = $overrides['captcha_enabled'] ?? false;
		$form->encrypted_dek   = $overrides['encrypted_dek'] ?? 'enc-dek';
		$form->dek_iv          = $overrides['dek_iv'] ?? 'dek-iv';
		$form->crypto_version = $overrides['crypto_version'] ?? 0;
		$form->crypto_mac     = $overrides['crypto_mac'] ?? str_repeat( 'a', 64 );
		$this->form_for_db_reads = $form;
		return $form;
	}

	/**
	 * Creates the row returned by the locked form lookup during a submission transaction.
	 *
	 * @return array<string, int|string>
	 */
	private function make_locked_form_row( Form $form ): array {
		return array(
			'id'               => $form->id,
			'is_active'        => (int) $form->is_active,
			'deletion_pending' => (int) $form->deletion_pending,
			'captcha_enabled'  => (int) $form->captcha_enabled,
			'crypto_version'   => $form->crypto_version,
			'crypto_mac'       => $form->crypto_mac,
			'encrypted_dek'    => $form->encrypted_dek,
			'dek_iv'           => $form->dek_iv,
			'retention_days'   => $form->retention_days,
			'legal_basis'      => $form->legal_basis,
			'title'            => $form->title,
			'success_message'  => $form->success_message,
		);
	}

	/**
	 * Mocks transaction table checks and locked form/consent reads for a valid submit.
	 */
	private function mock_transactional_row_reads( Form $form, ?array $consent_row = null, array $locked_overrides = [], ?callable $observe_query = null, ?callable $locked_row_provider = null, ?callable $consent_row_provider = null ): void {
		$this->form_for_db_reads       = $form;
		$this->consent_row_for_db_reads = $consent_row;
		$this->locked_form_overrides    = $locked_overrides;
		$this->row_query_observer       = null === $observe_query ? null : \Closure::fromCallable( $observe_query );
		$this->locked_row_provider      = null === $locked_row_provider ? null : \Closure::fromCallable( $locked_row_provider );
		$this->consent_row_provider     = null === $consent_row_provider ? null : \Closure::fromCallable( $consent_row_provider );
	}

	/**
	 * Configures the HMAC-based rate-limit identifier for this endpoint test.
	 */
	private function configure_rate_limit_ip( string $ip, int $form_id = 1, ?callable $observe = null ): string {
		$rate_hash = str_repeat( 'a', 64 );
		$this->ip_resolver->shouldReceive( 'resolve' )->andReturnUsing(
			static function () use ( $ip, $observe ): string {
				if ( null !== $observe ) {
					$observe( 'resolve-ip' );
				}
				return $ip;
			}
		);
		$key_manager = Mockery::mock( KeyManager::class );
		$key_manager->shouldReceive( 'calculate_rate_limit_hash' )->with( $form_id, $ip )->andReturnUsing(
			static function () use ( $rate_hash, $observe ): string {
				if ( null !== $observe ) {
					$observe( 'derive-rate-hash' );
				}
				return $rate_hash;
			}
		);
		$this->encryption->shouldReceive( 'get_key_manager' )->andReturn( $key_manager );
		return 'dsgvo_rate_' . $rate_hash;
	}

	/**
	 * Mocks the form cache separately from the anti-abuse transient counter.
	 */
	private function mock_public_transients( Form $form, int $rate_count = 0 ): void {
		Functions\when( 'get_transient' )->alias(
			static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : $rate_count
		);
		Functions\when( 'set_transient' )->justReturn( true );
	}

	/**
	 * Sets up all mocks for a successful submission flow.
	 *
	 * @return Form The mock form.
	 */
	private function setup_successful_flow( array $form_overrides = [], array $locked_overrides = [], ?bool $captcha_enabled = null, ?callable $observe_row = null, ?callable $locked_row_provider = null, ?callable $consent_row_provider = null ): Form {
		$form = $this->make_form( $form_overrides );
		if ( null !== $captcha_enabled ) {
			$form->captcha_enabled = $captcha_enabled;
		}

		// Form cache and best-effort per-IP anti-abuse counter.
		$this->mock_public_transients( $form );

		// Nonce
		Functions\when( 'wp_verify_nonce' )->justReturn( true );

		// Consent: current_time for timestamp.
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );

		// Field::find_by_form_id
		$wpdb = $GLOBALS['wpdb'];
		$wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->mock_transactional_row_reads( $form, null, $locked_overrides, $observe_row, $locked_row_provider, $consent_row_provider );

		// FieldValidator: no errors.
		$this->validator->shouldReceive( 'validate' )->andReturn( [
			'sanitized' => [ 'name' => 'Test' ],
			'errors'    => [],
		] );

		// Encryption.
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$this->encryption->shouldReceive( 'encrypt_submission_versioned' )
			->with( array( 'name' => 'Test' ), $form->encrypted_dek, $form->dek_iv, $form->id, 42, $form->crypto_version, $form->crypto_mac, null )
			->andReturn( [
			'encrypted_data' => 'enc-data',
			'iv'             => 'enc-iv',
			'auth_tag'       => 'enc-tag',
			'crypto_version' => 1,
			'crypto_mac'     => str_repeat( 'b', 64 ),
			] );
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->andReturn( null );

		// Save: mock wpdb->insert for Submission.
		$wpdb->insert_id = 42;
		$wpdb->shouldReceive( 'insert' )->byDefault()->andReturn( 1 );
		$wpdb->shouldReceive( 'update' )->byDefault()->andReturn( 1 );
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturn( '1' );

		// Transaction: START TRANSACTION / COMMIT.
		$wpdb->shouldReceive( 'query' )->byDefault()->andReturn( true );

		// Email notification.
		$this->notification->shouldReceive( 'notify' )->byDefault();

		// is_email for lookup_hash.
		Functions\when( 'is_email' )->justReturn( false );

		return $form;
	}

	// ──────────────────────────────────────────────────
	// Step 0: Encryption unavailable
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant Encryption must be available before processing
	 */
	public function test_returns_503_when_encryption_unavailable(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( false );

		$request = $this->make_request( [ 'form_id' => 1 ] );
		$result  = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'encryption_unavailable', $result->get_error_code() );
	}

	// ──────────────────────────────────────────────────
	// Form not found / inactive
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 */
	public function test_returns_404_when_form_not_found(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		// Form::find returns null.
		Functions\when( 'get_transient' )->justReturn( false );
		$GLOBALS['wpdb']->shouldReceive( 'get_row' )->andReturn( null );

		$request = $this->make_request( [ 'form_id' => 999 ] );
		$result  = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_not_found', $result->get_error_code() );
	}

	/**
	 * @test
	 */
	public function test_returns_404_when_form_inactive(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form            = $this->make_form();
		$form->is_active = false;

		$this->mock_public_transients( $form );

		$request = $this->make_request( [ 'form_id' => 1 ] );
		$result  = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_not_found', $result->get_error_code() );
	}

	// ──────────────────────────────────────────────────
	// Step 1: Nonce (CSRF, SEC-CSRF-01/02)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-CSRF-01/02 — Invalid nonce rejects with 403
	 */
	public function test_returns_403_on_invalid_nonce(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form();
		$rate_reads = [];
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$rate_reads ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$rate_reads[] = $key;
			return 0;
		} );
		Functions\when( 'wp_verify_nonce' )->justReturn( false );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		$request = $this->make_request( [
			'form_id'  => 1,
			'_wpnonce' => 'invalid-nonce',
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'nonce_invalid', $result->get_error_code() );
		$this->assertSame( [], $rate_reads, 'Invalid nonce must not read the rate-limit counter.' );
	}

	// ──────────────────────────────────────────────────
	// Step 2: Consent (SEC-DSGVO-04, DPO-FINDING-13)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @privacy-relevant SEC-DSGVO-04 — Hard-block on missing consent
	 */
	public function test_returns_422_when_consent_not_given(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$rate_reads = [];
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$rate_reads ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$rate_reads[] = $key;
			return 0;
		} );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		$request = $this->make_request( [
			'form_id'       => 1,
			'_wpnonce'      => 'valid',
			'consent_given' => false,
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'consent_missing', $result->get_error_code() );
		$this->assertSame( [], $rate_reads, 'Rejected consent must not read the rate-limit counter.' );
	}

	/**
	 * @test
	 * @privacy-relevant DPO-FINDING-13 — consent_locale required, fail-closed
	 */
	public function test_returns_422_when_consent_locale_missing(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		$request = $this->make_request( [
			'form_id'       => 1,
			'_wpnonce'      => 'valid',
			'consent_given' => true,
			// consent_locale missing.
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'consent_locale_missing', $result->get_error_code() );
	}

	/**
	 * @test
	 * @privacy-relevant DPO-FINDING-13 — Invalid locale format rejected
	 */
	public function test_returns_422_when_consent_locale_format_invalid(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		$request = $this->make_request( [
			'form_id'        => 1,
			'_wpnonce'       => 'valid',
			'consent_given'  => true,
			'consent_locale' => 'invalid-format',
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'consent_locale_invalid', $result->get_error_code() );
	}

	/**
	 * @test
	 * @privacy-relevant SEC-DSGVO-14 — Contract basis does NOT require consent checkbox
	 */
	public function test_contract_basis_skips_consent_check(): void {
		$form = $this->setup_successful_flow( [ 'legal_basis' => 'contract' ] );

		$request = $this->make_request( [
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => [ 'name' => 'Test' ],
			// No consent_given — not required for contract basis.
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
	}

	// ──────────────────────────────────────────────────
	// Step 3: CAPTCHA (SEC-CAP-01)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-CAP-01 — CAPTCHA verification failure blocks submission
	 */
	public function test_returns_422_on_captcha_failure(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent', 'captcha_enabled' => true ] );
		$this->configure_rate_limit_ip( '198.51.100.10' );
		Functions\when( 'get_transient' )->alias( static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : 0 );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		$this->mock_transactional_row_reads( $form );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( true );
		$GLOBALS['wpdb']->shouldReceive( 'get_var' )->andReturn( '1' );
		Functions\expect( 'set_transient' )->never();

		$this->captcha->shouldReceive( 'verify' )->with( 'bad-token' )->andReturn( false );

		$request = $this->make_request( [
			'form_id'       => 1,
			'_wpnonce'      => 'valid',
			'consent_given' => true,
			'consent_locale' => 'de_DE',
			'consent_version_id' => 1,
			'captcha_token' => 'bad-token',
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'captcha_failed', $result->get_error_code() );
	}

	// ──────────────────────────────────────────────────
	// Step 4: Honeypot
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant Honeypot filled = bot → silent 201 (no honeypot reveal)
	 */
	public function test_honeypot_filled_returns_silent_success(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$this->configure_rate_limit_ip( '198.51.100.11' );
		Functions\when( 'get_transient' )->alias( static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : 0 );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		$this->mock_transactional_row_reads( $form );
		Functions\expect( 'set_transient' )->never();

		$request = $this->make_request( [
			'form_id'     => 1,
			'_wpnonce'    => 'valid',
			'consent_given' => true,
			'consent_locale' => 'de_DE',
			'consent_version_id' => 1,
			'website_url' => 'http://spam.com', // Honeypot field filled.
		] );
		$result = $this->endpoint->handle_submission( $request );

		// Must return 201 to not reveal honeypot mechanism.
		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
		$this->assertTrue( $result->get_data()['success'] );
	}

	// ──────────────────────────────────────────────────
	// Step 5: Field validation
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-VAL-01 — Field validation errors block submission
	 */
	public function test_returns_422_on_field_validation_errors(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$this->configure_rate_limit_ip( '198.51.100.13' );
		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		$this->mock_transactional_row_reads( $form );
		Functions\expect( 'set_transient' )->never();

		// Field::find_by_form_id returns empty (no file fields).
		$GLOBALS['wpdb']->shouldReceive( 'get_results' )->andReturn( [] );

		$this->validator->shouldReceive( 'validate' )->andReturn( [
			'sanitized' => [],
			'errors'    => [ 'email' => 'E-Mail ist Pflichtfeld.' ],
		] );

		$request = $this->make_request( [
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => [],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'validation_failed', $result->get_error_code() );
	}

	// ──────────────────────────────────────────────────
	// Step 6: Encryption failure
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-ENC-05 — Encryption failure returns 500
	 */
	public function test_returns_500_on_encryption_failure(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		$this->mock_transactional_row_reads( $form );
		Functions\expect( 'set_transient' )->never();

		$wpdb = $GLOBALS['wpdb'];
		$wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$wpdb->insert_id = 42;
		$wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		$wpdb->shouldReceive( 'query' )->andReturn( true );

		$this->validator->shouldReceive( 'validate' )->andReturn( [
			'sanitized' => [ 'name' => 'Test' ],
			'errors'    => [],
		] );

		$this->encryption->shouldReceive( 'encrypt_submission_versioned' )
			->andThrow( new \RuntimeException( 'Encryption failed' ) );

		Functions\when( 'is_email' )->justReturn( false );

		$request = $this->make_request( [
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );
	}

	// ──────────────────────────────────────────────────
	// Happy path: full successful submission
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-VAL-12 — Full successful flow
	 */
	public function test_successful_submission_returns_201_with_message(): void {
		$this->setup_successful_flow( [ 'legal_basis' => 'contract' ] );

		$request = $this->make_request( [
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
		$this->assertTrue( $result->get_data()['success'] );
		$this->assertSame( 'Danke!', $result->get_data()['message'] );
	}

	/**
	 * @test
	 * @privacy-relevant Art. 7 — Consent metadata stored with submission
	 */
	public function test_successful_consent_submission_stores_consent_metadata(): void {
		$this->setup_successful_flow( [
			'legal_basis'     => 'consent',
			'consent_version' => 5,
		] );

		$request = $this->make_request( [
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
	}

	/**
	 * @test
	 */
	public function test_successful_submission_uses_default_success_message(): void {
		$this->setup_successful_flow( [
			'legal_basis'     => 'contract',
			'success_message' => '',
		] );

		$request = $this->make_request( [
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
		// Default message is returned via __() which we mock to return arg 1.
		$this->assertNotEmpty( $result->get_data()['message'] );
	}

	// ──────────────────────────────────────────────────
	// SEC-FILE-11: Transaction rollback on file-record insert failure
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-FILE-11 — File-record insert failure triggers ROLLBACK
	 */
	public function test_file_record_insert_failure_triggers_rollback(): void {
		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );

		$this->configure_rate_limit_ip( '198.51.100.12' );
		Functions\when( 'get_transient' )->alias( static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : 0 );
		Functions\expect( 'set_transient' )->never();
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		Functions\when( 'is_email' )->justReturn( false );
		$this->mock_transactional_row_reads( $form );

		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$this->encryption->shouldReceive( 'encrypt_submission_versioned' )->andReturn( [
			'encrypted_data' => 'enc-data',
			'iv'             => 'enc-iv',
			'auth_tag'       => 'enc-tag',
			'crypto_version' => 1,
			'crypto_mac'     => str_repeat( 'b', 64 ),
		] );
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->andReturn( null );

		$wpdb = $GLOBALS['wpdb'];
		$wpdb->shouldReceive( 'get_results' )->andReturn( [
			[
				'id' => 2, 'form_id' => 1, 'field_type' => 'file',
				'label' => 'Dokument', 'name' => 'dokument', 'placeholder' => '',
				'is_required' => 1, 'options' => null, 'validation_rules' => null,
				'static_content' => '', 'css_class' => '',
				'file_config' => json_encode( [ 'allowed_types' => [ 'pdf' ], 'max_size' => 5242880 ] ),
				'sort_order' => 0, 'created_at' => '2026-04-17',
			],
		] );

		$this->validator->shouldReceive( 'validate' )->andReturn( [
			'sanitized' => [],
			'errors'    => [],
		] );

		$this->file_handler->shouldReceive( 'handle_upload' )->andReturn( [
			'field_id'      => 2,
			'file_path'     => '/uploads/enc/abc123.enc',
			'original_name' => 'test.pdf',
			'mime_type'     => 'application/pdf',
			'file_size'     => 1024,
			'encrypted_key' => 'enc-key-123',
			'crypto_version' => 1,
		] );
		$this->file_handler->shouldReceive( 'delete_file' )->andReturn( true );

		$wpdb->insert_id = 42;
		$transaction_log = [];
		$wpdb->shouldReceive( 'query' )->andReturnUsing(
			function ( string $sql ) use ( &$transaction_log ) {
				$transaction_log[] = $sql;
				return true;
			}
		);

		$insert_call = 0;
		$wpdb->shouldReceive( 'insert' )->andReturnUsing(
			function () use ( &$insert_call ) {
				$insert_call++;
				if ( $insert_call === 1 ) {
					return 1; // Submission insert OK.
				}
				return false; // File-record insert FAILS.
			}
		);
		$wpdb->last_error = 'Disk full';
		$wpdb->shouldReceive( 'update' )->andReturn( 1 );
		$wpdb->shouldReceive( 'get_var' )->andReturn( '1' );

		$request = Mockery::mock( \WP_REST_Request::class );
		$request->shouldReceive( 'get_json_params' )->andReturn( [] );
		$request->shouldReceive( 'get_body_params' )->andReturn( [
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'consent_given' => true,
			'consent_locale' => 'de_DE',
			'consent_version_id' => 1,
			'fields'   => [],
		] );
		$request->shouldReceive( 'get_file_params' )->andReturn( [
			'dokument' => [
				'name'     => 'test.pdf',
				'type'     => 'application/pdf',
				'tmp_name' => '/tmp/php123',
				'error'    => UPLOAD_ERR_OK,
				'size'     => 1024,
			],
		] );

		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );

		// Verify ROLLBACK was issued.
		$start_indexes = array_keys( $transaction_log, 'START TRANSACTION', true );
		$commit_indexes = array_keys( $transaction_log, 'COMMIT', true );
		$rollback_index = array_search( 'ROLLBACK', $transaction_log, true );
		$this->assertCount( 2, $start_indexes, 'Preflight and final storage use separate transactions.' );
		$this->assertCount( 1, $commit_indexes, 'Only the short preflight transaction commits after the later storage rollback.' );
		$this->assertNotFalse( $rollback_index );
		$this->assertLessThan( $rollback_index, $commit_indexes[0] );
		$this->assertLessThan( $rollback_index, $start_indexes[1] );
	}

	/**
	 * @test
	 * @security-relevant A deletion-pending row found under FOR UPDATE is rejected before ID reservation or upload.
	 */
	public function test_locked_deletion_pending_form_is_rejected_before_reserving_submission(): void {
		$form                    = $this->make_form( array( 'legal_basis' => 'contract' ) );
		$form->deletion_pending  = true;
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		$this->mock_transactional_row_reads( $form );
		$GLOBALS['wpdb']->shouldReceive( 'get_results' )->andReturn( [] );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( true );
		$this->validator->shouldReceive( 'validate' )->andReturn( array( 'sanitized' => array(), 'errors' => array() ) );
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );
		$this->file_handler->shouldNotReceive( 'handle_upload' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_not_found', $result->get_error_code() );
	}

	/**
	 * @test
	 * @security-relevant A failed upload must not consume a successful-submission rate slot.
	 */
	public function test_upload_failure_does_not_increment_rate_limit_counter(): void {
		$form = $this->make_form( array( 'legal_basis' => 'consent' ) );
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$this->configure_rate_limit_ip( '198.51.100.21' );
		Functions\when( 'get_transient' )->alias( static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : 0 );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		Functions\when( 'is_email' )->justReturn( false );
		Functions\expect( 'set_transient' )->never();

		$wpdb = $GLOBALS['wpdb'];
		$this->mock_transactional_row_reads( $form );
		$wpdb->shouldReceive( 'get_results' )->andReturn( array(
			array(
				'id' => 2, 'form_id' => 1, 'field_type' => 'file',
				'label' => 'Dokument', 'name' => 'dokument', 'placeholder' => '',
				'is_required' => 1, 'options' => null, 'validation_rules' => null,
				'static_content' => '', 'css_class' => '',
				'file_config' => json_encode( array( 'allowed_types' => array( 'pdf' ), 'max_size' => 5242880 ) ),
				'sort_order' => 0, 'created_at' => '2026-04-17',
			),
		) );
		$wpdb->insert_id = 42;
		$wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		$wpdb->shouldReceive( 'query' )->andReturn( true );
		$wpdb->shouldReceive( 'get_var' )->andReturn( '1' );
		$this->validator->shouldReceive( 'validate' )->andReturn( array( 'sanitized' => array(), 'errors' => array() ) );
		$this->encryption->shouldReceive( 'encrypt_submission_versioned' )->andReturn( array(
			'encrypted_data' => 'encrypted',
			'iv'             => 'iv',
			'auth_tag'       => 'tag',
			'crypto_version' => 1,
			'crypto_mac'     => str_repeat( 'c', 64 ),
		) );
		$this->file_handler->shouldReceive( 'handle_upload' )->andThrow( new \RuntimeException( 'Upload crypto failed' ) );

		$request = Mockery::mock( \WP_REST_Request::class );
		$request->shouldReceive( 'get_json_params' )->andReturn( array() );
		$request->shouldReceive( 'get_body_params' )->andReturn( array(
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'consent_given' => true,
			'consent_locale' => 'de_DE',
			'consent_version_id' => 1,
			'fields'   => array(),
		) );
		$request->shouldReceive( 'get_file_params' )->andReturn( array(
			'dokument' => array(
				'name' => 'test.pdf', 'type' => 'application/pdf', 'tmp_name' => '/tmp/php456',
				'error' => UPLOAD_ERR_OK, 'size' => 1024,
			),
		) );

		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'file_upload_failed', $result->get_error_code() );
	}

	/**
	 * @test
	 * @security-relevant Malformed anti-abuse counter data fails closed before CAPTCHA or storage.
	 * @dataProvider malformed_rate_counter_values
	 */
	public function test_malformed_rate_counter_returns_503_before_captcha_or_storage( $malformed_count ): void {
		$form = $this->make_form( array( 'legal_basis' => 'consent', 'captcha_enabled' => true ) );
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$this->configure_rate_limit_ip( '198.51.100.20' );
		Functions\when( 'get_transient' )->alias( static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : $malformed_count );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		$this->mock_transactional_row_reads( $form );
		Functions\expect( 'set_transient' )->never();
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( true );
		$GLOBALS['wpdb']->shouldNotReceive( 'get_var' );
		$GLOBALS['wpdb']->shouldNotReceive( 'get_results' );
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );
		$this->validator->shouldNotReceive( 'validate' );
		$this->captcha->shouldNotReceive( 'verify' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'rate_limit_unavailable', $result->get_error_code() );
		$this->assertSame( 503, $result->get_error_data()['status'] );
	}

	/**
	 * @return array<string, array{mixed}>
	 */
	public static function malformed_rate_counter_values(): array {
		return array(
			'array payload'       => array( array( 'not-a-count' ) ),
			'float count'         => array( 2.5 ),
			'negative integer'    => array( -1 ),
			'boolean count'       => array( true ),
			'nonnumeric string'   => array( 'two' ),
		);
	}

	/**
	 * @test
	 * @security-relevant A failed storage COMMIT must not record a successful rate slot.
	 */
	public function test_storage_commit_failure_rolls_back_without_incrementing_rate_counter(): void {
		$form = $this->setup_successful_flow( array( 'legal_basis' => 'consent' ) );
		$this->configure_rate_limit_ip( '198.51.100.31' );
		Functions\when( 'get_transient' )->alias(
			static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : 2
		);
		Functions\expect( 'set_transient' )->never();
		$this->notification->shouldNotReceive( 'notify' );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-12-14 12:00:00' );

		$transaction_log = array();
		$commit_count    = 0;
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturnUsing(
			static function ( string $sql ) use ( &$transaction_log, &$commit_count ): bool {
				$transaction_log[] = $sql;
				if ( 'COMMIT' === $sql ) {
					++$commit_count;
					return 1 === $commit_count; // Preflight commits; storage commit fails.
				}
				return true;
			}
		);

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );
		$this->assertSame( 500, $result->get_error_data()['status'] );
		$this->assertSame( 2, $commit_count );
		$this->assertSame( array( 'START TRANSACTION', 'COMMIT', 'START TRANSACTION', 'COMMIT', 'ROLLBACK' ), $transaction_log );
	}

	// ──────────────────────────────────────────────────
	// Task #126: ConsentVersion Integration
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @privacy-relevant Art. 7 Abs. 1 DSGVO — consent_version_id links submission to exact consent text
	 */
	public function test_consent_submission_stores_consent_version_id(): void {
		$form = $this->make_form( [
			'legal_basis' => 'consent',
		] );

		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		Functions\when( 'is_email' )->justReturn( false );

		$wpdb = $GLOBALS['wpdb'];
		$wpdb->shouldReceive( 'get_results' )->andReturn( [] );

		// ConsentVersion::find returns row with id=77; transaction reads are also exercised.
		$consent_row = [
			'id'                 => '77',
			'form_id'            => '1',
			'locale'             => 'de_DE',
			'version'            => '3',
			'consent_text'       => 'Ich stimme der Verarbeitung meiner Daten zu.',
			'privacy_policy_url' => null,
			'valid_from'         => '2026-04-01 00:00:00',
			'created_at'         => '2026-04-01 00:00:00',
		];
		$this->mock_transactional_row_reads( $form, $consent_row );

		$this->validator->shouldReceive( 'validate' )->andReturn( [
			'sanitized' => [ 'name' => 'Test' ],
			'errors'    => [],
		] );

		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$this->encryption->shouldReceive( 'encrypt_submission_versioned' )->andReturn( [
			'encrypted_data' => 'enc-data',
			'iv'             => 'enc-iv',
			'auth_tag'       => 'enc-tag',
			'crypto_version' => 1,
			'crypto_mac'     => str_repeat( 'd', 64 ),
		] );
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->andReturn( null );

		// Capture final update data to verify consent_version_id is stored.
		$captured_data = null;
		$wpdb->insert_id = 42;
		$wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		$wpdb->shouldReceive( 'update' )->andReturnUsing(
			function ( string $table, array $data ) use ( &$captured_data ) {
				if ( str_contains( $table, 'submissions' ) ) {
					$captured_data = $data;
				}
				return 1;
			}
		);
		$wpdb->shouldReceive( 'query' )->andReturn( true );

		$this->notification->shouldReceive( 'notify' )->once();

		$request = $this->make_request( [
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 77,
			'fields'             => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
		$this->assertNotNull( $captured_data, 'Final submission update data must be captured.' );
		$this->assertSame( 77, $captured_data['consent_version_id'] ?? null );
		$this->assertSame( str_repeat( 'd', 64 ), $captured_data['crypto_mac'] ?? null );
	}

	/**
	 * @test
	 * @privacy-relevant SEC-DSGVO-04 — Fail-closed when no ConsentVersion for locale
	 */
	public function test_consent_submission_fails_when_no_consent_version_for_locale(): void {
		$form = $this->make_form( [
			'legal_basis'     => 'consent',
			'consent_version' => 5,
		] );

		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		// Locked preflight row exists; an unsupported client locale is rejected before data access.
		$this->mock_transactional_row_reads( $form, array() );

		$request = $this->make_request( [
			'form_id'        => 1,
			'_wpnonce'       => 'valid',
			'consent_given'  => true,
			'consent_locale' => 'fr_FR',
			'fields'         => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$error_data = $result->get_error_data();
		$this->assertSame( 422, $error_data['status'] ?? null );
	}

	/**
	 * @test
	 * @security-relevant Tampered consent_version_id must be rejected
	 */
	public function test_consent_submission_rejects_invalid_consent_version_id(): void {
		$form = $this->make_form( [
			'legal_basis'     => 'consent',
			'consent_version' => 5,
		] );

		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		// Locked form row exists but the client-selected consent version does not.
		$this->mock_transactional_row_reads( $form, array() );

		$request = $this->make_request( [
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 999,
			'fields'             => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
	}

	/**
	 * @test
	 * @privacy-relevant Art. 17 DSGVO — Submissions must be deleted before ConsentVersions
	 */
	public function test_contract_basis_submission_skips_consent_version_lookup(): void {
		$form = $this->setup_successful_flow( [ 'legal_basis' => 'contract' ] );
		$rate_reads = [];
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$rate_reads ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$rate_reads[] = $key;
			return 0;
		} );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );
		$this->key_manager->shouldNotReceive( 'calculate_rate_limit_hash' );
		$GLOBALS['wpdb']->shouldNotReceive( 'get_var' );

		// No get_row call for ConsentVersion expected (contract basis skips consent).
		$request = $this->make_request( [
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
		$this->assertSame( [], $rate_reads );
	}

	// ──────────────────────────────────────────────────
	// Task #211: ARCH-v104-02 — Locale whitelist (single source of truth)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @privacy-relevant ARCH-v104-02 — Unsupported locale rejected via SUPPORTED_LOCALES whitelist
	 */
	public function test_returns_422_for_unsupported_consent_locale(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		$request = $this->make_request( [
			'form_id'        => 1,
			'_wpnonce'       => 'valid',
			'consent_given'  => true,
			'consent_locale' => 'pt_BR', // Valid xx_XX format but not in SUPPORTED_LOCALES.
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'consent_locale_unsupported', $result->get_error_code() );
		$error_data = $result->get_error_data();
		$this->assertSame( 422, $error_data['status'] ?? null );
	}

	/**
	 * @test
	 * @privacy-relevant ARCH-v104-02 — verify_consent uses ConsentVersion::SUPPORTED_LOCALES
	 *                   as single source of truth via apply_filters.
	 */
	public function test_consent_locale_validated_against_consent_version_supported_locales(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );

		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );

		// All six SUPPORTED_LOCALES must be accepted (format-valid + in whitelist).
		foreach ( array_keys( ConsentVersion::SUPPORTED_LOCALES ) as $locale ) {
			$request = $this->make_request( [
				'form_id'        => 1,
				'_wpnonce'       => 'valid',
				'consent_given'  => true,
				'consent_locale' => $locale,
			] );
			$result = $this->endpoint->handle_submission( $request );

			// Should NOT be consent_locale_unsupported — may fail later for other reasons
			// (e.g. missing consent_version_id) but locale itself must pass.
			if ( $result instanceof \WP_Error ) {
				$this->assertNotSame(
					'consent_locale_unsupported',
					$result->get_error_code(),
					"Locale '{$locale}' from SUPPORTED_LOCALES should be accepted."
				);
			}
		}
	}

	// ──────────────────────────────────────────────────
	// Task #210: ARCH-v104-03 — Defense-in-depth: build_submission
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @privacy-relevant ARCH-v104-03 — Contract basis stores NO consent metadata in submission.
	 */
	public function test_contract_basis_stores_no_consent_metadata_in_submission(): void {
		$form = $this->make_form( [ 'legal_basis' => 'contract' ] );

		$this->mock_public_transients( $form );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		Functions\when( 'is_email' )->justReturn( false );

		$wpdb = $GLOBALS['wpdb'];
		$wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->mock_transactional_row_reads( $form );

		$this->validator->shouldReceive( 'validate' )->andReturn( [
			'sanitized' => [ 'name' => 'Test' ],
			'errors'    => [],
		] );

		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$this->encryption->shouldReceive( 'encrypt_submission_versioned' )->andReturn( [
			'encrypted_data' => 'enc-data',
			'iv'             => 'enc-iv',
			'auth_tag'       => 'enc-tag',
			'crypto_version' => 1,
			'crypto_mac'     => str_repeat( 'e', 64 ),
		] );
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->andReturn( null );

		// Capture final update data to verify no consent metadata.
		$captured_data = null;
		$wpdb->insert_id = 42;
		$wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		$wpdb->shouldReceive( 'update' )->andReturnUsing(
			function ( string $table, array $data ) use ( &$captured_data ) {
				if ( str_contains( $table, 'submissions' ) ) {
					$captured_data = $data;
				}
				return 1;
			}
		);
		$wpdb->shouldReceive( 'query' )->andReturn( true );

		$this->notification->shouldReceive( 'notify' )->once();

		$request = $this->make_request( [
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => [ 'name' => 'Test' ],
		] );
		$result = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
		$this->assertNotNull( $captured_data, 'Final submission update data must be captured.' );
		$this->assertSame( str_repeat( 'e', 64 ), $captured_data['crypto_mac'] ?? null );

		// ARCH-v104-03: Defense-in-depth — no consent metadata for contract basis.
		// Submission::to_db_array() only includes these keys when non-null.
		$this->assertArrayNotHasKey( 'consent_text_version', $captured_data );
		$this->assertArrayNotHasKey( 'consent_version_id', $captured_data );
		$this->assertArrayNotHasKey( 'consent_timestamp', $captured_data );
		$this->assertArrayNotHasKey( 'consent_locale', $captured_data );
	}

	// ──────────────────────────────────────────────────
	// SEC-SOLL-03: Post-consent HMAC rate limiting (successful submissions only)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant SEC-SOLL-03 — Rate-limit returns 429 after exceeding max submissions.
	 */
	public function test_rate_limit_returns_429_after_exceeding_max(): void {
		$form = $this->setup_successful_flow( [ 'legal_basis' => 'consent' ] );
		$rate_key = $this->configure_rate_limit_ip( '192.168.1.100' );
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			return 5;
		} );
		Functions\expect( 'set_transient' )->never();
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );

		$request = $this->make_request( [
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => [ 'name' => 'Test' ],
		] );
		$result  = $this->endpoint->handle_submission( $request );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'rate_limited', $result->get_error_code() );
		$this->assertSame( 429, $result->get_error_data()['status'] );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-03 — Under-threshold returns the purpose-separated key and observed count.
	 */
	public function test_rate_limit_allows_under_threshold(): void {
		$rate_key = $this->configure_rate_limit_ip( '192.168.1.100' );

		Functions\when( 'get_transient' )->justReturn( 2 ); // 2 requests so far (under limit of 5).

		$method = new \ReflectionMethod( SubmitEndpoint::class, 'check_rate_limit' );
		$result = $method->invoke( $this->endpoint, 1 );

		$this->assertSame( array( 'key' => $rate_key, 'count' => 2 ), $result );
	}

	/**
	 * @test
	 * @security-relevant Contract-basis submissions do not use consent-only IP rate controls.
	 */
	public function test_contract_submission_succeeds_without_resolving_ip_or_accessing_rate_transients(): void {
		$form = $this->setup_successful_flow( [ 'legal_basis' => 'contract' ], array(), true );
		$rate_reads = [];
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$rate_reads ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$rate_reads[] = $key;
			return 0;
		} );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );
		$this->key_manager->shouldNotReceive( 'calculate_rate_limit_hash' );
		$GLOBALS['wpdb']->shouldNotReceive( 'get_var' );
		$this->captcha->shouldReceive( 'verify' )->once()->with( 'contract-captcha' )->andReturn( true );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'captcha_token' => 'contract-captcha',
			'fields'   => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$this->assertSame( 201, $result->get_status() );
		$this->assertSame( [], $rate_reads );
	}

	/**
	 * @test
	 * @security-relevant A consent-to-contract policy change under FOR UPDATE is a conflict and stores/counts nothing.
	 */
	public function test_locked_policy_change_from_consent_to_contract_returns_conflict_without_counting(): void {
		$lock_reads = 0;
		$form = $this->setup_successful_flow(
			array( 'legal_basis' => 'consent' ),
			array(),
			null,
			null,
			static function ( array $row ) use ( &$lock_reads ): array {
				++$lock_reads;
				if ( $lock_reads > 1 ) {
					$row['legal_basis'] = 'contract';
				}
				return $row;
			}
		);
		$rate_reads = [];
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$rate_reads ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$rate_reads[] = $key;
			return 0;
		} );
		Functions\expect( 'set_transient' )->never();
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_changed', $result->get_error_code() );
		$this->assertSame( 409, $result->get_error_data()['status'] );
		$this->assertSame( 2, $lock_reads );
		$this->assertCount( 1, $rate_reads, 'Consent preflight reads the counter once; re-lock must not repeat it.' );
	}

	/**
	 * @test
	 * @security-relevant Any contract/consent policy change under FOR UPDATE is a conflict before ID reservation.
	 */
	public function test_locked_policy_change_from_contract_to_consent_returns_conflict_before_id_reservation(): void {
		$lock_reads = 0;
		$form = $this->setup_successful_flow(
			array( 'legal_basis' => 'contract' ),
			array(),
			null,
			null,
			static function ( array $row ) use ( &$lock_reads ): array {
				++$lock_reads;
				if ( $lock_reads > 1 ) {
					$row['legal_basis'] = 'consent';
				}
				return $row;
			}
		);
		$rate_reads = [];
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$rate_reads ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$rate_reads[] = $key;
			return 0;
		} );
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );
		$this->key_manager->shouldNotReceive( 'calculate_rate_limit_hash' );
		$GLOBALS['wpdb']->shouldNotReceive( 'get_var' );
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );
		$this->file_handler->shouldNotReceive( 'handle_upload' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_changed', $result->get_error_code() );
		$this->assertSame( 409, $result->get_error_data()['status'] );
		$this->assertSame( 2, $lock_reads );
		$this->assertSame( array(), $rate_reads, 'Contract preflight must not read or create consent-only rate state.' );
	}

	/**
	 * @test
	 * @security-relevant The second consent read must match the consent snapshot accepted before CAPTCHA.
	 */
	public function test_consent_version_change_between_preflight_and_storage_returns_conflict_without_counting(): void {
		$consent_reads = 0;
		$consent_provider = static function () use ( &$consent_reads ): array {
			++$consent_reads;
			return array(
				'id'                 => '1',
				'form_id'            => '1',
				'locale'             => 'de_DE',
				'version'            => 1 === $consent_reads ? '3' : '4',
				'consent_text'       => 'Consent text version ' . $consent_reads,
				'privacy_policy_url' => null,
				'valid_from'         => '2026-04-17 00:00:00',
				'created_at'         => '2026-04-17 00:00:00',
			);
		};
		$form = $this->setup_successful_flow(
			array( 'legal_basis' => 'consent' ),
			array(),
			null,
			null,
			null,
			$consent_provider
		);
		Functions\expect( 'set_transient' )->never();
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_changed', $result->get_error_code() );
		$this->assertSame( 409, $result->get_error_data()['status'] );
		$this->assertSame( 2, $consent_reads );
	}

	/**
	 * @test
	 * @security-relevant A changed active/pending state between snapshots cannot reserve or count a submission.
	 */
	public function test_pending_state_change_between_preflight_and_storage_returns_conflict(): void {
		$lock_reads = 0;
		$this->setup_successful_flow(
			array( 'legal_basis' => 'contract' ),
			array(),
			null,
			null,
			static function ( array $row ) use ( &$lock_reads ): array {
				++$lock_reads;
				if ( $lock_reads > 1 ) {
					$row['deletion_pending'] = 1;
				}
				return $row;
			}
		);
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );
		$this->key_manager->shouldNotReceive( 'calculate_rate_limit_hash' );
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_changed', $result->get_error_code() );
		$this->assertSame( 409, $result->get_error_data()['status'] );
		$this->assertSame( 2, $lock_reads );
	}

	/**
	 * @test
	 * @security-relevant A crypto-version/header change between preflight and storage fails before ID reservation.
	 */
	public function test_crypto_header_change_between_preflight_and_storage_returns_conflict(): void {
		$lock_reads = 0;
		$this->setup_successful_flow(
			array( 'legal_basis' => 'contract' ),
			array(),
			null,
			null,
			static function ( array $row ) use ( &$lock_reads ): array {
				++$lock_reads;
				if ( $lock_reads > 1 ) {
					$row['crypto_version'] = 1;
					$row['crypto_mac']     = str_repeat( 'f', 64 );
				}
				return $row;
			}
		);
		Functions\expect( 'set_transient' )->never();
		$this->ip_resolver->shouldNotReceive( 'resolve' );
		$this->key_manager->shouldNotReceive( 'calculate_rate_limit_hash' );
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'  => 1,
			'_wpnonce' => 'valid',
			'fields'   => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'form_changed', $result->get_error_code() );
		$this->assertSame( 409, $result->get_error_data()['status'] );
		$this->assertSame( 2, $lock_reads );
	}

	/**
	 * @test
	 * @security-relevant SEC-SOLL-03 — HMAC derivation receives form_id for isolation.
	 *
	 * Uses reflection on check_rate_limit() to avoid Brain\Monkey stub conflicts.
	 */
	public function test_rate_limit_uses_per_form_transient_key(): void {
		$rate_key = $this->configure_rate_limit_ip( '10.0.0.1', 42 );

		$transient_key_used = null;
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( &$transient_key_used ) {
			$transient_key_used = $key;
			return 0; // Under limit.
		} );

		$method = new \ReflectionMethod( SubmitEndpoint::class, 'check_rate_limit' );
		$method->invoke( $this->endpoint, 42 );

		$this->assertSame( $rate_key, $transient_key_used );
	}

	/**
	 * @test
	 * @privacy-relevant SEC-SOLL-03 — IP is hashed (not stored raw) in transient key.
	 *
	 * Uses reflection on check_rate_limit() to inspect the generated transient key.
	 */
	public function test_rate_limit_hashes_ip_in_transient_key(): void {
		$rate_key = $this->configure_rate_limit_ip( '203.0.113.50' );

		$transient_key_used = null;
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( &$transient_key_used ) {
			$transient_key_used = $key;
			return 0;
		} );

		$method = new \ReflectionMethod( SubmitEndpoint::class, 'check_rate_limit' );
		$method->invoke( $this->endpoint, 1 );

		// Raw IP must NOT appear in the transient key — DSGVO privacy.
		$this->assertNotNull( $transient_key_used );
		$this->assertStringNotContainsString( '203.0.113.50', $transient_key_used );

		$this->assertSame( $rate_key, $transient_key_used );
		$this->assertMatchesRegularExpression( '/^dsgvo_rate_[0-9a-f]{64}$/', $transient_key_used );
	}

	/**
	 * @test
	 * @security-relevant Consent preflight releases the form-row lock before CAPTCHA; anti-abuse counter writes only after storage commit.
	 */
	public function test_consent_preflight_releases_form_lock_before_captcha_and_counts_after_commit(): void {
		$events = [];
		$transaction_open = false;
		$form = $this->setup_successful_flow(
			array( 'legal_basis' => 'consent' ),
			array(),
			true,
			static function ( string $sql ) use ( &$events ): void {
				if ( str_contains( $sql, 'FOR UPDATE' ) ) {
					$events[] = 'form-row-lock';
				} elseif ( str_contains( $sql, 'dsgvo_consent_versions' ) ) {
					$events[] = 'consent-row-read';
				}
			}
		);
		$rate_key = $this->configure_rate_limit_ip( '10.0.0.5', 1, function ( string $event ) use ( &$events ): void {
			$events[] = $event;
		} );
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$events ): int|Form {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$events[] = 'rate-read';
			return 3;
		} );
		Functions\when( 'set_transient' )->alias( function ( string $key, $value, int $expiration ) use ( &$events ): bool {
			$events[] = [ 'set_transient', $key, $value, $expiration ];
			return true;
		} );
		$wpdb = $GLOBALS['wpdb'];
		$wpdb->shouldReceive( 'query' )->andReturnUsing(
			function ( string $sql ) use ( &$events, &$transaction_open ): bool {
				$events[] = $sql;
				if ( 'START TRANSACTION' === $sql ) {
					$transaction_open = true;
				} elseif ( in_array( $sql, array( 'COMMIT', 'ROLLBACK' ), true ) ) {
					$transaction_open = false;
				}
				return true;
			}
		);
		$wpdb->shouldNotReceive( 'get_var' );
		$this->captcha->shouldReceive( 'verify' )->once()->with( 'valid-captcha' )->andReturnUsing(
			function () use ( &$events, &$transaction_open ): bool {
				$events[] = 'captcha-http';
				$events[] = $transaction_open ? 'captcha-under-row-lock' : 'captcha-without-row-lock';
				return true;
			}
		);

		$result = $this->endpoint->handle_submission( $this->make_request( [
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'captcha_token'      => 'valid-captcha',
			'fields'             => [ 'name' => 'Test' ],
		] ) );

		$this->assertInstanceOf( \WP_REST_Response::class, $result );
		$first_captcha_index = array_search( 'captcha-http', $events, true );
		$first_lock_index = array_search( 'form-row-lock', $events, true );
		$preflight_commit_index = array_search( 'COMMIT', $events, true );
		$this->assertNotFalse( $first_captcha_index );
		$this->assertNotFalse( $first_lock_index );
		$this->assertNotFalse( $preflight_commit_index );
		$rate_read_index = array_search( 'rate-read', $events, true );
		$ip_resolve_index = array_search( 'resolve-ip', $events, true );
		$hmac_index = array_search( 'derive-rate-hash', $events, true );
		$this->assertNotFalse( $rate_read_index );
		$this->assertNotFalse( $ip_resolve_index );
		$this->assertNotFalse( $hmac_index );
		$this->assertLessThan( $hmac_index, $ip_resolve_index, 'Resolve a validated IP before deriving its HMAC.' );
		$this->assertLessThan( $rate_read_index, $hmac_index, 'Read the rate counter after HMAC derivation under the same short preflight lock.' );
		$consent_read_index = array_search( 'consent-row-read', $events, true );
		$this->assertNotFalse( $consent_read_index );
		$this->assertLessThan( $ip_resolve_index, $consent_read_index, 'Check consent eligibility before resolving IP.' );
		$this->assertLessThan( $rate_read_index, $first_lock_index, 'The rate read must occur while the form row is locked.' );
		$this->assertLessThan( $preflight_commit_index, $ip_resolve_index );
		$this->assertLessThan( $preflight_commit_index, $hmac_index );
		$this->assertLessThan( $preflight_commit_index, $rate_read_index );
		$this->assertLessThan( $first_captcha_index, $first_lock_index );
		$this->assertLessThan( $first_captcha_index, $preflight_commit_index );
		$this->assertCount( 1, array_keys( $events, 'resolve-ip', true ), 'Storage handling must not resolve the IP a second time.' );
		$this->assertCount( 1, array_keys( $events, 'derive-rate-hash', true ), 'Storage handling must not derive the rate key a second time.' );
		$this->assertCount( 1, array_keys( $events, 'rate-read', true ), 'Storage handling must not reread the rate transient.' );
		$this->assertContains( 'captcha-without-row-lock', $events );
		$this->assertNotContains( 'captcha-under-row-lock', $events );
		$this->assertCount( 1, array_filter( $events, static fn ( $event ) => is_array( $event ) && 'set_transient' === $event[0] ) );
		$counter_events = array_values( array_filter( $events, static fn ( $event ) => is_array( $event ) && 'set_transient' === $event[0] ) );
		$counter_event = $counter_events[0] ?? null;
		$this->assertIsArray( $counter_event );
		$this->assertSame( $rate_key, $counter_event[1] );
		$this->assertSame( 4, $counter_event[2] );
		$this->assertSame( 300, $counter_event[3] );
		$commit_indexes = array_keys( $events, 'COMMIT', true );
		$commit_index = end( $commit_indexes );
		$counter_index = array_search( $counter_event, $events, true );
		$this->assertNotFalse( $commit_index );
		$this->assertNotFalse( $counter_index );
		$this->assertGreaterThan( $commit_index, $counter_index, 'Rate counter must be written after DB commit.' );
	}

	/**
	 * @test
	 * @security-relevant Counter persistence failure is logged but does not turn a committed submission into an error.
	 */
	public function test_rate_counter_persistence_failure_is_logged_after_successful_commit(): void {
		$form = $this->setup_successful_flow( array( 'legal_basis' => 'consent' ) );
		$this->configure_rate_limit_ip( '10.0.0.6' );
		Functions\when( 'get_transient' )->alias( static fn ( string $key ) => str_starts_with( $key, 'dsgvo_form_' ) ? $form : 0 );
		Functions\when( 'set_transient' )->justReturn( false );

		$log_path = sys_get_temp_dir() . '/wpdsgvo-rate-counter-' . uniqid( '', true ) . '.log';
		$old_log_path = ini_get( 'error_log' );
		ini_set( 'error_log', $log_path );
		try {
			$result = $this->endpoint->handle_submission( $this->make_request( array(
				'form_id'  => 1,
				'_wpnonce' => 'valid',
				'consent_given' => true,
				'consent_locale' => 'de_DE',
				'consent_version_id' => 1,
				'fields'   => array( 'name' => 'Test' ),
			) ) );

			$this->assertInstanceOf( \WP_REST_Response::class, $result );
			$this->assertSame( 201, $result->get_status() );
			$this->assertFileExists( $log_path );
			$this->assertStringContainsString(
				'failed to persist a successful submission rate-limit counter',
				(string) file_get_contents( $log_path )
			);
		} finally {
			ini_set( 'error_log', (string) $old_log_path );
			if ( file_exists( $log_path ) ) {
				unlink( $log_path );
			}
		}
	}

	/**
	 * @test
	 * @security-relevant Consent rate controls require both locked-form and consent revalidation before IP resolution.
	 */
	public function test_unknown_ip_for_valid_consent_returns_503_after_locked_form_and_consent_recheck(): void {
		$this->encryption->shouldReceive( 'is_available' )->andReturn( true );
		$form = $this->make_form( [ 'legal_basis' => 'consent' ] );
		$events = [];
		$this->ip_resolver->shouldReceive( 'resolve' )->once()->andReturnUsing( function () use ( &$events ) {
			$events[] = 'resolve-ip';
			return null;
		} );
		$rate_reads = [];
		Functions\when( 'get_transient' )->alias( function ( string $key ) use ( $form, &$rate_reads ) {
			if ( str_starts_with( $key, 'dsgvo_form_' ) ) {
				return $form;
			}
			$rate_reads[] = $key;
			return 0;
		} );
		Functions\when( 'wp_verify_nonce' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-04-17 12:00:00' );
		$consent_row = array(
			'id'                 => '1',
			'form_id'            => '1',
			'locale'             => 'de_DE',
			'version'            => '3',
			'consent_text'       => 'Consent text',
			'privacy_policy_url' => null,
			'valid_from'         => '2026-04-17 00:00:00',
			'created_at'         => '2026-04-17 00:00:00',
		);
		$this->mock_transactional_row_reads(
			$form,
			$consent_row,
			array(),
			function ( string $query ) use ( &$events ): void {
				if ( str_contains( $query, 'FOR UPDATE' ) ) {
					$events[] = 'form-for-update';
				} elseif ( str_contains( $query, 'dsgvo_consent_versions' ) ) {
					$events[] = 'consent-read';
				}
			}
		);
		$GLOBALS['wpdb']->shouldReceive( 'get_results' )->andReturn( array() );
		$this->validator->shouldReceive( 'validate' )->andReturn( array( 'sanitized' => array( 'name' => 'Test' ), 'errors' => array() ) );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturnUsing( function ( string $sql ) use ( &$events ): bool {
			$events[] = $sql;
			return true;
		} );
		Functions\expect( 'set_transient' )->never();
		$this->key_manager->shouldNotReceive( 'calculate_rate_limit_hash' );
		$GLOBALS['wpdb']->shouldNotReceive( 'insert' );
		$GLOBALS['wpdb']->shouldNotReceive( 'get_var' );
		$this->file_handler->shouldNotReceive( 'handle_upload' );

		$result = $this->endpoint->handle_submission( $this->make_request( array(
			'form_id'            => 1,
			'_wpnonce'           => 'valid',
			'consent_given'      => true,
			'consent_locale'     => 'de_DE',
			'consent_version_id' => 1,
			'fields'             => array( 'name' => 'Test' ),
		) ) );

		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'rate_limit_unavailable', $result->get_error_code() );
		$this->assertSame( 503, $result->get_error_data()['status'] );
		$this->assertSame( [], $rate_reads, 'Unknown IP fails before a rate-counter read or write.' );
		$resolve_index = array_search( 'resolve-ip', $events, true );
		$form_lock_index = array_search( 'form-for-update', $events, true );
		$this->assertNotFalse( $resolve_index );
		$this->assertNotFalse( $form_lock_index );
		$this->assertLessThan( $resolve_index, $form_lock_index );
		$consent_reads = array_keys( $events, 'consent-read', true );
		$this->assertCount( 1, $consent_reads, 'The brief preflight verifies consent while the form row is locked.' );
		$this->assertContains( 'START TRANSACTION', $events );
		$this->assertLessThan( $consent_reads[0], $form_lock_index );
		$this->assertLessThan( $resolve_index, $consent_reads[0] );
		$this->assertContains( 'ROLLBACK', $events );
		$this->assertNotContains( 'COMMIT', $events );
	}
}
