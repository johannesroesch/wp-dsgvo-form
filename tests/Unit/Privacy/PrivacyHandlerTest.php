<?php
/**
 * Unit tests for PrivacyHandler class.
 *
 * @package WpDsgvoForm\Tests\Unit\Privacy
 * @privacy-relevant Art. 15 DSGVO — Auskunftsrecht (Exporter)
 * @privacy-relevant Art. 17 DSGVO — Recht auf Loeschung (Eraser)
 * @privacy-relevant Art. 18 DSGVO — Einschraenkung der Verarbeitung (Eraser guard)
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Privacy;

use WpDsgvoForm\Privacy\PrivacyHandler;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Api\SubmissionDeleter;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Brain\Monkey\Filters;
use Mockery;

/**
 * Tests for PrivacyHandler (LEGAL-F01).
 *
 * Covers:
 * - register() hooks exporter and eraser filters
 * - register_exporter() / register_eraser() add correct callbacks
 * - export_personal_data() — HMAC hash lookup, decryption, batch pagination, metadata fields
 * - export_personal_data() — versioned decryption failures abort without partial data
 * - erase_personal_data() — Art. 18 is_restricted guard, SubmissionDeleter, audit logging
 * - erase_personal_data() — batch pagination, failure handling
 */
class PrivacyHandlerTest extends TestCase {

	private EncryptionService|Mockery\MockInterface $encryption;
	private SubmissionDeleter|Mockery\MockInterface $deleter;
	private AuditLogger|Mockery\MockInterface $audit_logger;
	private PrivacyHandler $handler;
	private object $wpdb;

	protected function setUp(): void {
		parent::setUp();

		$this->encryption   = Mockery::mock( EncryptionService::class );
		$this->deleter      = Mockery::mock( SubmissionDeleter::class );
		$this->audit_logger = Mockery::mock( AuditLogger::class );

		$this->handler = new PrivacyHandler(
			$this->encryption,
			$this->deleter,
			$this->audit_logger
		);

		// Mock wpdb for static model methods.
		$this->wpdb         = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix = 'wp_';
		$this->wpdb->last_error = '';
		$GLOBALS['wpdb']    = $this->wpdb;

		// Stub i18n and WP utility functions.
		Functions\when( '__' )->returnArg();
		Functions\when( 'esc_html' )->returnArg();
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	// ──────────────────────────────────────────────
	// register() Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * register() hooks both exporter and eraser filters.
	 */
	public function test_register_hooks_exporter_and_eraser(): void {
		Filters\expectAdded( 'wp_privacy_personal_data_exporters' )
			->once()
			->with( [ $this->handler, 'register_exporter' ], \Mockery::any() );

		Filters\expectAdded( 'wp_privacy_personal_data_erasers' )
			->once()
			->with( [ $this->handler, 'register_eraser' ], \Mockery::any() );

		$this->handler->register();
	}

	/**
	 * @test
	 * register_exporter() adds correct entry to exporters array.
	 */
	public function test_register_exporter_adds_callback(): void {
		$result = $this->handler->register_exporter( [] );

		$this->assertArrayHasKey( 'wp-dsgvo-form', $result );
		$this->assertSame( 'WP DSGVO Form', $result['wp-dsgvo-form']['exporter_friendly_name'] );
		$this->assertIsCallable( $result['wp-dsgvo-form']['callback'] );
	}

	/**
	 * @test
	 * register_eraser() adds correct entry to erasers array.
	 */
	public function test_register_eraser_adds_callback(): void {
		$result = $this->handler->register_eraser( [] );

		$this->assertArrayHasKey( 'wp-dsgvo-form', $result );
		$this->assertSame( 'WP DSGVO Form', $result['wp-dsgvo-form']['eraser_friendly_name'] );
		$this->assertIsCallable( $result['wp-dsgvo-form']['callback'] );
	}

	/**
	 * @test
	 * register_exporter() preserves existing exporters.
	 */
	public function test_register_exporter_preserves_existing(): void {
		$existing = [ 'other-plugin' => [ 'exporter_friendly_name' => 'Other' ] ];
		$result   = $this->handler->register_exporter( $existing );

		$this->assertArrayHasKey( 'other-plugin', $result );
		$this->assertArrayHasKey( 'wp-dsgvo-form', $result );
	}

	/**
	 * @test
	 * register_eraser() preserves existing erasers.
	 */
	public function test_register_eraser_preserves_existing(): void {
		$existing = [ 'other-plugin' => [ 'eraser_friendly_name' => 'Other' ] ];
		$result   = $this->handler->register_eraser( $existing );

		$this->assertArrayHasKey( 'other-plugin', $result );
		$this->assertArrayHasKey( 'wp-dsgvo-form', $result );
	}

	// ──────────────────────────────────────────────
	// export_personal_data() Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Art. 15: export uses HMAC hash to find submissions.
	 */
	public function test_export_uses_hmac_hash_for_lookup(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->once()
			->with( 'test@example.com' )
			->andReturn( 'hmac_hash_abc' );

		$this->mock_export_submission_query( 'hmac_hash_abc', [] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$this->assertSame( [], $result['data'] );
		$this->assertTrue( $result['done'] );
	}

	/**
	 * @test
	 * Art. 15: export returns decrypted field values.
	 */
	public function test_export_returns_decrypted_data(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
		] );

		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->once()
			->with(
				'enc_data_1',
				'iv_data_1',
				'tag_data_1',
				'enc_dek_data',
				'iv_data',
				10,
				1,
				1,
				1,
				'form-mac-10',
				'submission-mac-1',
				null
			)
			->andReturn( [ 'name' => 'Max Mustermann', 'email' => 'test@example.com' ] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$this->assertCount( 1, $result['data'] );
		$item = $result['data'][0];

		$this->assertSame( 'wp-dsgvo-form-submissions', $item['group_id'], json_encode( $result['data'] ) );
		$this->assertSame( 'submission-1', $item['item_id'] );

		$field_names = array_column( $item['data'], 'name' );
		$this->assertContains( 'name', $field_names );
		$this->assertContains( 'email', $field_names );
	}

	/**
	 * @test
	 * Art. 15: export includes metadata fields (form title, submitted_at).
	 */
	public function test_export_includes_metadata_fields(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
		] );

		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->andReturn( [ 'name' => 'Test' ] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$field_names = array_column( $result['data'][0]['data'], 'name' );
		$this->assertContains( 'Formular', $field_names );
		$this->assertContains( 'Eingereicht am', $field_names );
	}

	/**
	 * @test
	 * Art. 15: export includes consent timestamp when present.
	 */
	public function test_export_includes_consent_timestamp(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$row = $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' );
		$row['consent_timestamp'] = '2026-04-20 09:59:00';
		$this->mock_export_submission_query( 'hash_abc', [ $row ] );

		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->andReturn( [ 'name' => 'Test' ] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$field_names = array_column( $result['data'][0]['data'], 'name' );
		$this->assertContains( 'Einwilligung erteilt am', $field_names );
	}

	/**
	 * @test
	 * Art. 15: export omits consent timestamp when null.
	 */
	public function test_export_omits_consent_timestamp_when_null(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
		] );

		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->andReturn( [ 'name' => 'Test' ] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$field_names = array_column( $result['data'][0]['data'], 'name' );
		$this->assertNotContains( 'Einwilligung erteilt am', $field_names );
	}

	/**
	 * @test
	 * Art. 15: export skips submissions where form was deleted.
	 */
	public function test_export_skips_submission_without_form(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query(
			'hash_abc',
			array( $this->make_submission_row( 1, 999, '2026-04-20 10:00:00' ) ),
			array( 1 => array( array( 'form_id' => 999, 'is_restricted' => false, 'deletion_pending' => false ) ) )
		);

		$this->mock_form_query( 999, null );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$this->assertSame( 'wp-dsgvo-form-export-status', $result['data'][0]['group_id'] );
		$this->assertSame( 'wp-dsgvo-form-export-error', $result['data'][0]['item_id'] );
		$this->assertStringNotContainsString( 'Kontaktformular', json_encode( $result['data'] ) );
		$this->assertTrue( $result['done'] );
	}

	/**
	 * @test
	 * A row decryption error aborts the complete batch without partial personal data.
	 */
	public function test_export_aborts_without_partial_data_on_decryption_failure(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
		] );

		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->once()
			->andThrow( new \RuntimeException( 'KEK rotation' ) );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$this->assertSame( 'wp-dsgvo-form-export-status', $result['data'][0]['group_id'] );
		$this->assertSame( 'wp-dsgvo-form-export-error', $result['data'][0]['item_id'] );
		$this->assertStringNotContainsString( 'submission-1', json_encode( $result['data'] ) );
	}

	/**
	 * @test
	 * Art. 15: export handles non-string field values via wp_json_encode.
	 */
	public function test_export_encodes_non_string_values(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
		] );

		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->andReturn( [
				'name'    => 'Max',
				'options' => [ 'a', 'b' ],
			] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$data_pairs = [];
		foreach ( $result['data'][0]['data'] as $item ) {
			$data_pairs[ $item['name'] ] = $item['value'];
		}
		$this->assertSame( 'Max', $data_pairs['name'] );
		$this->assertSame( '["a","b"]', $data_pairs['options'] );
	}

	/**
	 * @test
	 * Batch pagination: done=false when more submissions remain.
	 */
	public function test_export_pagination_not_done_with_more_submissions(): void {
		// Create 25 submission rows (> BATCH_SIZE=20).
		$rows = [];
		for ( $i = 1; $i <= 25; $i++ ) {
			$rows[] = $this->make_submission_row( $i, 10, '2026-04-20 10:00:00' );
		}

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', $rows );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->andReturn( [ 'name' => 'Test' ] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$this->assertCount( 20, $result['data'] );
		$this->assertFalse( $result['done'] );
	}

	/**
	 * @test
	 * Batch pagination: page 2 returns remaining submissions and done=true.
	 */
	public function test_export_pagination_page_2_completes(): void {
		$rows = [];
		for ( $i = 1; $i <= 25; $i++ ) {
			$rows[] = $this->make_submission_row( $i, 10, '2026-04-20 10:00:00' );
		}

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', $rows, array(), 2 );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->andReturn( [ 'name' => 'Test' ] );

		$result = $this->handler->export_personal_data( 'test@example.com', 2 );

		$this->assertCount( 5, $result['data'] );
		$this->assertTrue( $result['done'] );
	}

	/**
	 * @test
	 * Export with no submissions returns empty data and done=true.
	 */
	public function test_export_no_submissions_returns_empty(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query( 'hash_abc', [] );

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$this->assertSame( [], $result['data'] );
		$this->assertTrue( $result['done'] );
	}

	/**
	 * @test
	 * A failure auditing a later export row prevents every row from being decrypted or returned.
	 */
	public function test_export_returns_only_neutral_status_when_second_audit_fails(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->once()
			->andReturn( 'hash_abc' );

		$rows = [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
			$this->make_submission_row( 2, 11, '2026-04-20 11:00:00' ),
		];
		$this->mock_export_submission_query(
			'hash_abc',
			$rows,
			array(
				1 => array( array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => false ) ),
				2 => array( array( 'form_id' => 11, 'is_restricted' => false, 'deletion_pending' => false ) ),
			)
		);
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Private Form One' ) );
		$this->mock_form_query( 11, $this->make_form_row( 11, 'Private Form Two' ) );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );

		$audit_calls = 0;
		$this->audit_logger->shouldReceive( 'require_log' )
			->twice()
			->andReturnUsing(
				static function () use ( &$audit_calls ): void {
					++$audit_calls;
					if ( 2 === $audit_calls ) {
						throw new AuditException( 'audit unavailable' );
					}
				}
			);
		$this->encryption->shouldNotReceive( 'decrypt_submission_versioned' );

		$result = $this->handler->export_personal_data( 'private@example.test', 1 );

		$this->assertSame( 2, $audit_calls );
		$this->assertTrue( $result['done'] );
		$this->assertCount( 1, $result['data'] );
		$this->assertSame( 'wp-dsgvo-form-export-status', $result['data'][0]['group_id'] );
		$this->assertSame( 'wp-dsgvo-form-export-error', $result['data'][0]['item_id'] );
		$this->assertStringNotContainsString( 'Private Form', json_encode( $result['data'] ) );
		$this->assertStringNotContainsString( 'private@example.test', json_encode( $result['data'] ) );
	}

	/**
	 * @test
	 * Status is revalidated after mandatory auditing; pending deletion aborts before the first decrypt.
	 */
	public function test_export_rechecks_pending_state_after_audit_before_decryption(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->once()->andReturn( 'hash_abc' );
		$row = $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' );
		$this->mock_export_submission_query(
			'hash_abc',
			array( $row ),
			array(
				1 => array(
					array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => false ),
					array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => true ),
				),
			)
		);
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Private Form' ) );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'privacy_export', 1, 10 )->andReturnNull();
		$this->encryption->shouldNotReceive( 'decrypt_submission_versioned' );

		$result = $this->handler->export_personal_data( 'private@example.test', 1 );

		$this->assertTrue( $result['done'] );
		$this->assertSame( 'wp-dsgvo-form-export-status', $result['data'][0]['group_id'] );
		$this->assertStringNotContainsString( 'Private Form', json_encode( $result['data'] ) );
		$this->assertStringNotContainsString( 'private@example.test', json_encode( $result['data'] ) );
	}

	/**
	 * @test
	 * A restriction raised after audit is revalidated and cannot leak a partial personal-data batch.
	 */
	public function test_export_rechecks_restriction_after_audit_before_decryption(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->once()->andReturn( 'hash_abc' );
		$row = $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' );
		$this->mock_export_submission_query(
			'hash_abc',
			array( $row ),
			array(
				1 => array(
					array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => false ),
					array( 'form_id' => 10, 'is_restricted' => true, 'deletion_pending' => false ),
				),
			)
		);
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Private Form' ) );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'privacy_export', 1, 10 )->andReturnNull();
		$this->encryption->shouldNotReceive( 'decrypt_submission_versioned' );

		$result = $this->handler->export_personal_data( 'private@example.test', 1 );

		$this->assertTrue( $result['done'] );
		$this->assertSame( 'wp-dsgvo-form-export-status', $result['data'][0]['group_id'] );
		$this->assertStringNotContainsString( 'Private Form', json_encode( $result['data'] ) );
		$this->assertStringNotContainsString( 'private@example.test', json_encode( $result['data'] ) );
	}

	/**
	 * @test
	 * A MAC/decryption failure in the second row returns no data from the first row either.
	 */
	public function test_export_returns_no_partial_data_when_second_versioned_decrypt_fails(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->once()->andReturn( 'hash_abc' );
		$rows = array(
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
			$this->make_submission_row( 2, 11, '2026-04-20 11:00:00' ),
		);
		$this->mock_export_submission_query( 'hash_abc', $rows );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Private Form One' ) );
		$this->mock_form_query( 11, $this->make_form_row( 11, 'Private Form Two' ) );
		$decrypt_calls = array();
		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->twice()
			->andReturnUsing(
				static function ( ...$arguments ) use ( &$decrypt_calls ): array {
					$decrypt_calls[] = $arguments;
					if ( 1 === count( $decrypt_calls ) ) {
						return array( 'name' => 'First-row private data' );
					}
					throw new \RuntimeException( 'submission MAC verification failed' );
				}
			);

		$result = $this->handler->export_personal_data( 'private@example.test', 1 );

		$this->assertTrue( $result['done'] );
		$this->assertCount( 2, $decrypt_calls );
		$this->assertSame( array( 'enc_data_1', 'iv_data_1', 'tag_data_1', 'enc_dek_data', 'iv_data', 10, 1, 1, 1, 'form-mac-10', 'submission-mac-1', null ), $decrypt_calls[0] );
		$this->assertSame( array( 'enc_data_2', 'iv_data_2', 'tag_data_2', 'enc_dek_data', 'iv_data', 11, 2, 1, 1, 'form-mac-11', 'submission-mac-2', null ), $decrypt_calls[1] );
		$this->assertSame( 'wp-dsgvo-form-export-status', $result['data'][0]['group_id'] );
		$this->assertStringNotContainsString( 'First-row private data', json_encode( $result['data'] ) );
		$this->assertStringNotContainsString( 'Private Form', json_encode( $result['data'] ) );
		$this->assertStringNotContainsString( 'private@example.test', json_encode( $result['data'] ) );
	}

	// ──────────────────────────────────────────────
	// erase_personal_data() Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Art. 17: erase uses HMAC hash for lookup.
	 */
	public function test_erase_uses_hmac_hash_for_lookup(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->once()
			->with( 'test@example.com' )
			->andReturn( 'hmac_hash_abc' );

		$this->mock_submission_query( 'hmac_hash_abc', [], true );

		$result = $this->handler->erase_personal_data( 'test@example.com', 1 );

		$this->assertSame( 0, $result['items_removed'] );
		$this->assertFalse( $result['items_retained'] );
		$this->assertTrue( $result['done'] );
	}

	/**
	 * @test
	 * Art. 17: successful deletion increments items_removed and logs audit.
	 */
	public function test_erase_deletes_and_logs_audit(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_submission_query( 'hash_abc', [
			$this->make_submission_row( 42, 10, '2026-04-20 10:00:00' ),
		], true );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$this->deleter->shouldReceive( 'delete' )
			->once()
			->with( 42 )
			->andReturn( true );

		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 1, 'privacy_erase', 42, 10 )
			->andReturnNull();

		$result = $this->handler->erase_personal_data( 'test@example.com', 1 );

		$this->assertSame( 1, $result['items_removed'] );
		$this->assertFalse( $result['items_retained'] );
		// Batch was non-empty and items were removed → done=false.
		// WP calls again; next fetch (offset=0) returns empty → done=true.
		$this->assertFalse( $result['done'] );
	}

	/**
	 * @test
	 * Art. 18: restricted submissions are NOT deleted (is_restricted guard).
	 */
	public function test_erase_skips_restricted_submissions(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$row = $this->make_submission_row( 42, 10, '2026-04-20 10:00:00' );
		$row['is_restricted'] = '1';
		$this->mock_submission_query( 'hash_abc', [ $row ], true );

		// SubmissionDeleter should NOT be called.
		$this->deleter->shouldNotReceive( 'delete' );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 1, 'privacy_erase', 42, 10 )->andReturnNull();

		$result = $this->handler->erase_personal_data( 'test@example.com', 1 );

		$this->assertSame( 0, $result['items_removed'] );
		$this->assertTrue( $result['items_retained'] );
		$this->assertCount( 1, $result['messages'] );
		$this->assertStringContainsString( '#42', $result['messages'][0] );
		$this->assertStringContainsString( 'Art. 18', $result['messages'][0] );
	}

	/**
	 * @test
	 * Art. 18: mix of restricted and normal submissions.
	 */
	public function test_erase_handles_mixed_restricted_and_normal(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$row_normal     = $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' );
		$row_restricted = $this->make_submission_row( 2, 10, '2026-04-20 10:00:00' );
		$row_restricted['is_restricted'] = '1';
		$row_normal2    = $this->make_submission_row( 3, 10, '2026-04-20 10:00:00' );

		$this->mock_submission_query( 'hash_abc', [ $row_normal, $row_restricted, $row_normal2 ], true );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$this->deleter->shouldReceive( 'delete' )->with( 1 )->once()->andReturn( true );
		$this->deleter->shouldReceive( 'delete' )->with( 3 )->once()->andReturn( true );

		$this->audit_logger->shouldReceive( 'require_log' )->times( 3 )->andReturnNull();

		$result = $this->handler->erase_personal_data( 'test@example.com', 1 );

		$this->assertSame( 2, $result['items_removed'] );
		$this->assertTrue( $result['items_retained'] );
		$this->assertCount( 1, $result['messages'] );
		$this->assertStringContainsString( '#2', $result['messages'][0] );
		$this->assertStringContainsString( 'Art. 18', $result['messages'][0] );
	}

	/**
	 * @test
	 * Failed deletion sets items_retained and adds error message.
	 */
	public function test_erase_handles_deletion_failure(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_submission_query( 'hash_abc', [
			$this->make_submission_row( 42, 10, '2026-04-20 10:00:00' ),
		], true );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$this->deleter->shouldReceive( 'delete' )
			->once()
			->with( 42 )
			->andReturn( false );

		// DPO-SOLL-F01: Audit log is written BEFORE deletion — even if delete fails.
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->andReturnNull();

		$result = $this->handler->erase_personal_data( 'test@example.com', 1 );

		$this->assertSame( 0, $result['items_removed'] );
		$this->assertTrue( $result['items_retained'] );
		$this->assertCount( 1, $result['messages'] );
		$this->assertStringContainsString( 'Eine Einsendung konnte nicht gelöscht werden.', $result['messages'][0] );
		$this->assertStringNotContainsString( '#42', $result['messages'][0] );
	}

	/**
	 * @test
	 * Eraser pagination: done=false when batch is non-empty (more remain after deletion).
	 */
	public function test_erase_pagination_not_done(): void {
		$rows = [];
		for ( $i = 1; $i <= 20; $i++ ) {
			$rows[] = $this->make_submission_row( $i, 10, '2026-04-20 10:00:00' );
		}

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_submission_query( 'hash_abc', $rows, true );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$this->deleter->shouldReceive( 'delete' )->andReturn( true );
		$this->audit_logger->shouldReceive( 'require_log' )->times( 20 )->andReturnNull();

		$result = $this->handler->erase_personal_data( 'test@example.com', 1 );

		$this->assertSame( 20, $result['items_removed'] );
		// Batch had items so done=false (WP will call again; next call will get empty batch).
		$this->assertFalse( $result['done'] );
	}

	/**
	 * @test
	 * Erase with no submissions returns zero removed and done=true.
	 */
	public function test_erase_no_submissions(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_submission_query( 'hash_abc', [], true );

		$result = $this->handler->erase_personal_data( 'test@example.com', 1 );

		$this->assertSame( 0, $result['items_removed'] );
		$this->assertFalse( $result['items_retained'] );
		$this->assertSame( [], $result['messages'] );
		$this->assertTrue( $result['done'] );
	}

	/**
	 * @test
	 * Art. 5 Abs. 2: Audit log entries are NOT deleted by eraser (accountability).
	 */
	public function test_erase_does_not_delete_audit_logs(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_submission_query( 'hash_abc', [
			$this->make_submission_row( 42, 10, '2026-04-20 10:00:00' ),
		], true );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$this->deleter->shouldReceive( 'delete' )->andReturn( true );

		// Audit logger should log the deletion, never delete existing entries.
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 1, 'privacy_erase', 42, 10 )
			->andReturnNull();

		// These destructive audit methods should NEVER be called by the eraser.
		$this->audit_logger->shouldNotReceive( 'cleanup_old_entries' );
		$this->audit_logger->shouldNotReceive( 'cleanup_ip_addresses' );

		$this->handler->erase_personal_data( 'test@example.com', 1 );
	}

	/**
	 * @test
	 * Art. 15: File attachment metadata is included in export.
	 */
	public function test_export_includes_file_attachment_metadata(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		$this->mock_export_submission_query_with_files(
			'hash_abc',
			[ $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ) ],
			[
				1 => [
					(object) [
						'original_name' => 'contract.pdf',
						'mime_type'     => 'application/pdf',
						'file_size'     => '204800',
					],
				],
			]
		);

		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )
			->andReturn( [ 'name' => 'Test' ] );

		Functions\when( 'size_format' )->alias(
			function ( int $bytes ): string {
				return round( $bytes / 1024 ) . ' KB';
			}
		);

		$result = $this->handler->export_personal_data( 'test@example.com', 1 );

		$field_names = array_column( $result['data'][0]['data'], 'name' );
		$this->assertContains( 'Dateianhang #1', $field_names );

		$field_values = array_column( $result['data'][0]['data'], 'value', 'name' );
		$this->assertStringContainsString( 'contract.pdf', $field_values['Dateianhang #1'] );
		$this->assertStringContainsString( 'application/pdf', $field_values['Dateianhang #1'] );
	}

	/**
	 * @test
	 * Eraser always uses offset=0 (pagination drift bug fix).
	 */
	public function test_erase_always_uses_offset_zero(): void {
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hash_abc' );

		// Mock paginated query — verify offset=0 is passed regardless of page number.
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'COUNT(*)' ) && str_contains( $sql, 'email_lookup_hash' ) ),
				'hash_abc'
			)
			->andReturn( 'COUNT_QUERY' );

		$this->wpdb->shouldReceive( 'get_var' )
			->with( 'COUNT_QUERY' )
			->andReturn( '0' );

		$captured_offset = null;
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'LIMIT' ) && str_contains( $sql, 'email_lookup_hash' ) ),
				'hash_abc',
				\Mockery::type( 'int' ),
				\Mockery::type( 'int' )
			)
			->andReturnUsing(
				function ( string $sql, string $hash, int $limit, int $offset ) use ( &$captured_offset ): string {
					$captured_offset = $offset;
					return 'PAGINATED_QUERY';
				}
			);

		$this->wpdb->shouldReceive( 'get_results' )
			->with( 'PAGINATED_QUERY', 'ARRAY_A' )
			->andReturn( null );

		// Call with page=5 — offset should still be 0.
		$result = $this->handler->erase_personal_data( 'test@example.com', 5 );

		$this->assertSame( 0, $captured_offset, 'Eraser must always use offset=0 (pagination drift fix).' );
		$this->assertTrue( $result['done'] );
	}

	// ──────────────────────────────────────────────
	// Helpers
	// ──────────────────────────────────────────────

	/**
	 * Mocks the shared submission lookup plus access-state and required audit calls for exports.
	 * Kept separate from erasure fixtures because export preflights and audits the whole batch.
	 *
	 * @param string  $expected_hash Lookup hash.
	 * @param array[] $rows          Submission rows.
	 */
	private function mock_export_submission_query( string $expected_hash, array $rows, array $access_state_sequences = array(), int $page = 1 ): void {
		$rows = $this->with_versioned_crypto_metadata( $rows );
		$this->mock_submission_query( $expected_hash, $rows );
		$batch_rows = array_slice( $rows, max( 0, ( $page - 1 ) * 20 ), 20 );
		$this->mock_export_access_states( $batch_rows, $access_state_sequences );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();
	}

	/**
	 * Mocks the shared submission lookup plus access-state and required audit calls for exports with files.
	 *
	 * @param string  $expected_hash Lookup hash.
	 * @param array[] $rows          Submission rows.
	 * @param array   $files_by_id   File metadata indexed by submission ID.
	 */
	private function mock_export_submission_query_with_files( string $expected_hash, array $rows, array $files_by_id ): void {
		$rows = $this->with_versioned_crypto_metadata( $rows );
		$this->mock_submission_query_with_files( $expected_hash, $rows, $files_by_id );
		$this->mock_export_access_states( $rows );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();
	}

	/**
	 * Gives export-only fixtures explicit versioned crypto metadata; no legacy decrypt fallback is modeled.
	 *
	 * @param array[] $rows Submission rows.
	 * @return array[] Versioned submission rows.
	 */
	private function with_versioned_crypto_metadata( array $rows ): array {
		foreach ( $rows as &$row ) {
			$row['crypto_version'] = '1';
			$row['crypto_mac']     = 'submission-mac-' . $row['id'];
		}
		unset( $row );
		return $rows;
	}

	/**
	 * Sets access-control status rows without exposing encrypted payloads.
	 *
	 * @param array[] $rows Submission rows.
	 */
	private function mock_export_access_states( array $rows, array $access_state_sequences = array() ): void {
		$this->wpdb->last_error = '';
		foreach ( $rows as $row ) {
			$id          = (int) $row['id'];
			$access_sql  = 'ACCESS_STATE_' . $id;
			$default_state = array(
				'form_id'          => $row['form_id'],
				'is_restricted'    => $row['is_restricted'] ?? '0',
				'deletion_pending' => $row['deletion_pending'] ?? '0',
			);
			$sequence = $access_state_sequences[ $id ] ?? array( $default_state, $default_state );
			$sequence = array_map(
				static fn ( array $state ): array => array(
					'form_id'                     => $state['form_id'],
					'is_restricted'               => $state['is_restricted'] ?? false,
					'submission_deletion_pending' => $state['submission_deletion_pending'] ?? $state['deletion_pending'] ?? false,
					'form_deletion_pending'       => $state['form_deletion_pending'] ?? false,
				),
				$sequence
			);
			$this->wpdb->shouldReceive( 'prepare' )
				->with(
					\Mockery::on( static fn ( $sql ): bool => str_contains( $sql, 'submission_deletion_pending' ) ),
					$id
				)
				->andReturn( $access_sql );
			$this->wpdb->shouldReceive( 'get_row' )
				->with( $access_sql, 'ARRAY_A' )
				->times( count( $sequence ) )
				->andReturn( ...$sequence );
		}
	}

	/**
	 * Creates a submission row array (as returned by $wpdb->get_results).
	 */
	private function make_submission_row( int $id, int $form_id, string $submitted_at ): array {
		return [
			'id'                   => (string) $id,
			'form_id'              => (string) $form_id,
			'encrypted_data'       => 'enc_data_' . $id,
			'iv'                   => 'iv_data_' . $id,
			'auth_tag'             => 'tag_data_' . $id,
			'submitted_at'         => $submitted_at,
			'is_read'              => '0',
			'expires_at'           => null,
			'consent_text_version' => null,
			'consent_timestamp'    => null,
			'email_lookup_hash'    => null,
			'consent_locale'       => null,
			'consent_version_id'   => null,
			'is_restricted'        => '0',
		];
	}

	/**
	 * Creates a form row array (as returned by $wpdb->get_row).
	 */
	private function make_form_row( int $id, string $title ): array {
		return [
			'id'              => (string) $id,
			'title'           => $title,
			'slug'            => strtolower( str_replace( ' ', '-', $title ) ),
			'description'     => 'Description',
			'success_message' => 'Danke',
			'email_subject'   => 'Neue Anfrage',
			'email_template'  => '{{name}}',
			'is_active'       => '1',
			'captcha_enabled' => '1',
			'retention_days'  => '90',
			'encrypted_dek'   => 'enc_dek_data',
			'dek_iv'          => 'iv_data',
			'deletion_pending' => '0',
			'crypto_version'  => '0',
			'crypto_mac'      => null,
			'legal_basis'     => 'consent',
			'purpose'         => 'Kontaktanfrage',
			'consent_text'    => 'Ich stimme zu',
			'consent_version' => '1',
			'created_at'      => '2026-01-01 00:00:00',
			'updated_at'      => '2026-01-01 00:00:00',
		];
	}

	/**
	 * Mocks $wpdb for Submission::find_by_email_lookup_hash_paginated() and
	 * Submission::count_by_email_lookup_hash().
	 *
	 * @param string  $expected_hash The expected HMAC hash.
	 * @param array[] $rows          All submission row arrays (pagination is simulated in-memory).
	 */
	private function mock_submission_query( string $expected_hash, array $rows, bool $include_access_states = false ): void {
		// count_by_email_lookup_hash: prepare(SQL, hash) → get_var.
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'COUNT(*)' ) && str_contains( $sql, 'email_lookup_hash' ) ),
				$expected_hash
			)
			->andReturn( "SELECT COUNT(*) FROM wp_dsgvo_submissions WHERE email_lookup_hash = '{$expected_hash}'" );

		$this->wpdb->shouldReceive( 'get_var' )
			->with( \Mockery::on( fn( $sql ) => str_contains( $sql, 'COUNT(*)' ) && str_contains( $sql, 'email_lookup_hash' ) ) )
			->andReturn( (string) count( $rows ) );

		// find_by_email_lookup_hash_paginated: prepare(SQL, hash, limit, offset) → get_results.
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'LIMIT' ) && str_contains( $sql, 'email_lookup_hash' ) ),
				$expected_hash,
				\Mockery::type( 'int' ),
				\Mockery::type( 'int' )
			)
			->andReturnUsing(
				function ( string $sql, string $hash, int $limit, int $offset ) use ( $expected_hash ): string {
					return "SELECT * FROM wp_dsgvo_submissions WHERE email_lookup_hash = '{$expected_hash}' LIMIT {$limit} OFFSET {$offset}";
				}
			);

		$this->wpdb->shouldReceive( 'get_results' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'email_lookup_hash' ) ),
				'ARRAY_A'
			)
			->andReturnUsing(
				function ( string $sql ) use ( $rows ) {
					// Parse LIMIT and OFFSET from the prepared query.
					preg_match( '/LIMIT\s+(\d+)\s+OFFSET\s+(\d+)/', $sql, $m );
					$limit  = isset( $m[1] ) ? (int) $m[1] : 20;
					$offset = isset( $m[2] ) ? (int) $m[2] : 0;
					$slice  = array_slice( $rows, $offset, $limit );
					return $slice ?: null;
				}
			);

		if ( $include_access_states ) {
			foreach ( $rows as $row ) {
				$id         = (int) $row['id'];
				$access_sql = 'ERASURE_ACCESS_STATE_' . $id;
				$this->wpdb->shouldReceive( 'prepare' )
					->with(
						\Mockery::on( static fn ( $sql ): bool => str_contains( $sql, 'submission_deletion_pending' ) ),
						$id
					)
					->andReturn( $access_sql );
				$this->wpdb->shouldReceive( 'get_row' )
					->with( $access_sql, 'ARRAY_A' )
					->andReturn(
						array(
							'form_id'                     => $row['form_id'],
							'is_restricted'               => $row['is_restricted'] ?? '0',
							'submission_deletion_pending' => $row['deletion_pending'] ?? '0',
							'form_deletion_pending'       => $row['form_deletion_pending'] ?? '0',
						)
					);
			}
		}

		// get_file_metadata: prepare(SQL, submission_id) → get_results.
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_submission_files' ) ),
				\Mockery::type( 'int' )
			)
			->andReturnUsing(
				function ( string $sql, int $id ): string {
					return "SELECT original_name, mime_type, file_size FROM wp_dsgvo_submission_files WHERE submission_id = {$id}";
				}
			);

		$this->wpdb->shouldReceive( 'get_results' )
			->with( \Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_submission_files' ) ) )
			->andReturn( [] );
	}

	/**
	 * Mocks $wpdb for submission queries with custom file metadata per submission.
	 *
	 * @param string    $expected_hash The expected HMAC hash.
	 * @param array[]   $rows          Submission row arrays.
	 * @param array[]   $files_by_id   Map of submission_id → file metadata objects.
	 */
	private function mock_submission_query_with_files( string $expected_hash, array $rows, array $files_by_id = [] ): void {
		// count_by_email_lookup_hash.
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'COUNT(*)' ) && str_contains( $sql, 'email_lookup_hash' ) ),
				$expected_hash
			)
			->andReturn( "SELECT COUNT(*) FROM wp_dsgvo_submissions WHERE email_lookup_hash = '{$expected_hash}'" );

		$this->wpdb->shouldReceive( 'get_var' )
			->with( \Mockery::on( fn( $sql ) => str_contains( $sql, 'COUNT(*)' ) && str_contains( $sql, 'email_lookup_hash' ) ) )
			->andReturn( (string) count( $rows ) );

		// find_by_email_lookup_hash_paginated.
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'LIMIT' ) && str_contains( $sql, 'email_lookup_hash' ) ),
				$expected_hash,
				\Mockery::type( 'int' ),
				\Mockery::type( 'int' )
			)
			->andReturnUsing(
				function ( string $sql, string $hash, int $limit, int $offset ) use ( $expected_hash ): string {
					return "SELECT * FROM wp_dsgvo_submissions WHERE email_lookup_hash = '{$expected_hash}' LIMIT {$limit} OFFSET {$offset}";
				}
			);

		$this->wpdb->shouldReceive( 'get_results' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'email_lookup_hash' ) ),
				'ARRAY_A'
			)
			->andReturnUsing(
				function ( string $sql ) use ( $rows ) {
					preg_match( '/LIMIT\s+(\d+)\s+OFFSET\s+(\d+)/', $sql, $m );
					$limit  = isset( $m[1] ) ? (int) $m[1] : 20;
					$offset = isset( $m[2] ) ? (int) $m[2] : 0;
					$slice  = array_slice( $rows, $offset, $limit );
					return $slice ?: null;
				}
			);

		// get_file_metadata — return per-submission file metadata.
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_submission_files' ) ),
				\Mockery::type( 'int' )
			)
			->andReturnUsing(
				function ( string $sql, int $id ): string {
					return "SELECT original_name, mime_type, file_size FROM wp_dsgvo_submission_files WHERE submission_id = {$id}";
				}
			);

		$this->wpdb->shouldReceive( 'get_results' )
			->with( \Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_submission_files' ) ) )
			->andReturnUsing(
				function ( string $sql ) use ( $files_by_id ) {
					preg_match( '/submission_id\s*=\s*(\d+)/', $sql, $m );
					$id = isset( $m[1] ) ? (int) $m[1] : 0;
					return $files_by_id[ $id ] ?? [];
				}
			);
	}

	/**
	 * Mocks $wpdb for Form::find() query.
	 *
	 * @param int        $form_id  The expected form ID.
	 * @param array|null $form_row Form row array or null for not found.
	 */
	private function mock_form_query( int $form_id, ?array $form_row ): void {
		if ( null !== $form_row ) {
			$form_row['crypto_version'] = '1';
			$form_row['crypto_mac']     = 'form-mac-' . $form_id;
		}
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_forms' ) ),
				$form_id
			)
			->andReturn( "SELECT * FROM wp_dsgvo_forms WHERE id = {$form_id}" );

		$this->wpdb->shouldReceive( 'get_row' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_forms' ) && str_contains( $sql, 'id = ' . $form_id ) ),
				'ARRAY_A'
			)
			->andReturn( $form_row );
	}
}
