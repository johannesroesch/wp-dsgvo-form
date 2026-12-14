<?php
/**
 * Unit tests for DataSubjectSearchPage class.
 *
 * @package WpDsgvoForm\Tests\Unit\Admin
 * @privacy-relevant Art. 15 DSGVO — Auskunftsrecht
 * @privacy-relevant Art. 17 DSGVO — Recht auf Loeschung
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Admin;

use WpDsgvoForm\Admin\DataSubjectSearchPage;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for DataSubjectSearchPage (LEGAL-RIGHTS-02).
 *
 * Covers:
 * - Capability check (dsgvo_form_manage)
 * - Nonce validation
 * - HMAC email_lookup_hash search
 * - Audit logging on every search
 * - Result table structure (ID, form, date, status)
 * - Hidden submenu (no direct menu entry)
 * - get_url() helper
 */
class DataSubjectSearchPageTest extends TestCase {

	private EncryptionService|Mockery\MockInterface $encryption;
	private AuditLogger|Mockery\MockInterface $audit_logger;
	private DataSubjectSearchPage $page;
	private object $wpdb;

	protected function setUp(): void {
		parent::setUp();

		$this->encryption   = Mockery::mock( EncryptionService::class );
		$this->audit_logger = Mockery::mock( AuditLogger::class );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();
		$this->page         = new DataSubjectSearchPage( $this->encryption, $this->audit_logger );

		// Mock wpdb for static model methods.
		$this->wpdb         = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix = 'wp_';
		$this->wpdb->last_error = '';
		$GLOBALS['wpdb']    = $this->wpdb;

		// Common WP function stubs.
		Functions\when( '__' )->returnArg();
		Functions\when( 'esc_html__' )->returnArg();
		Functions\when( 'esc_url' )->returnArg();
		Functions\when( 'admin_url' )->alias(
			function ( string $path = '' ): string {
				return 'https://example.com/wp-admin/' . $path;
			}
		);
		Functions\when( 'esc_html_e' )->alias(
			function ( string $text ): void {
				echo $text;
			}
		);
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'], $_POST['_wpdsgvo_nonce'], $_POST['subject_email'] );
		parent::tearDown();
	}

	// ──────────────────────────────────────────────
	// Capability Check Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Unauthorized user triggers wp_die with 403.
	 */
	public function test_render_denies_access_without_capability(): void {
		Functions\when( 'current_user_can' )->justReturn( false );

		$wp_die_args = [];

		Functions\when( 'wp_die' )->alias(
			function ( string $message, string $title, array $args ) use ( &$wp_die_args ): void {
				$wp_die_args = [
					'message' => $message,
					'title'   => $title,
					'args'    => $args,
				];
				// Simulate WP execution halt.
				throw new \RuntimeException( 'wp_die_called' );
			}
		);

		$caught = false;

		try {
			$this->page->render();
		} catch ( \RuntimeException $e ) {
			if ( $e->getMessage() === 'wp_die_called' ) {
				$caught = true;
			}
		}

		$this->assertTrue( $caught, 'wp_die must be called for unauthorized users.' );
		$this->assertSame( 403, $wp_die_args['args']['response'] );
	}

	/**
	 * @test
	 * Authorized user sees the search form.
	 */
	public function test_render_shows_search_form_for_authorized_user(): void {
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'wp_nonce_field' )->justReturn( null );
		Functions\when( 'submit_button' )->justReturn( null );
		Functions\when( 'wp_verify_nonce' )->justReturn( false );

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Betroffenen-Suche', $output );
		$this->assertStringContainsString( 'subject_email', $output );
		$this->assertStringContainsString( 'type="email"', $output );
	}

	// ──────────────────────────────────────────────
	// Nonce Validation Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Search is not executed without nonce.
	 */
	public function test_render_does_not_search_without_nonce(): void {
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'wp_nonce_field' )->justReturn( null );
		Functions\when( 'submit_button' )->justReturn( null );

		// No $_POST at all.
		$this->encryption->shouldNotReceive( 'calculate_email_lookup_hash' );
		$this->audit_logger->shouldNotReceive( 'require_log' );

		$output = $this->capture_render();

		// No result section.
		$this->assertStringNotContainsString( '<hr>', $output );
	}

	/**
	 * @test
	 * Search is not executed with invalid nonce.
	 */
	public function test_render_does_not_search_with_invalid_nonce(): void {
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'wp_nonce_field' )->justReturn( null );
		Functions\when( 'submit_button' )->justReturn( null );
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_verify_nonce' )->justReturn( false );

		$_POST['_wpdsgvo_nonce'] = 'invalid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldNotReceive( 'calculate_email_lookup_hash' );
		$this->audit_logger->shouldNotReceive( 'require_log' );

		$output = $this->capture_render();

		$this->assertStringNotContainsString( '<hr>', $output );
	}

	// ──────────────────────────────────────────────
	// Search & HMAC Lookup Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Valid search uses HMAC hash to find submissions.
	 */
	public function test_search_uses_hmac_hash_for_lookup(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->once()
			->with( 'test@example.com' )
			->andReturn( 'hmac_hash_abc' );

		$this->mock_submission_lookup( 'hmac_hash_abc', [] );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->andReturnNull();

		$output = $this->capture_render();

		// Shows "no results" notice.
		$this->assertStringContainsString( 'Keine Einsendungen', $output );
	}

	/**
	 * @test
	 * Empty email does not trigger search.
	 */
	public function test_search_not_triggered_for_empty_email(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = '';

		Functions\when( 'sanitize_email' )->justReturn( '' );

		$this->encryption->shouldNotReceive( 'calculate_email_lookup_hash' );
		$this->audit_logger->shouldNotReceive( 'log' );

		$output = $this->capture_render();

		$this->assertStringNotContainsString( '<hr>', $output );
	}

	/**
	 * @test
	 * Invalid email does not trigger search.
	 */
	public function test_search_not_triggered_for_invalid_email(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'not-an-email';

		Functions\when( 'sanitize_email' )->justReturn( 'not-an-email' );
		Functions\when( 'is_email' )->justReturn( false );

		$this->encryption->shouldNotReceive( 'calculate_email_lookup_hash' );
		$this->audit_logger->shouldNotReceive( 'log' );

		$output = $this->capture_render();

		$this->assertStringNotContainsString( '<hr>', $output );
	}

	// ──────────────────────────────────────────────
	// Audit Log Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * SEC-AUDIT-01: Every search receives a dedicated audit action with no search details.
	 */
	public function test_search_logs_dedicated_action_without_query_details(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$rows = [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
			$this->make_submission_row( 2, 10, '2026-04-20 11:00:00' ),
		];
		$this->mock_submission_lookup( 'hmac_hash_abc', $rows );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );

		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 7, 'data_subject_search' )
			->andReturnNull();

		$this->capture_render();
	}

	/**
	 * @test
	 * Audit log records zero results correctly.
	 */
	public function test_search_logs_audit_with_zero_results(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'nobody@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_none' );

		$this->mock_submission_lookup( 'hmac_hash_none', [] );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 1, 'data_subject_search' )
			->andReturnNull();

		$this->capture_render();
	}

	/**
	 * @test
	 * Failed mandatory auditing aborts the search before HMAC lookup or result access.
	 */
	public function test_search_fails_closed_when_audit_cannot_be_written(): void {
		$this->stub_search_functions();
		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'private@example.test';
		Functions\when( 'get_current_user_id' )->justReturn( 7 );

		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 7, 'data_subject_search' )
			->andThrow( new AuditException( 'audit unavailable' ) );
		$this->encryption->shouldNotReceive( 'calculate_email_lookup_hash' );
		$this->wpdb->shouldNotReceive( 'prepare' );
		$this->wpdb->shouldNotReceive( 'get_results' );

		$output = $this->capture_render();

		$this->assertStringContainsString( 'nicht sicher protokolliert werden konnte', $output );
		$this->assertStringNotContainsString( 'private@example.test', $output );
		$this->assertStringNotContainsString( '<hr>', $output );
	}

	/**
	 * @test
	 * A failure auditing a later result hides the entire result set before form metadata or IDs are rendered.
	 */
	public function test_search_hides_all_results_when_a_later_result_audit_fails(): void {
		$this->stub_search_functions();
		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'private@example.test';
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->once()->andReturn( 'hash_private' );

		$first  = $this->make_submission_row( 71, 10, '2026-04-20 10:00:00' );
		$second = $this->make_submission_row( 72, 10, '2026-04-20 11:00:00' );
		$second['is_restricted'] = '1';
		$this->mock_submission_lookup(
			'hash_private',
			array( $first, $second ),
			array(
				71 => array( array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => false ) ),
				72 => array( array( 'form_id' => 10, 'is_restricted' => true, 'deletion_pending' => false ) ),
			)
		);
		Functions\when( 'get_current_user_id' )->justReturn( 7 );

		$this->audit_logger->shouldReceive( 'require_log' )
			->once()->with( 7, 'data_subject_search' )->andReturnNull();
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()->with( 7, 'view', 71, 10 )->andReturnNull();
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()->with( 7, 'view_restricted', 72, 10 )->andThrow( new AuditException( 'audit unavailable' ) );
		$this->wpdb->shouldNotReceive( 'get_row' )->with( \Mockery::on( fn ( $sql ) => str_contains( $sql, 'dsgvo_forms' ) ), 'ARRAY_A' );

		$output = $this->capture_render();

		$this->assertStringContainsString( 'sicher geprüft und protokolliert', $output );
		$this->assertStringNotContainsString( 'submission_id=71', $output );
		$this->assertStringNotContainsString( 'submission_id=72', $output );
		$this->assertStringNotContainsString( '<hr>', $output );
	}

	/**
	 * @test
	 * Pending deletion results are omitted and do not receive per-result audit events.
	 */
	public function test_search_omits_pending_deletion_without_result_audit(): void {
		$this->stub_search_functions();
		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'pending@example.test';
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->once()->andReturn( 'hash_pending' );
		$row = $this->make_submission_row( 81, 10, '2026-04-20 10:00:00' );
		$row['deletion_pending'] = '1';
		$this->mock_submission_lookup( 'hash_pending', array( $row ) );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()->with( 7, 'data_subject_search' )->andReturnNull();
		$this->audit_logger->shouldNotReceive( 'require_log' )->with( 7, 'view', 81, 10 );

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Löschungen in Bearbeitung werden nicht angezeigt', $output );
		$this->assertStringNotContainsString( 'submission_id=81', $output );
	}

	/**
	 * @test
	 * A status change after result auditing aborts before form metadata or result IDs are output.
	 */
	public function test_search_revalidates_status_after_audit_before_output(): void {
		$this->stub_search_functions();
		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'private@example.test';
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->once()->andReturn( 'hash_race' );
		$row = $this->make_submission_row( 91, 10, '2026-04-20 10:00:00' );
		$this->mock_submission_lookup(
			'hash_race',
			array( $row ),
			array(
				91 => array(
					array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => false ),
					array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => true ),
				),
			)
		);
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'data_subject_search' )->andReturnNull();
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'view', 91, 10 )->andReturnNull();
		$this->wpdb->shouldNotReceive( 'get_row' )->with( \Mockery::on( fn ( $sql ) => str_contains( $sql, 'dsgvo_forms' ) ), 'ARRAY_A' );

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Suchergebnisse konnten nicht sicher geprüft', $output );
		$this->assertStringNotContainsString( 'submission_id=91', $output );
		$this->assertStringNotContainsString( 'private@example.test', $output );
		$this->assertStringNotContainsString( '<hr>', $output );
	}

	/**
	 * @test
	 * A restriction raised after the per-result audit aborts before a stale visibility decision is rendered.
	 */
	public function test_search_revalidates_restriction_after_audit_before_output(): void {
		$this->stub_search_functions();
		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'private@example.test';
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->once()->andReturn( 'hash_restricted_race' );
		$row = $this->make_submission_row( 92, 10, '2026-04-20 10:00:00' );
		$this->mock_submission_lookup(
			'hash_restricted_race',
			array( $row ),
			array(
				92 => array(
					array( 'form_id' => 10, 'is_restricted' => false, 'deletion_pending' => false ),
					array( 'form_id' => 10, 'is_restricted' => true, 'deletion_pending' => false ),
				),
			)
		);
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'data_subject_search' )->andReturnNull();
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'view', 92, 10 )->andReturnNull();
		$this->wpdb->shouldNotReceive( 'get_row' )->with( \Mockery::on( fn ( $sql ) => str_contains( $sql, 'dsgvo_forms' ) ), 'ARRAY_A' );

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Suchergebnisse konnten nicht sicher geprüft', $output );
		$this->assertStringNotContainsString( 'submission_id=92', $output );
		$this->assertStringNotContainsString( 'private@example.test', $output );
		$this->assertStringNotContainsString( '<hr>', $output );
	}

	// ──────────────────────────────────────────────
	// Result Table Tests
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Result table contains submission ID, form title, and date.
	 */
	public function test_result_table_contains_correct_data(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$rows = [ $this->make_submission_row( 42, 10, '2026-04-20 14:30:00' ) ];
		$this->mock_submission_lookup( 'hmac_hash_abc', $rows );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 14:30' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		// Table structure.
		$this->assertStringContainsString( '<table class="widefat striped"', $output );
		// Submission ID.
		$this->assertStringContainsString( '42', $output );
		// Form title.
		$this->assertStringContainsString( 'Kontaktformular', $output );
		// Formatted date.
		$this->assertStringContainsString( '20.04.2026 14:30', $output );
		// View link.
		$this->assertStringContainsString( 'submission_id=42', $output );
		$this->assertStringContainsString( 'Anzeigen', $output );
	}

	/**
	 * @test
	 * Result count heading uses correct singular/plural form.
	 */
	public function test_result_heading_shows_count(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$rows = [
			$this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ),
			$this->make_submission_row( 2, 10, '2026-04-20 11:00:00' ),
			$this->make_submission_row( 3, 10, '2026-04-20 12:00:00' ),
		];
		$this->mock_submission_lookup( 'hmac_hash_abc', $rows );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( '_n' )->returnArg();
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		// printf with count replaces %d.
		$this->assertStringContainsString( '3', $output );
	}

	/**
	 * @test
	 * Deleted form shows placeholder text in results.
	 */
	public function test_result_table_shows_placeholder_for_deleted_form(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$rows = [ $this->make_submission_row( 1, 999, '2026-04-20 10:00:00' ) ];
		$this->mock_submission_lookup( 'hmac_hash_abc', $rows );
		$this->mock_form_query( 999, null );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		$this->assertStringContainsString( '(Formular geloescht)', $output );
	}

	/**
	 * @test
	 * Restricted submission shows Art. 18 status.
	 */
	public function test_result_table_shows_restricted_status(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$row = $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' );
		$row['is_restricted'] = '1';
		$this->mock_submission_lookup( 'hmac_hash_abc', [ $row ] );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Gesperrt (Art. 18)', $output );
	}

	/**
	 * @test
	 * Unread submission shows "Ungelesen" status.
	 */
	public function test_result_table_shows_unread_status(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$row = $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' );
		$row['is_read'] = '0';
		$this->mock_submission_lookup( 'hmac_hash_abc', [ $row ] );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Ungelesen', $output );
	}

	/**
	 * @test
	 * Read submission shows "Gelesen" status.
	 */
	public function test_result_table_shows_read_status(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$row = $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' );
		$row['is_read'] = '1';
		$this->mock_submission_lookup( 'hmac_hash_abc', [ $row ] );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Gelesen', $output );
	}

	// ──────────────────────────────────────────────
	// Hidden Submenu Test
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Page slug constant matches expected value.
	 */
	public function test_page_slug_constant(): void {
		$this->assertSame( 'dsgvo-form-subject-search', DataSubjectSearchPage::PAGE_SLUG );
	}

	/**
	 * @test
	 * get_url() returns correct admin URL.
	 */
	public function test_get_url_returns_admin_url(): void {
		Functions\when( 'admin_url' )->alias(
			function ( string $path = '' ): string {
				return 'https://example.com/wp-admin/' . $path;
			}
		);

		$url = DataSubjectSearchPage::get_url();

		$this->assertStringContainsString( 'admin.php?page=dsgvo-form-subject-search', $url );
	}

	// ──────────────────────────────────────────────
	// No Results Notice
	// ──────────────────────────────────────────────

	/**
	 * @test
	 * Search with no results shows notice-info.
	 */
	public function test_no_results_shows_info_notice(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'nobody@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_none' );

		$this->mock_submission_lookup( 'hmac_hash_none', [] );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		$this->assertStringContainsString( 'notice notice-info', $output );
		$this->assertStringContainsString( 'Keine Einsendungen', $output );
	}

	/**
	 * @test
	 * Search results include privacy tools hint.
	 */
	public function test_results_include_privacy_tools_hint(): void {
		$this->stub_search_functions();

		$_POST['_wpdsgvo_nonce'] = 'valid_nonce';
		$_POST['subject_email']  = 'test@example.com';

		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )
			->andReturn( 'hmac_hash_abc' );

		$rows = [ $this->make_submission_row( 1, 10, '2026-04-20 10:00:00' ) ];
		$this->mock_submission_lookup( 'hmac_hash_abc', $rows );
		$this->mock_form_query( 10, $this->make_form_row( 10, 'Kontaktformular' ) );

		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'wp_date' )->justReturn( '20.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();

		$output = $this->capture_render();

		$this->assertStringContainsString( 'Werkzeuge', $output );
		$this->assertStringContainsString( 'Art. 15/17', $output );
	}

	// ──────────────────────────────────────────────
	// Helpers
	// ──────────────────────────────────────────────

	/**
	 * Captures the HTML output of render().
	 */
	private function capture_render(): string {
		ob_start();
		$this->page->render();
		return ob_get_clean();
	}

	/**
	 * Stubs common WordPress functions for search scenarios.
	 */
	private function stub_search_functions(): void {
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'wp_nonce_field' )->justReturn( null );
		Functions\when( 'submit_button' )->justReturn( null );
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'sanitize_email' )->returnArg();
		Functions\when( 'is_email' )->justReturn( true );
		Functions\when( 'wp_verify_nonce' )->justReturn( 1 );
		Functions\when( '_n' )->returnArg();
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
	}

	/**
	 * Mocks $wpdb for Submission::find_by_email_lookup_hash().
	 *
	 * @param string  $expected_hash The expected HMAC hash.
	 * @param array[] $rows          Submission row arrays.
	 */
	private function mock_submission_lookup( string $expected_hash, array $rows, array $access_state_sequences = array() ): void {
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'email_lookup_hash' ) && ! str_contains( $sql, 'LIMIT' ) ),
				$expected_hash
			)
			->andReturn( "SELECT * FROM wp_dsgvo_submissions WHERE email_lookup_hash = '{$expected_hash}' ORDER BY submitted_at DESC" );

		$this->wpdb->shouldReceive( 'get_results' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'email_lookup_hash' ) ),
				'ARRAY_A'
			)
			->andReturn( $rows ?: null );

		foreach ( $rows as $row ) {
			$id         = (int) $row['id'];
			$access_sql = 'ACCESS_STATE_' . $id;
			$default_state = array(
				'form_id'                     => $row['form_id'],
				'is_restricted'               => $row['is_restricted'] ?? '0',
				'submission_deletion_pending' => $row['deletion_pending'] ?? '0',
				'form_deletion_pending'       => $row['form_deletion_pending'] ?? '0',
			);
		$is_pending    = 1 === (int) $default_state['submission_deletion_pending'] || 1 === (int) $default_state['form_deletion_pending'];
		$sequence      = $access_state_sequences[ $id ] ?? ( $is_pending ? array( $default_state ) : array( $default_state, $default_state ) );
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
					\Mockery::on( static fn ( $sql ): bool => str_contains( $sql, 'deletion_pending' ) ),
					$id
				)
				->andReturn( $access_sql );
			$get_row = $this->wpdb->shouldReceive( 'get_row' )->with( $access_sql, 'ARRAY_A' );
			if ( isset( $access_state_sequences[ $id ] ) ) {
				$get_row->times( count( $sequence ) )->andReturn( ...$sequence );
			} else {
				$get_row->byDefault()->andReturn( ...$sequence );
			}
		}
	}

	/**
	 * Mocks $wpdb for Form::find() query.
	 *
	 * @param int        $form_id  The expected form ID.
	 * @param array|null $form_row Form row array or null for not found.
	 */
	private function mock_form_query( int $form_id, ?array $form_row ): void {
		$this->wpdb->shouldReceive( 'prepare' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_forms' ) ),
				$form_id
			)
			->andReturn( "SELECT * FROM wp_dsgvo_forms WHERE id = {$form_id}" );

		$this->wpdb->shouldReceive( 'get_row' )
			->with(
				\Mockery::on( fn( $sql ) => str_contains( $sql, 'dsgvo_forms' ) ),
				'ARRAY_A'
			)
			->andReturn( $form_row );
	}

	/**
	 * Creates a submission row array.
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
			'deletion_pending'     => '0',
			'crypto_version'       => '0',
			'crypto_mac'           => null,
		];
	}

	/**
	 * Creates a form row array.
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
}
