<?php
/**
 * Unit tests for SubmissionListView.
 *
 * @package WpDsgvoForm\Tests\Unit\Recipient
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Recipient;

use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Recipient\SubmissionListView;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for SubmissionListView: supervisor audit logging, accessible forms,
 * status labels, filter rendering, and empty state.
 */
class SubmissionListViewTest extends TestCase {

	private AccessControl $access_control;
	private AuditLogger $audit_logger;
	private SubmissionListView $view;
	private object $wpdb;

	protected function setUp(): void {
		parent::setUp();

		$this->access_control = Mockery::mock( AccessControl::class );
		$this->audit_logger   = Mockery::mock( AuditLogger::class );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();
		$this->view           = new SubmissionListView( $this->access_control, $this->audit_logger );

		$this->wpdb         = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix = 'wp_';
		$this->wpdb->insert_id  = 0;
		$this->wpdb->last_error = '';
		$GLOBALS['wpdb']    = $this->wpdb;

		// Common WP function stubs.
		Functions\stubs(
			[
				'esc_html'    => function ( string $text ): string {
					return $text;
				},
				'esc_html__'  => function ( string $text, string $domain = '' ): string {
					return $text;
				},
				'esc_html_e'  => function ( string $text, string $domain = '' ): void {
					echo $text;
				},
				'esc_url'     => function ( string $url ): string {
					return $url;
				},
				'esc_attr'    => function ( string $text ): string {
					return $text;
				},
				'__'          => function ( string $text, string $domain = '' ): string {
					return $text;
				},
				'home_url'    => function ( string $path = '' ): string {
					return 'https://example.com' . $path;
				},
				'selected'    => function ( $selected, $current = true, bool $echo = true ): string {
					$result = $selected == $current ? ' selected="selected"' : '';
					if ( $echo ) {
						echo $result;
					}
					return $result;
				},
				'absint'      => function ( $value ): int {
					return abs( (int) $value );
				},
				'_n'          => function ( string $single, string $plural, int $count, string $domain = '' ): string {
					return $count === 1 ? $single : $plural;
				},
				'wp_unslash'  => function ( $value ) {
					return $value;
				},
			]
		);

		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'sanitize_key' )->alias(
			static fn ( string $key ): string => preg_replace( '/[^a-z0-9_\-]/', '', strtolower( $key ) )
		);
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		$_GET = [];
		parent::tearDown();
	}

	// ------------------------------------------------------------------
	// render — supervisor audit logging
	// ------------------------------------------------------------------

	public function test_render_logs_access_for_supervisor(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 42 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 42 )->andReturn( false );

		// AuditLogger::log should be called for supervisor access.
		$this->audit_logger->shouldReceive( 'require_log' )->once()->andReturnNull();
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		// Form::find_all for supervisor — returns empty.
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );

		$_GET = [];

		$output = $this->capture_render( 42 );

		// Table should show "no submissions" state.
		$this->assertStringContainsString( 'Keine Einsendungen gefunden.', $output );
	}

	/**
	 * @test
	 * Supervisor list access fails closed before submission/form queries if audit is unavailable.
	 */
	public function test_supervisor_list_fails_closed_when_audit_fails(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )->once()->with( 42 )->andReturn( true );
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 42, 'view', null, null, 'recipient_list_view' )
			->andThrow( new AuditException( 'audit unavailable' ) );
		$this->wpdb->shouldNotReceive( 'get_results' );
		$this->wpdb->shouldNotReceive( 'get_col' );
		Functions\when( 'wp_die' )->alias(
			static function ( string $message ): never {
				throw new \RuntimeException( $message );
			}
		);

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'nicht protokolliert werden' );
		$this->view->render( 42 );
	}

	// ------------------------------------------------------------------
	// render — reader does not trigger audit
	// ------------------------------------------------------------------

	public function test_render_does_not_log_for_reader(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 10 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 10 )->andReturn( false );

		// For reader, get_assigned_forms queries recipients table.
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_col' )->andReturn( [] ); // no assigned forms

		// AuditLogger::log should NOT be called (no wpdb->insert for audit).
		$this->wpdb->shouldNotReceive( 'insert' );

		$_GET = [];

		$output = $this->capture_render( 10 );

		$this->assertStringContainsString( 'Keine Einsendungen gefunden.', $output );
	}

	// ------------------------------------------------------------------
	// render — empty submissions shows message
	// ------------------------------------------------------------------

	public function test_render_shows_empty_message_when_no_submissions(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 ); // audit
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] ); // no forms
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		$_GET = [];

		$output = $this->capture_render( 1 );

		$this->assertStringContainsString( 'Keine Einsendungen gefunden.', $output );
	}

	// ------------------------------------------------------------------
	// render — form filter access denied resets filter
	// ------------------------------------------------------------------

	public function test_render_resets_form_filter_when_access_denied(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 10 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 10 )->andReturn( false );
		$this->access_control->shouldReceive( 'can_view_form' )
			->with( 10, 99 )->andReturn( false );

		// Reader with no assigned forms.
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_col' )->andReturn( [] );

		$_GET = [ 'form_id' => '99' ];

		$output = $this->capture_render( 10 );

		// Should not crash, should show empty message.
		$this->assertStringContainsString( 'Keine Einsendungen gefunden.', $output );
	}

	// ------------------------------------------------------------------
	// get_status_label (tested indirectly via render output)
	// ------------------------------------------------------------------

	public function test_render_shows_correct_status_labels(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 ); // audit
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		// Form::find_all returns one form.
		$form_row = $this->make_form_row();
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )
			->andReturn(
				[ $form_row ], // Form::find_all
				[
					// Processed unread, processed read, restricted unread, ordinary read.
					$this->make_submission_row( array( 'id' => '100', 'submitted_at' => '2026-01-02 10:00:00', 'is_read' => '0', 'processed_by' => '11', 'processed_at' => '2026-01-02 09:00:00' ) ),
					$this->make_submission_row( array( 'id' => '101', 'submitted_at' => '2026-01-01 10:00:00', 'is_read' => '1', 'processed_by' => '12', 'processed_at' => '2026-01-02 09:30:00' ) ),
					$this->make_submission_row( array( 'id' => '102', 'submitted_at' => '2026-01-01 09:00:00', 'is_read' => '0', 'is_restricted' => '1' ) ),
					$this->make_submission_row( array( 'id' => '103', 'submitted_at' => '2025-12-31 10:00:00', 'is_read' => '1' ) ),
				]
			);

		// Submission::count_by_form_ids — COUNT query for pagination.
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '4' );

		Functions\when( 'wp_date' )->justReturn( '01.01.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$_GET = [];

		$output = $this->capture_render( 1 );

		// Processed takes precedence over both unread and read; restriction stays separate.
		$this->assertStringContainsString( 'Neu', $output );
		$this->assertStringContainsString( 'Gelesen', $output );
		$this->assertSame( 2, substr_count( $output, 'Bearbeitet' ) );
		$this->assertStringContainsString( 'Gesperrt (Art. 18)', $output );
	}

	public function test_pending_child_or_parent_status_takes_precedence_over_read_and_restriction(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )->with( 1 )->andReturn( false );
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn(
			array( $this->make_form_row() ),
			array(
				$this->make_submission_row( array( 'id' => '401', 'is_read' => '0', 'deletion_pending' => '1' ) ),
				$this->make_submission_row( array( 'id' => '402', 'is_read' => '1', 'is_restricted' => '1', 'form_deletion_pending' => '1' ) ),
			)
		);
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '2' );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'wp_date' )->justReturn( '01.01.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$_GET = array();

		$output = $this->capture_render( 1 );

		$this->assertSame( 2, substr_count( $output, 'Löschung ausstehend' ) );
		$this->assertStringNotContainsString( 'Gesperrt (Art. 18)', $output );
	}

	// ------------------------------------------------------------------
	// render — Reader IDOR: sees only assigned forms (SEC-AUTH-DSGVO-03)
	// ------------------------------------------------------------------

	/**
	 * @security-relevant SEC-AUTH-DSGVO-03 — Reader only sees submissions for assigned forms
	 */
	public function test_reader_sees_only_submissions_from_assigned_forms(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 20 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 20 )->andReturn( false );

		// Reader is assigned to form 2 only.
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_col' )->andReturn( [ '2' ] );

		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		// Form::find(2).
		$this->wpdb->shouldReceive( 'get_row' )->andReturn( [
			'id' => '2', 'title' => 'Bewerbung', 'slug' => 'bewerbung',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => 'Ja', 'consent_text_version' => '1',
			'consent_locale' => 'de_DE', 'recipient_email' => null,
			'encrypted_dek' => null, 'dek_iv' => null,
			'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
		] );

		// Submissions for form 2 (aggregated view).
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [
			[
				'id' => '10', 'form_id' => '2', 'submitted_at' => '2026-04-17 10:00:00',
				'is_read' => '0', 'expires_at' => null, 'consent_text_version' => null,
				'consent_timestamp' => null, 'email_lookup_hash' => null,
				'consent_locale' => null, 'is_restricted' => '0',
			],
		] );

		// Submission::count_by_form_ids — COUNT query for pagination.
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '1' );

		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );

		$_GET = [];

		$output = $this->capture_render( 20 );

		// Form 2's title should appear.
		$this->assertStringContainsString( 'Bewerbung', $output );
		// Form 1 should NOT appear (not assigned).
		$this->assertStringNotContainsString( 'Kontakt', $output );
	}

	/**
	 * @test
	 * Reader list and unread-count SQL exclude rows pending on either the submission or its parent form.
	 */
	public function test_reader_list_and_count_filter_child_and_parent_pending_rows(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 20 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )->with( 20 )->andReturn( false );
		$this->wpdb->shouldReceive( 'prepare' )->andReturnUsing( static fn ( string $sql ): string => $sql );
		$this->wpdb->shouldReceive( 'get_col' )->andReturn( array( '1' ) );
		$this->wpdb->shouldReceive( 'get_row' )->andReturn(
			array(
				'id' => '1', 'title' => 'Kontakt', 'slug' => 'kontakt', 'is_active' => '1',
				'retention_days' => '90', 'legal_basis' => 'consent', 'consent_text' => 'Ja',
				'consent_text_version' => '1', 'consent_locale' => null, 'recipient_email' => null,
				'encrypted_dek' => null, 'dek_iv' => null, 'deletion_pending' => '0',
				'crypto_version' => '0', 'crypto_mac' => null,
				'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
			)
		);
		$this->wpdb->shouldReceive( 'get_results' )
			->once()
			->andReturnUsing(
				function ( string $sql ): array {
					$this->assertStringContainsString( 'deletion_pending', $sql );
					$this->assertStringContainsString( 'dsgvo_forms', $sql );
					return array(
						array(
							'id' => '201', 'form_id' => '1', 'submitted_at' => '2026-04-17 10:00:00',
							'is_read' => '0', 'is_restricted' => '0', 'deletion_pending' => '0',
							'crypto_version' => '0', 'crypto_mac' => null,
						),
					);
				}
			);
		$this->wpdb->shouldReceive( 'get_var' )
			->once()
			->andReturnUsing(
				function ( string $sql ): string {
					$this->assertStringContainsString( 'deletion_pending', $sql );
					$this->assertStringContainsString( 'dsgvo_forms', $sql );
					return '1';
				}
			);
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$_GET = array( 'status' => 'new' );

		$output = $this->capture_render( 20 );

		$this->assertStringContainsString( '201', $output );
		$this->assertStringNotContainsString( 'dsgvo-empfaenger/view/202/', $output );
	}

	/**
	 * @test
	 * Single-form unread rows and their count use the same child+parent pending filter.
	 */
	public function test_single_form_unread_rows_and_count_filter_pending_states(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 20 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )->with( 20 )->andReturn( false );
		$this->access_control->shouldReceive( 'can_view_form' )->with( 20, 1 )->andReturn( true );
		$this->wpdb->shouldReceive( 'prepare' )->andReturnUsing( static fn ( string $sql ): string => $sql );
		$this->wpdb->shouldReceive( 'get_col' )->andReturn( array( '1' ) );
		$this->wpdb->shouldReceive( 'get_row' )->andReturn(
			array(
				'id' => '1', 'title' => 'Kontakt', 'slug' => 'kontakt', 'is_active' => '1',
				'retention_days' => '90', 'legal_basis' => 'consent', 'consent_text' => 'Ja',
				'consent_text_version' => '1', 'consent_locale' => null, 'recipient_email' => null,
				'encrypted_dek' => null, 'dek_iv' => null, 'deletion_pending' => '0',
				'crypto_version' => '0', 'crypto_mac' => null,
				'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
			)
		);
		$this->wpdb->shouldReceive( 'get_results' )->once()->andReturnUsing(
			function ( string $sql ): array {
				$this->assertStringContainsString( 'deletion_pending', $sql );
				$this->assertStringContainsString( 'dsgvo_forms', $sql );
				return array(
					array(
						'id' => '201', 'form_id' => '1', 'submitted_at' => '2026-04-17 10:00:00',
						'is_read' => '0', 'is_restricted' => '0', 'deletion_pending' => '0',
						'crypto_version' => '0', 'crypto_mac' => null,
					),
				);
			}
		);
		$this->wpdb->shouldReceive( 'get_var' )->once()->andReturnUsing(
			function ( string $sql ): string {
				$this->assertStringContainsString( 'deletion_pending', $sql );
				$this->assertStringContainsString( 'dsgvo_forms', $sql );
				return '1';
			}
		);
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$_GET = array( 'form_id' => '1', 'status' => 'new' );

		$output = $this->capture_render( 20 );

		$this->assertStringContainsString( '201', $output );
		$this->assertStringNotContainsString( 'dsgvo-empfaenger/view/202/', $output );
	}

	/**
	 * @test
	 * Child-only and parent-only pending rows are both filtered before reader data reaches rendering.
	 */
	public function test_reader_view_renders_no_pending_child_or_parent_rows(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 20 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )->with( 20 )->andReturn( false );
		$this->access_control->shouldReceive( 'can_view_form' )->with( 20, 1 )->andReturn( true );
		$this->wpdb->shouldReceive( 'prepare' )->andReturnUsing( static fn ( string $sql ): string => $sql );
		$this->wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '1' ) );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn(
			array(
				'id' => '1', 'title' => 'Assigned form', 'slug' => 'assigned-form', 'is_active' => '1',
				'retention_days' => '90', 'legal_basis' => 'contract', 'encrypted_dek' => null,
				'dek_iv' => null, 'deletion_pending' => '0',
			)
		);
		$this->wpdb->shouldReceive( 'get_results' )->once()->andReturnUsing(
			function ( string $sql ): array {
				$this->assertStringContainsString( 's.deletion_pending = %d', $sql );
				$this->assertStringContainsString( 'f.deletion_pending = %d', $sql );
				$this->assertStringContainsString( 's.is_read = %d', $sql );
				$this->assertStringNotContainsString( 'encrypted_data', $sql );
				return array();
			}
		);
		$this->wpdb->shouldReceive( 'get_var' )->once()->andReturnUsing(
			function ( string $sql ): string {
				$this->assertStringContainsString( 's.deletion_pending = %d', $sql );
				$this->assertStringContainsString( 'f.deletion_pending = %d', $sql );
				$this->assertStringContainsString( 'COUNT(*)', $sql );
				return '0';
			}
		);
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		$_GET = array( 'form_id' => '1', 'status' => 'new' );

		$output = $this->capture_render( 20 );

		$this->assertStringContainsString( 'Keine Einsendungen gefunden.', $output );
		$this->assertStringNotContainsString( 'pending-child-row-901', $output );
		$this->assertStringNotContainsString( 'pending-parent-row-902', $output );
	}

	// ------------------------------------------------------------------
	// render — Supervisor sees all forms
	// ------------------------------------------------------------------

	public function test_supervisor_sees_all_forms(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 42 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 42 )->andReturn( false );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 ); // audit
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		// Form::find_all returns 2 forms.
		$form1 = [
			'id' => '1', 'title' => 'Kontakt', 'slug' => 'kontakt',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => 'Ja', 'consent_text_version' => '1',
			'consent_locale' => 'de_DE', 'recipient_email' => null,
			'encrypted_dek' => null, 'dek_iv' => null,
			'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
		];
		$form2 = [
			'id' => '2', 'title' => 'Bewerbung', 'slug' => 'bewerbung',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'contract',
			'consent_text' => '', 'consent_text_version' => '1',
			'consent_locale' => null, 'recipient_email' => null,
			'encrypted_dek' => null, 'dek_iv' => null,
			'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
		];

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn(
			[ $form1, $form2 ], // Form::find_all
			// Submission::find_by_form_ids — combined query for all forms.
			[
				[
					'id' => '10', 'form_id' => '1', 'submitted_at' => '2026-04-17 10:00:00',
					'is_read' => '0', 'expires_at' => null, 'consent_text_version' => null,
					'consent_timestamp' => null, 'email_lookup_hash' => null,
					'consent_locale' => null, 'is_restricted' => '0',
				],
				[
					'id' => '11', 'form_id' => '2', 'submitted_at' => '2026-04-17 09:00:00',
					'is_read' => '1', 'expires_at' => null, 'consent_text_version' => null,
					'consent_timestamp' => null, 'email_lookup_hash' => null,
					'consent_locale' => null, 'is_restricted' => '0',
				],
			]
		);

		// Submission::count_by_form_ids — COUNT query for pagination.
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '2' );

		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$_GET = [];

		$output = $this->capture_render( 42 );

		$this->assertStringContainsString( 'Kontakt', $output );
		$this->assertStringContainsString( 'Bewerbung', $output );
	}

	// ------------------------------------------------------------------
	// render — status filter "new" returns unread
	// ------------------------------------------------------------------

	public function test_status_filter_new_shows_unread_only(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );
		$this->access_control->shouldReceive( 'can_view_form' )
			->with( 1, 1 )->andReturn( true );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		$form_row = [
			'id' => '1', 'title' => 'Kontakt', 'slug' => 'kontakt',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => 'Ja', 'consent_text_version' => '1',
			'consent_locale' => 'de_DE', 'recipient_email' => null,
			'encrypted_dek' => null, 'dek_iv' => null,
			'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
		];

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn(
			[ $form_row ],
			// Only unread submissions returned by DB.
			[
				[
					'id' => '50', 'form_id' => '1', 'submitted_at' => '2026-04-17 10:00:00',
					'is_read' => '0', 'expires_at' => null, 'consent_text_version' => null,
					'consent_timestamp' => null, 'email_lookup_hash' => null,
					'consent_locale' => null, 'is_restricted' => '0',
				],
			]
		);
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '1' );

		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$_GET = [ 'form_id' => '1', 'status' => 'new' ];

		$output = $this->capture_render( 1 );

		$this->assertStringContainsString( 'Neu', $output );
		$this->assertStringContainsString( 'Anzeigen', $output );
	}

	// ------------------------------------------------------------------
	// render — unread row has bold style
	// ------------------------------------------------------------------

	public function test_unread_submission_row_has_bold_font_weight(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );
		$this->access_control->shouldReceive( 'can_view_form' )
			->with( 1, 1 )->andReturn( true );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		$form_row = [
			'id' => '1', 'title' => 'Kontakt', 'slug' => 'kontakt',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => 'Ja', 'consent_text_version' => '1',
			'consent_locale' => 'de_DE', 'recipient_email' => null,
			'encrypted_dek' => null, 'dek_iv' => null,
			'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
		];

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn(
			[ $form_row ],
			[
				[
					'id' => '60', 'form_id' => '1', 'submitted_at' => '2026-04-17 10:00:00',
					'is_read' => '0', 'expires_at' => null, 'consent_text_version' => null,
					'consent_timestamp' => null, 'email_lookup_hash' => null,
					'consent_locale' => null, 'is_restricted' => '0',
				],
			]
		);
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '1' );

		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$_GET = [ 'form_id' => '1' ];

		$output = $this->capture_render( 1 );

		$this->assertStringContainsString( 'font-weight:600', $output );
	}

	// ------------------------------------------------------------------
	// render — view links point to correct detail URL
	// ------------------------------------------------------------------

	public function test_table_rows_have_correct_view_link(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );
		$this->access_control->shouldReceive( 'can_view_form' )
			->with( 1, 1 )->andReturn( true );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		$form_row = [
			'id' => '1', 'title' => 'Kontakt', 'slug' => 'kontakt',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => 'Ja', 'consent_text_version' => '1',
			'consent_locale' => 'de_DE', 'recipient_email' => null,
			'encrypted_dek' => null, 'dek_iv' => null,
			'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
		];

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn(
			[ $form_row ],
			[
				[
					'id' => '42', 'form_id' => '1', 'submitted_at' => '2026-04-17 10:00:00',
					'is_read' => '1', 'expires_at' => null, 'consent_text_version' => null,
					'consent_timestamp' => null, 'email_lookup_hash' => null,
					'consent_locale' => null, 'is_restricted' => '0',
				],
			]
		);
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '1' );

		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$_GET = [ 'form_id' => '1' ];

		$output = $this->capture_render( 1 );

		$this->assertStringContainsString( 'dsgvo-empfaenger/view/42/', $output );
		$this->assertStringContainsString( 'Anzeigen', $output );
	}

	// ------------------------------------------------------------------
	// render — filter reset link shows when filters active
	// ------------------------------------------------------------------

	public function test_filter_reset_link_shown_when_filters_active(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );
		$this->access_control->shouldReceive( 'can_view_form' )
			->with( 1, 1 )->andReturn( true );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		$form_row = [
			'id' => '1', 'title' => 'Kontakt', 'slug' => 'kontakt',
			'is_active' => '1', 'retention_days' => '90', 'legal_basis' => 'consent',
			'consent_text' => 'Ja', 'consent_text_version' => '1',
			'consent_locale' => 'de_DE', 'recipient_email' => null,
			'encrypted_dek' => null, 'dek_iv' => null,
			'created_at' => '2026-01-01 00:00:00', 'updated_at' => '2026-01-01 00:00:00',
		];

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [ $form_row ], [] );
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '0' );

		Functions\when( 'wp_date' )->justReturn( '17.04.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$_GET = [ 'form_id' => '1', 'status' => 'new' ];

		$output = $this->capture_render( 1 );

		$this->assertStringContainsString( 'Filter zuruecksetzen', $output );
	}

	public function test_filter_reset_link_hidden_when_no_filters(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );

		$_GET = [];

		$output = $this->capture_render( 1 );

		$this->assertStringNotContainsString( 'Filter zuruecksetzen', $output );
	}

	// ------------------------------------------------------------------
	// render — pagination info shows total count
	// ------------------------------------------------------------------

	public function test_render_shows_total_count_in_pagination(): void {
		$this->access_control->shouldReceive( 'is_supervisor' )
			->with( 1 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_admin' )
			->with( 1 )->andReturn( false );

		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 ); // audit
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		// One form, two submissions (less than PER_PAGE).
		$form_row = $this->make_form_row();

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )
			->andReturn(
				[ $form_row ],
				[
					$this->make_submission_row( array( 'id' => '100', 'submitted_at' => '2026-01-02 10:00:00', 'is_read' => '0' ) ),
					$this->make_submission_row( array( 'id' => '101', 'submitted_at' => '2026-01-01 10:00:00', 'is_read' => '1' ) ),
				]
			);

		// Submission::count_by_form_ids — COUNT query for pagination.
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( '2' );

		Functions\when( 'wp_date' )->justReturn( '01.01.2026 10:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$_GET = [];

		$output = $this->capture_render( 1 );

		// With 2 submissions < PER_PAGE, shows _n() count (not page/total).
		$this->assertStringContainsString( 'Einsendungen', $output );
	}

	// ------------------------------------------------------------------
	// Task #112: PER_PAGE constant is sane (no PHP_INT_MAX)
	// ------------------------------------------------------------------

	/**
	 * @test
	 * @performance-relevant Task #112 — Pagination uses sane limit, not PHP_INT_MAX
	 */
	public function test_per_page_constant_is_sane_limit(): void {
		// Verify via reflection that PER_PAGE is a reasonable number.
		$reflection = new \ReflectionClass( SubmissionListView::class );
		$constant   = $reflection->getConstant( 'PER_PAGE' );

		$this->assertIsInt( $constant );
		$this->assertGreaterThan( 0, $constant );
		$this->assertLessThanOrEqual( 100, $constant, 'PER_PAGE must not exceed 100 to prevent memory issues.' );
	}

	/**
	 * Builds a full form row used by list rendering tests, with per-case overrides.
	 *
	 * @param array<string, mixed> $overrides Row values to replace.
	 * @return array<string, mixed>
	 */
	private function make_form_row( array $overrides = array() ): array {
		return array_merge(
			array(
				'id'                   => '1',
				'title'                => 'Kontakt',
				'slug'                 => 'kontakt',
				'is_active'            => '1',
				'retention_days'       => '90',
				'legal_basis'          => 'consent',
				'consent_text'         => 'Ja',
				'consent_version'      => '1',
				'consent_locale'       => 'de_DE',
				'recipient_email'      => null,
				'encrypted_dek'        => null,
				'dek_iv'               => null,
				'deletion_pending'     => '0',
				'crypto_version'       => '0',
				'crypto_mac'           => null,
				'created_at'           => '2026-01-01 00:00:00',
				'updated_at'           => '2026-01-01 00:00:00',
			),
			$overrides
		);
	}

	/**
	 * Builds a complete list projection row so status/ID assertions remain local.
	 *
	 * @param array<string, mixed> $overrides Row values to replace.
	 * @return array<string, mixed>
	 */
	private function make_submission_row( array $overrides = array() ): array {
		return array_merge(
			array(
				'id'                    => '0',
				'form_id'               => '1',
				'submitted_at'          => '2026-01-01 10:00:00',
				'is_read'               => '0',
				'expires_at'            => null,
				'consent_text_version'  => null,
				'consent_timestamp'     => null,
				'email_lookup_hash'     => null,
				'consent_locale'        => null,
				'is_restricted'         => '0',
				'deletion_pending'      => '0',
				'form_deletion_pending' => '0',
				'processed_by'          => null,
				'processed_at'          => null,
			),
			$overrides
		);
	}

	/**
	 * Captures render output and closes every buffer opened by the capture, even when render throws.
	 */
	private function capture_render( int $user_id ): string {
		$initial_level = ob_get_level();
		ob_start();
		try {
			$this->view->render( $user_id );
			return (string) ob_get_contents();
		} finally {
			while ( ob_get_level() > $initial_level ) {
				ob_end_clean();
			}
		}
	}
}
