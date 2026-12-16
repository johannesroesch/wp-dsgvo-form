<?php
/**
 * Unit tests for SubmissionListTable — bulk delete is_restricted guard (LEGAL-F01).
 *
 * Tests that Art. 18 DSGVO restricted submissions are silently skipped
 * during bulk-delete, while unrestricted submissions are deleted normally.
 *
 * @package WpDsgvoForm\Tests\Unit\Admin
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Admin;

use WpDsgvoForm\Admin\SubmissionListTable;
use WpDsgvoForm\Api\SubmissionDeleter;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for SubmissionListTable bulk-delete: is_restricted guard
 * silently skips restricted submissions per Art. 18 DSGVO.
 *
 * Security: LEGAL-F01 / SEC-DSGVO-13 (Art. 18 DSGVO deletion protection).
 */
class SubmissionListTableTest extends TestCase {

	private SubmissionDeleter $deleter;
	private AuditLogger $audit_logger;
	private object $wpdb;

	protected function setUp(): void {
		parent::setUp();

		$this->deleter      = Mockery::mock( SubmissionDeleter::class );
		$this->audit_logger = Mockery::mock( AuditLogger::class );

		$this->wpdb         = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix = 'wp_';
		$this->wpdb->insert_id  = 0;
		$this->wpdb->last_error = '';
		$GLOBALS['wpdb']    = $this->wpdb;

		// Common WP function stubs.
		Functions\stubs(
			[
				'esc_html'   => function ( string $text ): string {
					return $text;
				},
				'esc_html__' => function ( string $text, string $domain = '' ): string {
					return $text;
				},
				'esc_attr__' => function ( string $text, string $domain = '' ): string {
					$this->assertSame( 'wp-dsgvo-form', $domain );
					return $text;
				},
				'__'         => function ( string $text, string $domain = '' ): string {
					return $text;
				},
			]
		);
		}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		$_GET     = [];
		$_POST    = [];
		$_REQUEST = [];
		parent::tearDown();
	}

	// ------------------------------------------------------------------
	// Helpers
	// ------------------------------------------------------------------

	/**
	 * Creates a SubmissionListTable instance with necessary WP function mocks.
	 */
	private function create_table( bool $pending_view = false ): SubmissionListTable {
		// Constructor calls absint() for filter_form_id.
		Functions\when( 'absint' )->alias( function ( $val ) {
			return abs( (int) $val );
		} );

		$_GET['form_id'] = '0';

		$table = new class( $this->deleter, $this->audit_logger ) extends SubmissionListTable {
			protected function row_actions( $actions, $always_visible = false ) {
				return empty( $actions ) ? '' : '<div class="row-actions">' . implode( ' | ', $actions ) . '</div>';
			}
		};

		if ( $pending_view ) {
			$filter = new \ReflectionProperty( SubmissionListTable::class, 'filter_deletion_pending' );
			$filter->setAccessible( true );
			$filter->setValue( $table, true );
		}

		return $table;
	}

	/**
	 * Invokes the private process_bulk_action() method via Reflection.
	 */
	private function invoke_process_bulk_action( SubmissionListTable $table ): void {
		$method = new \ReflectionMethod( SubmissionListTable::class, 'process_bulk_action' );
		$method->setAccessible( true );
		$method->invoke( $table );
	}

	public function test_pending_filter_requires_an_explicit_sanitized_scalar(): void {
		$_GET['deletion_pending'] = '1';
		Functions\expect( 'wp_unslash' )->once()->with( '1' )->andReturn( '1' );
		Functions\expect( 'sanitize_key' )->once()->with( '1' )->andReturn( '1' );

		$table  = $this->create_table();
		$filter = new \ReflectionProperty( SubmissionListTable::class, 'filter_deletion_pending' );
		$this->assertTrue( $filter->getValue( $table ) );
	}

	public function test_pending_filter_rejects_array_input_before_sanitization(): void {
		$_GET['deletion_pending'] = array( '1' );
		Functions\expect( 'wp_unslash' )->never();
		Functions\expect( 'sanitize_key' )->never();

		$table  = $this->create_table();
		$filter = new \ReflectionProperty( SubmissionListTable::class, 'filter_deletion_pending' );
		$this->assertFalse( $filter->getValue( $table ) );
	}

	/**
	 * @dataProvider normal_list_modes
	 */
	public function test_normal_list_is_not_replaced_by_pending_only_mode( bool $pending_view, bool $can_delete ): void {
		$table  = $this->create_table( $pending_view );
		$filter = new \ReflectionProperty( SubmissionListTable::class, 'filter_form_id' );
		$filter->setValue( $table, 10 );
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( $can_delete );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		$this->wpdb->shouldReceive( 'prepare' )->twice()->andReturnUsing( static fn ( string $sql, ...$args ): string => $sql );
		$this->wpdb->shouldReceive( 'get_var' )->once()->andReturnUsing(
			function ( string $sql ): string {
				$this->assertStringContainsString( 's.deletion_pending = %d AND f.deletion_pending = %d', $sql );
				$this->assertStringNotContainsString( '(s.deletion_pending = %d OR', $sql );
				return '1';
			}
		);
		$this->wpdb->shouldReceive( 'get_results' )->once()->andReturnUsing(
			function ( string $sql ): array {
				$this->assertStringContainsString( 's.submitted_at', $sql );
				$this->assertStringContainsString( 's.deletion_pending = %d AND f.deletion_pending = %d', $sql );
				$this->assertStringNotContainsString( '(s.deletion_pending = %d OR', $sql );
				$this->assertStringNotContainsString( 'encrypted_data', $sql );
				return array( array( 'id' => '42', 'form_id' => '10', 'is_restricted' => '0', 'deletion_pending' => '0', 'form_deletion_pending' => '0' ) );
			}
		);

		$table->prepare_items();
		$this->assertCount( 1, $table->items );
		$this->assertSame( 42, $table->items[0]->id );
		$this->assertFalse( $table->items[0]->deletion_pending );
	}

	public static function normal_list_modes(): array {
		return array(
			'administrator default' => array( false, true ),
			'pending request without deletion permission' => array( true, false ),
		);
	}

	/**
	 * @dataProvider pending_filter_display_modes
	 */
	public function test_pending_filter_has_a_label_and_requires_deletion_permission( bool $pending_view, bool $can_delete ): void {
		$table = $this->create_table( $pending_view );
		$forms = new \ReflectionProperty( SubmissionListTable::class, 'cached_forms' );
		$forms->setValue( $table, array() );
		Functions\when( 'current_user_can' )->justReturn( $can_delete );
		Functions\when( 'esc_html_e' )->alias(
			static function ( string $text, string $domain ): void {
				echo htmlspecialchars( $text, ENT_QUOTES, 'UTF-8' );
			}
		);
		Functions\when( 'selected' )->alias(
			static function ( $selected, $current = true, bool $display = true ): string {
				$result = (string) $selected === (string) $current ? " selected='selected'" : '';
				if ( $display ) {
					echo $result;
				}
				return $result;
			}
		);
		Functions\when( 'submit_button' )->justReturn( null );

		$render = new \ReflectionMethod( SubmissionListTable::class, 'extra_tablenav' );
		ob_start();
		try {
			$render->invoke( $table, 'top' );
			$output = (string) ob_get_contents();
		} finally {
			ob_end_clean();
		}

		if ( ! $can_delete ) {
			$this->assertStringNotContainsString( 'name="deletion_pending"', $output );
			return;
		}
		$this->assertStringContainsString( '<label for="filter-by-deletion" class="screen-reader-text">Löschstatus</label>', $output );
		$this->assertStringContainsString( '<select name="deletion_pending" id="filter-by-deletion">', $output );
		$this->assertStringContainsString( 'Normale Einsendungen', $output );
		$this->assertStringContainsString( 'Löschung ausstehend', $output );
		$selected_value = $pending_view ? '1' : '';
		$this->assertMatchesRegularExpression( '/<option value="' . $selected_value . '"\s+selected=[\'"]selected[\'"]>/', $output );
	}

	public static function pending_filter_display_modes(): array {
		return array(
			'normal view' => array( false, true ),
			'pending view' => array( true, true ),
			'no deletion permission' => array( true, false ),
		);
	}

	/**
	 * Creates a fake submission row.
	 */
	private function make_submission_row( array $overrides = [] ): array {
		return array_merge(
			[
				'id'                   => '1',
				'form_id'              => '10',
				'encrypted_data'       => 'encrypted_blob',
				'iv'                   => 'iv_value',
				'auth_tag'             => 'tag_value',
				'submitted_at'         => '2026-01-01 12:00:00',
				'is_read'              => '0',
				'expires_at'           => '2026-07-01 12:00:00',
				'consent_text_version' => '1',
				'consent_timestamp'    => '2026-01-01 12:00:00',
				'email_lookup_hash'    => null,
				'consent_locale'       => null,
				'is_restricted'        => '0',
			],
			$overrides
		);
	}

	/**
	 * @test
	 */
	public function test_processed_status_precedes_read_state_and_keeps_restriction_separate(): void {
		$table      = $this->create_table();
		$submission = new Submission();
		$submission->processed_by = 17;
		$submission->processed_at = '2026-12-11 09:30:00';
		$submission->is_read       = false;
		$submission->is_restricted = true;

		$method = new \ReflectionMethod( SubmissionListTable::class, 'column_is_read' );
		$method->setAccessible( true );
		$output = $method->invoke( $table, $submission );

		$this->assertStringContainsString( 'Bearbeitet', $output );
		$this->assertStringContainsString( 'Gesperrt (Art. 18)', $output );
		$this->assertStringNotContainsString( 'Ungelesen', $output );
		$this->assertStringNotContainsString( 'Gelesen', $output );
	}

	/**
	 * @test
	 * Child-pending rows expose only an explicit pending status and a delete-capable retry action.
	 */
	public function test_pending_child_row_is_redacted_and_retry_requires_delete_capability(): void {
		$table = $this->create_table();
		$submission = $this->make_pending_submission(
			array(
				'deletion_pending'      => true,
				'form_deletion_pending' => false,
			)
		);
		$this->wpdb->shouldReceive( 'prepare' )->twice()->andReturn( 'ACCESS_STATE' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->with( 'ACCESS_STATE', 'ARRAY_A' )->andReturn(
			array(
				'form_id'                     => 10,
				'is_restricted'               => 0,
				'submission_deletion_pending' => 1,
				'form_deletion_pending'       => 0,
			)
		);
		Functions\when( 'user_can' )->alias(
			static fn ( int $user_id, string $cap ): bool => 'dsgvo_form_delete_submissions' === $cap
		);
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		Functions\when( 'admin_url' )->alias( static fn ( string $path ): string => 'https://example.test/wp-admin/' . $path );
		Functions\when( 'wp_nonce_url' )->alias( static fn ( string $url, string $action ): string => $url . '&_wpnonce=fixture' );
		Functions\when( 'esc_url' )->returnArg();
		Functions\when( 'esc_js' )->returnArg();
		$this->assertTrue( ( new \WpDsgvoForm\Auth\AccessControl() )->can_retry_pending_deletion( 7, 42 ) );

		$id_output     = $this->invoke_column( $table, 'column_id', $submission );
		$status_output = $this->invoke_column( $table, 'column_is_read', $submission );
		$form_output   = $this->invoke_column( $table, 'column_form_title', $submission );
		$date_output   = $this->invoke_column( $table, 'column_submitted_at', $submission );
		$expiry_output = $this->invoke_column( $table, 'column_expires_at', $submission );

		$this->assertStringContainsString( '#42', $id_output );
		$this->assertStringNotContainsString( 'action=view', $id_output );
		$this->assertStringContainsString( 'action=delete', $id_output );
		$this->assertStringContainsString( 'Löschung ausstehend', $status_output );
		$this->assertSame( '&mdash;', $form_output );
		$this->assertSame( '&mdash;', $date_output );
		$this->assertStringContainsString( 'Kein Ablauf', $expiry_output );
		$this->assertStringNotContainsString( 'private@example.test', $id_output . $status_output . $form_output . $date_output . $expiry_output );
		$this->assertStringNotContainsString( 'secret-encrypted-payload', $id_output . $status_output . $form_output . $date_output . $expiry_output );
	}

	/**
	 * @test
	 * Parent-form pending rows remain redacted, carry explicit pending status, and cannot be retried.
	 */
	public function test_pending_parent_form_row_is_redacted_and_has_no_retry_action(): void {
		$table = $this->create_table();
		$submission = $this->make_pending_submission(
			array(
				'deletion_pending'      => false,
				'form_deletion_pending' => true,
			)
		);
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'admin_url' )->alias( static fn ( string $path ): string => 'https://example.test/wp-admin/' . $path );
		Functions\when( 'esc_url' )->returnArg();

		$id_output     = $this->invoke_column( $table, 'column_id', $submission );
		$status_output = $this->invoke_column( $table, 'column_is_read', $submission );
		$form_output   = $this->invoke_column( $table, 'column_form_title', $submission );
		$date_output   = $this->invoke_column( $table, 'column_submitted_at', $submission );
		$expiry_output = $this->invoke_column( $table, 'column_expires_at', $submission );

		$this->assertStringContainsString( '#42', $id_output );
		$this->assertStringNotContainsString( 'action=view', $id_output );
		$this->assertStringNotContainsString( 'action=delete', $id_output );
		$this->assertStringContainsString( 'Löschung ausstehend', $status_output );
		$this->assertSame( '&mdash;', $form_output );
		$this->assertSame( '&mdash;', $date_output );
		$this->assertStringContainsString( 'Kein Ablauf', $expiry_output );
		$this->assertStringNotContainsString( 'private@example.test', $id_output . $status_output . $form_output . $date_output . $expiry_output );
		$this->assertStringNotContainsString( 'secret-encrypted-payload', $id_output . $status_output . $form_output . $date_output . $expiry_output );
	}

	/**
	 * @test
	 * A child-pending row exposes the retry link only to users with deletion capability.
	 */
	public function test_pending_child_row_has_no_retry_action_without_delete_capability(): void {
		$table      = $this->create_table();
		$submission = $this->make_pending_submission( array( 'deletion_pending' => true ) );
		Functions\when( 'user_can' )->justReturn( false );
		Functions\when( 'current_user_can' )->justReturn( false );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );

		$id_output     = $this->invoke_column( $table, 'column_id', $submission );
		$status_output = $this->invoke_column( $table, 'column_is_read', $submission );

		$this->assertStringContainsString( '#42', $id_output );
		$this->assertStringNotContainsString( 'action=delete', $id_output );
		$this->assertStringNotContainsString( 'action=view', $id_output );
		$this->assertStringContainsString( 'Löschung ausstehend', $status_output );
		$this->assertStringNotContainsString( 'private@example.test', $id_output . $status_output );
		$this->assertStringNotContainsString( 'secret-encrypted-payload', $id_output . $status_output );
	}

	/**
	 * @test
	 * Nonpending row IDs retain the normal view action.
	 */
	public function test_nonpending_id_column_keeps_view_link(): void {
		$table      = $this->create_table();
		$submission = $this->make_pending_submission(
			array( 'deletion_pending' => false, 'form_deletion_pending' => false )
		);
		Functions\when( 'current_user_can' )->justReturn( false );
		Functions\when( 'admin_url' )->alias( static fn ( string $path ): string => 'https://example.test/wp-admin/' . $path );
		Functions\when( 'esc_url' )->returnArg();

		$output = $this->invoke_column( $table, 'column_id', $submission );

		$this->assertStringContainsString( 'action=view&submission_id=42', $output );
		$this->assertStringContainsString( 'Anzeigen', $output );
		$this->assertStringNotContainsString( 'action=delete', $output );
	}

	/**
	 * @test
	 * The filtered admin list queries pending metadata only; encrypted payload columns are never selected.
	 */
	public function test_filtered_admin_pending_list_uses_metadata_only_queries(): void {
		$table = $this->create_table( true );
		$filter = new \ReflectionProperty( SubmissionListTable::class, 'filter_form_id' );
		$filter->setAccessible( true );
		$filter->setValue( $table, 10 );
		$_REQUEST = array();
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );

		$wpdb = $this->wpdb;
		$wpdb->shouldReceive( 'prepare' )->andReturnUsing( static fn ( string $sql, ...$args ): string => $sql );
		$wpdb->shouldReceive( 'get_var' )->once()->andReturnUsing(
			function ( string $sql ): string {
				$this->assertStringContainsString( 'COUNT(*)', $sql );
				$this->assertStringContainsString( 's.deletion_pending', $sql );
				$this->assertStringContainsString( 'f.deletion_pending', $sql );
				return '1';
			}
		);
		$wpdb->shouldReceive( 'get_results' )->once()->andReturnUsing(
			function ( string $sql ): array {
				$this->assertStringContainsString( 's.deletion_pending', $sql );
				$this->assertStringContainsString( 'f.deletion_pending', $sql );
				$this->assertStringContainsString( 'form_deletion_pending', $sql );
				$this->assertStringNotContainsString( 'encrypted_data', $sql );
				$this->assertStringNotContainsString( 'auth_tag', $sql );
				$this->assertStringNotContainsString( 'private@example.test', $sql );
				return array(
					array(
						'id' => '42', 'form_id' => '10', 'is_restricted' => '0',
						'deletion_pending' => '1', 'form_deletion_pending' => '0',
						'processed_by' => null, 'processed_at' => null,
					)
				);
			}
		);

		$table->prepare_items();

		$this->assertCount( 1, $table->items );
		$this->assertTrue( $table->items[0]->deletion_pending );
		$this->assertFalse( $table->items[0]->form_deletion_pending );
	}

	/**
	 * @test
	 * The all-forms admin path also uses pending-aware metadata-only list and count queries.
	 */
	public function test_all_forms_admin_pending_list_uses_metadata_only_queries(): void {
		$table = $this->create_table( true );
		$_REQUEST = array();
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		$forms = array(
			array( 'id' => '10', 'title' => 'Form A', 'slug' => 'form-a', 'deletion_pending' => '0', 'crypto_version' => '0', 'crypto_mac' => null ),
			array( 'id' => '11', 'title' => 'Form B', 'slug' => 'form-b', 'deletion_pending' => '0', 'crypto_version' => '0', 'crypto_mac' => null ),
		);
		$list_row_calls = 0;
		$wpdb = $this->wpdb;
		$wpdb->shouldReceive( 'prepare' )->andReturnUsing( static fn ( string $sql, ...$args ): string => $sql );
		$wpdb->shouldReceive( 'get_results' )->times( 3 )->andReturnUsing(
			function ( string $sql ) use ( $forms, &$list_row_calls ): array {
				if ( str_contains( $sql, 'dsgvo_forms' ) && ! str_contains( $sql, 'dsgvo_submissions' ) ) {
					return $forms;
				}
				++$list_row_calls;
				$this->assertStringContainsString( 's.deletion_pending', $sql );
				$this->assertStringContainsString( 'f.deletion_pending', $sql );
				$this->assertStringContainsString( 'form_deletion_pending', $sql );
				$this->assertStringNotContainsString( 'encrypted_data', $sql );
				$this->assertStringNotContainsString( 'auth_tag', $sql );
				return array(
					array(
						'id' => (string) ( 40 + $list_row_calls ), 'form_id' => (string) ( 9 + $list_row_calls ),
						'is_restricted' => '0', 'deletion_pending' => '1',
						'form_deletion_pending' => 0, 'crypto_version' => 0, 'crypto_mac' => 'header-mac',
					)
				);
			}
		);
		$wpdb->shouldReceive( 'get_var' )->twice()->andReturnUsing(
			function ( string $sql ): string {
				$this->assertStringContainsString( 'COUNT(*)', $sql );
				$this->assertStringContainsString( 's.deletion_pending', $sql );
				$this->assertStringContainsString( 'f.deletion_pending', $sql );
				return '1';
			}
		);

		$table->prepare_items();

		$this->assertSame( 2, $list_row_calls );
		$this->assertCount( 2, $table->items );
		$this->assertTrue( $table->items[0]->deletion_pending );
		$this->assertTrue( $table->items[1]->deletion_pending );
	}

	/**
	 * Builds an inert submission fixture for row-column tests.
	 *
	 * @param array<string, mixed> $overrides Field overrides.
	 */
	private function make_pending_submission( array $overrides = array() ): Submission {
		$data = array_merge(
			array(
				'id'                   => 42,
				'form_id'              => 10,
				'encrypted_data'       => 'secret-encrypted-payload',
				'iv'                   => 'iv',
				'auth_tag'             => 'tag',
				'submitted_at'         => '2026-01-01 12:00:00',
				'is_read'              => false,
				'expires_at'           => '2026-07-01 12:00:00',
				'consent_text_version' => null,
				'consent_timestamp'    => null,
				'email_lookup_hash'    => null,
				'consent_locale'       => null,
				'is_restricted'        => false,
				'deletion_pending'     => true,
				'form_deletion_pending' => false,
				'crypto_version'       => 0,
				'crypto_mac'           => 'fixture-mac',
			),
			$overrides
		);
		$submission = new Submission();
		foreach ( $data as $property => $value ) {
			$submission->{$property} = $value;
		}
		return $submission;
	}

	/** Invokes a protected row column renderer. */
	private function invoke_column( SubmissionListTable $table, string $method_name, Submission $submission ): string {
		$method = new \ReflectionMethod( SubmissionListTable::class, $method_name );
		$method->setAccessible( true );
		return $method->invoke( $table, $submission );
	}

	/**
	 * Creates the joined child/parent access state used by deletion operations.
	 */
	private function access_state( int $form_id, bool $restricted = false, bool $child_pending = false, bool $form_pending = false ): array {
		return array(
			'form_id'                     => $form_id,
			'is_restricted'               => (int) $restricted,
			'submission_deletion_pending' => (int) $child_pending,
			'form_deletion_pending'       => (int) $form_pending,
		);
	}

	/**
	 * Sets up $_REQUEST and $_POST for a bulk-delete action.
	 *
	 * @param int[] $submission_ids IDs to include in bulk action.
	 */
	private function setup_bulk_delete( array $submission_ids ): void {
		$_REQUEST['action'] = 'delete';
		$_POST['submission_ids'] = array_map( 'strval', $submission_ids );

		Functions\when( 'check_admin_referer' )->justReturn( 1 );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );

		// Make AccessControl::can_view_submission return true (admin path).
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( true );
	}

	// ------------------------------------------------------------------
	// LEGAL-F01: Bulk delete skips restricted submissions
	// ------------------------------------------------------------------

	public function test_bulk_delete_skips_restricted_submission(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( [ 42 ] );

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->andReturn( $this->access_state( 10, true ) );

		// Deleter and audit logger must NOT be called for restricted submissions.
		$this->deleter->shouldNotReceive( 'delete' );
		$this->audit_logger->shouldNotReceive( 'require_log' );

		$this->invoke_process_bulk_action( $table );

		// Mockery will verify shouldNotReceive in tearDown.
		$this->assertTrue( true );
	}

	// ------------------------------------------------------------------
	// Bulk delete proceeds for unrestricted submissions
	// ------------------------------------------------------------------

	public function test_bulk_delete_deletes_unrestricted_submission(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( [ 42 ] );

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->andReturn( $this->access_state( 10 ) );

		// Audit logger and deleter should be called for unrestricted submission.
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 7, 'delete_intent', 42, 10 )
			->andReturnNull();

		$this->deleter->shouldReceive( 'delete' )
			->once()
			->with( 42 )
			->andReturn( true );

		$this->invoke_process_bulk_action( $table );
	}

	// ------------------------------------------------------------------
	// Bulk delete with mix: deletes unrestricted, skips restricted
	// ------------------------------------------------------------------

	public function test_bulk_delete_mixed_restricted_and_unrestricted(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( [ 10, 20, 30 ] );

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->andReturn( $this->access_state( 5 ), $this->access_state( 5, true ), $this->access_state( 8 ) );

		// Only unrestricted submissions (10 and 30) should be deleted.
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 7, 'delete_intent', 10, 5 )
			->andReturnNull();
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()
			->with( 7, 'delete_intent', 30, 8 )
			->andReturnNull();

		$this->deleter->shouldReceive( 'delete' )
			->once()
			->with( 10 )
			->andReturn( true );
		$this->deleter->shouldReceive( 'delete' )
			->once()
			->with( 30 )
			->andReturn( true );

		$this->invoke_process_bulk_action( $table );
	}

	/**
	 * @test
	 * Pending retry is available for a delete-capable actor only while the child is pending and the form is not.
	 */
	public function test_bulk_delete_retries_child_pending_row_with_retry_audit(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( array( 42 ) );
		$state = $this->access_state( 10, false, true, false );
		$this->wpdb->shouldReceive( 'prepare' )->twice()->andReturn( 'STATE' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->with( 'STATE', ARRAY_A )->andReturn( $state, $state );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'deletion_retry', 42, 10 )->andReturnNull();
		$this->deleter->shouldReceive( 'delete' )->once()->with( 42 )->andReturn( true );

		$this->invoke_process_bulk_action( $table );
	}

	/**
	 * @test
	 * A pending parent form cannot be retried by presenting a child-pending delete action.
	 */
	public function test_bulk_delete_does_not_retry_pending_parent_form(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( array( 42 ) );
		$state = $this->access_state( 10, false, false, true );
		$this->wpdb->shouldReceive( 'prepare' )->twice()->andReturn( 'STATE' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->with( 'STATE', ARRAY_A )->andReturn( $state, $state );
		$this->audit_logger->shouldNotReceive( 'require_log' );
		$this->deleter->shouldNotReceive( 'delete' );

		$this->invoke_process_bulk_action( $table );
	}

	/**
	 * @test
	 * A required audit failure prevents the coordinator retry/deletion call.
	 */
	public function test_bulk_delete_audit_failure_stops_before_deleter(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( array( 42 ) );
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'STATE' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->with( 'STATE', ARRAY_A )->andReturn( $this->access_state( 10 ) );
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()->with( 7, 'delete_intent', 42, 10 )->andThrow( new AuditException( 'audit unavailable' ) );
		$this->deleter->shouldNotReceive( 'delete' );
		$notice = null;
		Functions\when( 'add_settings_error' )->alias(
			static function ( string $setting, string $code, string $message, string $type ) use ( &$notice ): void {
				$notice = array( $code, $message, $type );
			}
		);

		$this->invoke_process_bulk_action( $table );

		$this->assertSame( 'submission_audit_failed', $notice[0] );
		$this->assertSame( 'error', $notice[2] );
	}

	/**
	 * @test
	 * Coordinator failure reports an error, never a successful delete state.
	 */
	public function test_bulk_delete_deleter_failure_reports_only_error(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( array( 42 ) );
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'STATE' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->with( 'STATE', ARRAY_A )->andReturn( $this->access_state( 10 ) );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'delete_intent', 42, 10 )->andReturnNull();
		$this->deleter->shouldReceive( 'delete' )->once()->with( 42 )->andReturn( false );
		$notice = null;
		Functions\when( 'add_settings_error' )->alias(
			static function ( string $setting, string $code, string $message, string $type ) use ( &$notice ): void {
				$notice = array( $code, $message, $type );
			}
		);

		$this->invoke_process_bulk_action( $table );

		$this->assertSame( 'submission_delete_failed', $notice[0] );
		$this->assertSame( 'error', $notice[2] );
		$this->assertSame( 'Eine Einsendung konnte nicht geloescht werden.', $notice[1] );
		$this->assertNotSame( 'submission_deleted', $notice[0] );
	}

	// ------------------------------------------------------------------
	// Bulk delete skips submission ID 0
	// ------------------------------------------------------------------

	public function test_bulk_delete_skips_zero_id(): void {
		$table = $this->create_table();
		$this->setup_bulk_delete( [ 0 ] );

		// Neither Submission::find nor deleter should be called for ID 0.
		$this->wpdb->shouldNotReceive( 'get_row' );
		$this->deleter->shouldNotReceive( 'delete' );
		$this->audit_logger->shouldNotReceive( 'require_log' );

		$this->invoke_process_bulk_action( $table );

		$this->assertTrue( true );
	}

	// ------------------------------------------------------------------
	// Bulk mark_read does NOT trigger delete
	// ------------------------------------------------------------------

	public function test_bulk_mark_read_does_not_delete(): void {
		$table = $this->create_table();

		$_REQUEST['action'] = 'mark_read';
		$_POST['submission_ids'] = [ '42' ];

		Functions\when( 'check_admin_referer' )->justReturn( 1 );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( true );

		// Access and mark-read preflights both read the joined child/form state.
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->andReturn( $this->access_state( 10 ), $this->access_state( 10 ) );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 7, 'view', 42, 10 )->andReturnNull();
		$this->wpdb->shouldReceive( 'query' )->once()->andReturn( 1 );

		// Deleter should NOT be called for mark_read action.
		$this->deleter->shouldNotReceive( 'delete' );

		$this->invoke_process_bulk_action( $table );

		$this->assertTrue( true );
	}

	/**
	 * @test
	 * A parent pending transition between authorization and update prevents bulk mark-read mutation.
	 */
	public function test_bulk_mark_read_rechecks_parent_pending_state_before_update(): void {
		$table = $this->create_table();
		$_REQUEST['action'] = 'mark_read';
		$_POST['submission_ids'] = array( '42' );
		Functions\when( 'check_admin_referer' )->justReturn( 1 );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( true );
		$this->wpdb->shouldReceive( 'prepare' )->twice()->andReturn( 'STATE' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->with( 'STATE', ARRAY_A )->andReturn(
			$this->access_state( 10 ),
			$this->access_state( 10, false, false, true )
		);
		$this->audit_logger->shouldNotReceive( 'require_log' );
		$this->wpdb->shouldNotReceive( 'query' );
		$this->deleter->shouldNotReceive( 'delete' );

		$this->invoke_process_bulk_action( $table );
	}

	/**
	 * @test
	 * A mark-read audit exception prevents the joined is_read update.
	 */
	public function test_bulk_mark_read_audit_failure_does_not_mutate_read_state(): void {
		$table = $this->create_table();
		$_REQUEST['action'] = 'mark_read';
		$_POST['submission_ids'] = array( '42' );
		Functions\when( 'check_admin_referer' )->justReturn( 1 );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( true );
		$this->wpdb->shouldReceive( 'prepare' )->twice()->andReturn( 'STATE' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->with( 'STATE', ARRAY_A )->andReturn( $this->access_state( 10 ), $this->access_state( 10 ) );
		$this->audit_logger->shouldReceive( 'require_log' )
			->once()->with( 7, 'view', 42, 10 )->andThrow( new AuditException( 'audit unavailable' ) );
		$this->wpdb->shouldNotReceive( 'query' );
		$notice = null;
		Functions\when( 'add_settings_error' )->alias(
			static function ( string $setting, string $code, string $message, string $type ) use ( &$notice ): void {
				$notice = array( $code, $message, $type );
			}
		);

		$this->invoke_process_bulk_action( $table );

		$this->assertSame( 'submission_audit_failed', $notice[0] );
		$this->assertSame( 'error', $notice[2] );
	}

	// ------------------------------------------------------------------
	// No action when no bulk action selected
	// ------------------------------------------------------------------

	public function test_no_action_when_no_bulk_action_selected(): void {
		$table = $this->create_table();

		// No $_REQUEST['action'] set.
		$_REQUEST = [];

		$this->deleter->shouldNotReceive( 'delete' );
		$this->audit_logger->shouldNotReceive( 'require_log' );

		$this->invoke_process_bulk_action( $table );

		$this->assertTrue( true );
	}
}
