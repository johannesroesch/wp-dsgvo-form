<?php
/**
 * Unit tests for SubmissionDetailView.
 *
 * @package WpDsgvoForm\Tests\Unit\Recipient
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Recipient;

use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Field;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Recipient\RecipientPage;
use WpDsgvoForm\Recipient\SubmissionDetailView;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;

/**
 * Tests for SubmissionDetailView: IDOR protection, error rendering,
 * restrict/unrestrict actions, audit logging, and mark-as-read.
 */
class SubmissionDetailViewTest extends TestCase {

	private AccessControl $access_control;
	private EncryptionService $encryption;
	private AuditLogger $audit_logger;
	private SubmissionDetailView $view;
	private object $wpdb;
	private array $original_post = array();
	private ?string $original_request_method = null;

	protected function setUp(): void {
		parent::setUp();
		$this->original_post = $_POST;
		$this->original_request_method = $_SERVER['REQUEST_METHOD'] ?? null;

		$this->access_control = Mockery::mock( AccessControl::class );
		$this->access_control->shouldReceive( 'can_view_submission' )->byDefault()->andReturn( true );
		$this->access_control->shouldReceive( 'is_supervisor' )->byDefault()->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )->byDefault()->andReturn( false );
		$this->access_control->shouldReceive( 'is_submission_deletion_pending' )->byDefault()->andReturn( false );
		$this->encryption     = Mockery::mock( EncryptionService::class );
		$this->audit_logger   = Mockery::mock( AuditLogger::class );
		$this->audit_logger->shouldReceive( 'require_log' )->byDefault()->andReturnNull();
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_user_can' )->justReturn( false );
		$this->view           = new SubmissionDetailView( $this->access_control, $this->encryption, $this->audit_logger );

		$this->wpdb         = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix = 'wp_';
		$this->wpdb->insert_id  = 0;
		$this->wpdb->last_error = '';
		$GLOBALS['wpdb']    = $this->wpdb;

		// Common WP function stubs for output rendering.
		Functions\stubs(
			[
				'esc_html'      => function ( string $text ): string {
					return $text;
				},
				'esc_html__'    => function ( string $text, string $domain = '' ): string {
					return $text;
				},
				'esc_html_e'    => function ( string $text, string $domain = '' ): void {
					echo $text;
				},
				'esc_url'       => function ( string $url ): string {
					return $url;
				},
				'esc_attr'      => function ( string $text ): string {
					return $text;
				},
				'esc_attr__'    => function ( string $text, string $domain = '' ): string {
					return $text;
				},
				'wp_nonce_field' => function ( string $action ): void {
					echo '<input type="hidden" data-nonce-action="' . esc_attr( $action ) . '">';
				},
				'__'            => function ( string $text, string $domain = '' ): string {
					return $text;
				},
				'home_url'      => function ( string $path = '' ): string {
					return 'https://example.com' . $path;
				},
				'wp_unslash'    => function ( $value ) {
					return $value;
				},
				'get_transient' => false,
				'set_transient' => true,
			]
		);
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		$_GET = [];
		$_POST = $this->original_post;
		if ( null === $this->original_request_method ) {
			unset( $_SERVER['REQUEST_METHOD'] );
		} else {
			$_SERVER['REQUEST_METHOD'] = $this->original_request_method;
		}
		parent::tearDown();
	}

	// ------------------------------------------------------------------
	// render — zero submission ID
	// ------------------------------------------------------------------

	public function test_render_shows_error_for_zero_submission_id(): void {
		ob_start();
		$this->view->render( 1, 0 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Keine Einsendung angegeben.', $output );
		$this->assertStringContainsString( 'dsgvo-empfaenger', $output ); // back link
	}

	// ------------------------------------------------------------------
	// render — IDOR protection (SEC-AUTH-14)
	// ------------------------------------------------------------------

	public function test_render_shows_error_when_idor_check_fails(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 42, 5 )
			->andReturn( false );

		ob_start();
		$this->view->render( 42, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'keine Berechtigung', $output );
		$this->assertStringNotContainsString( 'scope="row"', $output );
	}

	// ------------------------------------------------------------------
	// render — submission not found
	// ------------------------------------------------------------------

	public function test_render_shows_error_when_submission_not_found(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 999 )
			->andReturn( true );

		// Submission::find(999) returns null.
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->andReturn( null );

		// handle_actions needs no GET params.
		$_GET = [];

		Functions\when( 'sanitize_text_field' )->returnArg();

		ob_start();
		$this->view->render( 1, 999 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Einsendung nicht gefunden.', $output );
	}

	// ------------------------------------------------------------------
	// render — form not found
	// ------------------------------------------------------------------

	public function test_render_shows_error_when_form_not_found(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 10 )
			->andReturn( true );

		$_GET = [];
		Functions\when( 'sanitize_text_field' )->returnArg();

		// Submission::find(10) returns a submission.
		$sub_row = $this->make_submission_row( [ 'id' => '10', 'form_id' => '99' ] );
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->andReturn( $sub_row, null ); // first call for Submission, second for Form.

		// AuditLogger::log needs wpdb for insert.
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );

		// mark_as_read needs wpdb->update.
		$this->wpdb->shouldReceive( 'update' )->andReturn( 1 );

		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_unslash' )->returnArg();

		ob_start();
		$this->view->render( 1, 10 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Formular nicht gefunden', $output );
	}

	// ------------------------------------------------------------------
	// handle_actions — restrict with valid nonce
	// ------------------------------------------------------------------

	public function test_handle_actions_restrict_with_valid_nonce(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 1 )->andReturn( true );

		$_GET = [
			'do'       => 'restrict',
			'_wpnonce' => 'valid_nonce',
		];

		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\expect( 'wp_verify_nonce' )->once()->with( 'valid_nonce', 'dsgvo_recipient_action_5' )->andReturn( 1 );
		Functions\when( 'current_user_can' )->justReturn( true );

		$this->audit_logger->shouldReceive( 'set_submission_restricted' )->once()->with( 1, 5, true )->andReturn( true );

		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		// Submission::find calls (handle_actions calls find, then render calls find).
		$sub_row = $this->make_submission_row( [
			'id'            => '5',
			'form_id'       => '10',
			'is_restricted' => '1',
			'is_read'       => '1',
		] );

		$form_row = $this->make_form_row( [ 'id' => '10' ] );
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->andReturn( $sub_row, $form_row );

		// Field::find_by_form_id.
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );

		// Various WP stubs for rendering.
		Functions\when( 'wp_nonce_url' )->alias(
			function ( string $url, string $action ): string {
				return $url . '&_wpnonce=xxx';
			}
		);
		Functions\when( 'wp_date' )->justReturn( '01.01.2026 00:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'nicht sicher entschlüsselt', $output );
		$this->assertStringContainsString( 'Art. 18 DSGVO', $this->capture_status_notice( $this->view, $sub_row, 'restrict' ) );
	}

	// ------------------------------------------------------------------
	// handle_actions — unrestrict with valid nonce
	// ------------------------------------------------------------------

	public function test_handle_actions_unrestrict_with_valid_nonce(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 1 )->andReturn( true );

		$_GET = [
			'do'       => 'unrestrict',
			'_wpnonce' => 'valid_nonce',
		];

		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\expect( 'wp_verify_nonce' )->once()->with( 'valid_nonce', 'dsgvo_recipient_action_5' )->andReturn( 1 );
		Functions\when( 'current_user_can' )->justReturn( true );

		$this->audit_logger->shouldReceive( 'set_submission_restricted' )->once()->with( 1, 5, false )->andReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$sub_row = $this->make_submission_row( [
			'id'            => '5',
			'form_id'       => '10',
			'is_restricted' => '0',
			'is_read'       => '1',
		] );

		$form_row = $this->make_form_row( [ 'id' => '10' ] );
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->andReturn( $sub_row, $form_row );

		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );

		Functions\when( 'wp_nonce_url' )->alias(
			function ( string $url ): string {
				return $url . '&_wpnonce=xxx';
			}
		);
		Functions\when( 'wp_date' )->justReturn( '01.01.2026 00:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'nicht sicher entschlüsselt', $output );
		$this->assertStringContainsString( 'Sperre aufgehoben', $this->capture_status_notice( $this->view, $sub_row, 'unrestrict' ) );
	}

	// ------------------------------------------------------------------
	// handle_actions — reject missing nonce
	// ------------------------------------------------------------------

	public function test_handle_actions_rejects_missing_nonce(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );
		$_GET = array( 'do' => 'restrict' );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_die' )->alias(
			static function ( string $message ): never {
				throw new RecipientDetailViewWpDieException( $message );
			}
		);
		$this->audit_logger->shouldNotReceive( 'set_submission_restricted' );

		$this->expectException( RecipientDetailViewWpDieException::class );
		$this->expectExceptionMessage( 'Ungueltige Sicherheitspruefung.' );
		$this->view->render( 1, 5 );
	}

	// ------------------------------------------------------------------
	// handle_actions — invalid nonce rejected
	// ------------------------------------------------------------------

	public function test_handle_actions_rejects_invalid_nonce(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );

		$_GET = [
			'do'       => 'restrict',
			'_wpnonce' => 'invalid',
		];

		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\expect( 'wp_verify_nonce' )->once()->with( 'invalid', 'dsgvo_recipient_action_5' )->andReturn( false );
		Functions\when( 'wp_die' )->alias(
			static function ( string $message ): never {
				throw new RecipientDetailViewWpDieException( $message );
			}
		);
		$this->audit_logger->shouldNotReceive( 'set_submission_restricted' );

		$this->expectException( RecipientDetailViewWpDieException::class );
		$this->expectExceptionMessage( 'Ungueltige Sicherheitspruefung.' );
		$this->view->render( 1, 5 );
	}

	// ------------------------------------------------------------------
	// render — decryption failure shows error
	// ------------------------------------------------------------------

	public function test_render_shows_decryption_error_when_key_missing(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );

		$_GET = [];
		Functions\when( 'sanitize_text_field' )->returnArg();

		$sub_row = $this->make_submission_row( [
			'id'      => '5',
			'form_id' => '10',
			'is_read' => '1',
		] );
		$form_row = $this->make_form_row( [ 'id' => '10' ] );

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->andReturn( $sub_row, $form_row );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 ); // audit log

		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_nonce_url' )->alias(
			function ( string $url ): string {
				return $url . '&_wpnonce=xxx';
			}
		);
		Functions\when( 'wp_date' )->justReturn( '01.01.2026 00:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'wp_unslash' )->returnArg();

		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'nicht sicher entschlüsselt', $output );
	}

	// ------------------------------------------------------------------
	// render — restricted submission shows warning
	// ------------------------------------------------------------------

	public function test_render_shows_restricted_warning(): void {
		Functions\when( 'current_user_can' )->justReturn( true );
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 1 )->andReturn( true );

		$_GET = [];
		Functions\when( 'sanitize_text_field' )->returnArg();

		$sub_row = $this->make_submission_row( [
			'id'            => '5',
			'form_id'       => '10',
			'is_read'       => '1',
			'is_restricted' => '1',
		] );
		$form_row = $this->make_form_row( [ 'id' => '10' ] );

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->andReturn( $sub_row, $form_row );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 1, 'view_restricted', 5, 10 )->andReturnNull();

		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_nonce_url' )->alias(
			function ( string $url ): string {
				return $url . '&_wpnonce=xxx';
			}
		);
		Functions\when( 'wp_date' )->justReturn( '01.01.2026 00:00' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'wp_unslash' )->returnArg();

		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'nicht sicher entschlüsselt', $output );
	}

	/**
	 * @test
	 * Restricted and deletion-pending rows are denied before audit, decryption, or PII output.
	 */
	public function test_reader_is_denied_restricted_and_pending_rows_before_sensitive_processing(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->twice()
			->andReturn( false );
		$this->audit_logger->shouldNotReceive( 'require_log' );
		$this->encryption->shouldNotReceive( 'decrypt_submission' );
		$this->wpdb->shouldNotReceive( 'get_row' );
		$this->wpdb->shouldNotReceive( 'update' );
		$this->wpdb->shouldNotReceive( 'query' );
		$_GET = [];

		ob_start();
		$this->view->render( 20, 5 );
		$this->view->render( 20, 6 );
		$output = ob_get_clean();

		$this->assertSame( 2, substr_count( $output, 'keine Berechtigung' ) );
		$this->assertStringNotContainsString( 'private@example.test', $output );
	}

	public function test_loaded_submission_pending_marker_stops_before_audit_or_decryption(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->once()->with( 20, 5 )->andReturn( true );
		$this->audit_logger->shouldNotReceive( 'require_log' );
		$this->encryption->shouldNotReceive( 'decrypt_submission_versioned' );
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn(
			$this->make_submission_row( array( 'id' => '5', 'deletion_pending' => '1' ) )
		);
		$this->wpdb->shouldNotReceive( 'get_results' );
		$this->wpdb->shouldNotReceive( 'query' );
		$_GET                       = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		Functions\when( 'sanitize_text_field' )->returnArg();

		ob_start();
		$this->view->render( 20, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'wird gelöscht', $output );
		$this->assertStringNotContainsString( 'encrypted_blob', $output );
	}

	public function test_parent_pending_revalidation_after_audit_stops_before_fields_and_decryption(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->times( 3 )->with( 20, 5 )->andReturn( true, true, true );
		$this->access_control->shouldReceive( 'is_submission_deletion_pending' )->once()->with( 5 )->andReturn( true );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 20, 'view', 5, 10 );
		$this->encryption->shouldNotReceive( 'decrypt_submission_versioned' );
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->andReturn(
			$this->make_submission_row( array( 'id' => '5', 'form_id' => '10', 'is_read' => '0' ) ),
			$this->make_form_row( array( 'id' => '10' ) )
		);
		$this->wpdb->shouldNotReceive( 'get_results' );
		$this->wpdb->shouldNotReceive( 'update' );
		$this->wpdb->shouldNotReceive( 'query' );
		$_GET                       = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );

		ob_start();
		$this->view->render( 20, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'wird gelöscht', $output );
		$this->assertStringNotContainsString( 'encrypted_blob', $output );
	}

	public function test_required_view_audit_failure_stops_before_form_read_and_payload_work(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->twice()->with( 20, 5 )->andReturn( true, true );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->andThrow( new AuditException( 'audit unavailable' ) );
		$this->encryption->shouldNotReceive( 'decrypt_submission_versioned' );
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn(
			$this->make_submission_row( array( 'id' => '5', 'form_id' => '10', 'is_read' => '0' ) )
		);
		$this->wpdb->shouldNotReceive( 'get_results' );
		$this->wpdb->shouldNotReceive( 'update' );
		$_GET                       = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		Functions\when( 'sanitize_text_field' )->returnArg();

		ob_start();
		$this->view->render( 20, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'nicht protokolliert', $output );
		$this->assertStringNotContainsString( 'encrypted_blob', $output );
	}

	public function test_view_permission_revoked_after_audit_prevents_parent_lookup(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->times( 3 )->with( 20, 5 )->andReturn( true, true, false );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 20, 'view', 5, 10 );
		$this->encryption->shouldNotReceive( 'decrypt_submission_versioned' );
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn(
			$this->make_submission_row( array( 'id' => '5', 'form_id' => '10', 'is_read' => '0' ) )
		);
		$this->wpdb->shouldNotReceive( 'get_results' );
		$this->wpdb->shouldNotReceive( 'update' );
		$_GET                       = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		Functions\when( 'sanitize_text_field' )->returnArg();

		ob_start();
		$this->view->render( 20, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'keine Berechtigung', $output );
		$this->assertStringNotContainsString( 'encrypted_blob', $output );
	}

	/** @test */
	public function test_restriction_audit_failure_notice_is_neutral(): void {
		$_GET = array( 'do' => 'restrict', '_wpnonce' => 'valid-nonce' );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\expect( 'wp_verify_nonce' )->once()->with( 'valid-nonce', 'dsgvo_recipient_action_5' )->andReturn( true );
		$this->audit_logger->shouldReceive( 'set_submission_restricted' )->once()->with( 1, 5, true )->andReturn( false );
		$handle = new \ReflectionMethod( SubmissionDetailView::class, 'handle_actions' );
		$handle->setAccessible( true );
		$handle->invoke( $this->view, 1, 5 );
		$performed = new \ReflectionProperty( SubmissionDetailView::class, 'action_performed' );
		$performed->setAccessible( true );
		$type = new \ReflectionProperty( SubmissionDetailView::class, 'action_type' );
		$type->setAccessible( true );
		$this->assertTrue( $performed->getValue( $this->view ) );
		$this->assertSame( 'restriction_failed', $type->getValue( $this->view ) );
		$row = $this->make_submission_row( array( 'id' => '5', 'is_restricted' => '1' ) );

		$notice = $this->capture_status_notice( $this->view, $row, 'restriction_failed' );

		$this->assertStringContainsString( 'Sperre konnte nicht sicher protokolliert', $notice );
		$this->assertStringNotContainsString( 'Sperre aufgehoben', $notice );
	}

	/**
	 * @test
	 * The public detail render marks an unread submission read only after successful
	 * header-authenticated decryption; encryption behavior itself is mocked.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_successful_authenticated_render_marks_submission_read_and_shows_actions(): void {
		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) ) {
			define( 'DSGVO_FORM_ENCRYPTION_KEY', 'isolated-view-test-key' );
		}
		$this->access_control->shouldReceive( 'can_view_submission' )->times( 4 )->with( 20, 5 )->andReturn( true );
		$this->access_control->shouldReceive( 'is_submission_deletion_pending' )->once()->with( 5 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_supervisor' )->with( 20 )->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )->with( 20 )->andReturn( false );
		$this->audit_logger->shouldReceive( 'require_log' )->once()->with( 20, 'view', 5, 10 );
		$this->encryption->shouldReceive( 'decrypt_submission_versioned' )->once()->with(
			'encrypted_blob',
			'iv_value',
			'tag_value',
			'form-dek',
			'form-iv',
			10,
			5,
			0,
			0,
			str_repeat( 'a', 64 ),
			str_repeat( 'b', 64 ),
			null
		)->andReturn( array( 'name' => 'fixture-only' ) );
		$this->wpdb->shouldReceive( 'prepare' )->andReturnUsing(
			static function ( string $sql, ...$args ): string {
				$values = array_map( static fn ( $value ) => is_int( $value ) ? (string) $value : "'" . (string) $value . "'", $args );
				return vsprintf( str_replace( array( '%d', '%s' ), '%s', $sql ), $values );
			}
		);
		$this->wpdb->shouldReceive( 'get_row' )->twice()->andReturn(
			$this->make_submission_row( array( 'id' => '5', 'form_id' => '10', 'is_read' => '0', 'crypto_mac' => str_repeat( 'b', 64 ) ) ),
			$this->make_form_row( array( 'id' => '10', 'crypto_mac' => str_repeat( 'a', 64 ), 'encrypted_dek' => 'form-dek', 'dek_iv' => 'form-iv' ) )
		);
		$this->wpdb->shouldReceive( 'get_results' )->once()->andReturn(
			array(
				array(
					'id' => '1',
					'form_id' => '10',
					'field_type' => 'text',
					'label' => 'Name',
					'name' => 'name',
					'is_required' => '0',
				),
			)
		);
		$this->wpdb->shouldReceive( 'query' )->once()->withArgs(
			static fn ( string $sql ): bool => str_contains( $sql, 'SET s.is_read' )
				&& str_contains( $sql, 's.deletion_pending' )
				&& str_contains( $sql, 'f.deletion_pending' )
		)->andReturn( 1 );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'wp_date' )->justReturn( '11.12.2026 10:15' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_userdata' )->justReturn( null );
		Functions\when( 'get_date_from_gmt' )->justReturn( '11.12.2026 10:15' );
		Functions\when( 'current_user_can' )->justReturn( false );
		$_GET = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';

		ob_start();
		$this->view->render( 20, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'fixture-only', $output );
		$this->assertStringContainsString( 'DSGVO-Aktionen', $output );
		$this->assertStringContainsString( 'Als bearbeitet markieren', $output );
	}

	/**
	 * @test
	 * Restriction changes require the object-bound nonce and manage capability.
	 */
	public function test_restrict_action_denies_non_manager_after_object_nonce_check(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->once()->with( 1, 5 )->andReturn( true );
		$_GET = array( 'do' => 'restrict', '_wpnonce' => 'valid_nonce' );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\expect( 'wp_verify_nonce' )->once()->with( 'valid_nonce', 'dsgvo_recipient_action_5' )->andReturn( true );
		Functions\when( 'wp_die' )->alias(
			static function ( string $message ): void {
				throw new RecipientDetailViewWpDieException( $message );
			}
		);
		$this->audit_logger->shouldNotReceive( 'set_submission_restricted' );

		$this->expectException( RecipientDetailViewWpDieException::class );
		$this->expectExceptionMessage( 'keine Berechtigung' );
		$this->view->render( 1, 5 );
	}

	// ------------------------------------------------------------------
	// render — metadata section includes form title and legal_basis
	// ------------------------------------------------------------------

	public function test_render_includes_metadata_section(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );

		$_GET = [];
		Functions\when( 'sanitize_text_field' )->returnArg();

		$sub_row = $this->make_submission_row( [
			'id'           => '5',
			'form_id'      => '10',
			'is_read'      => '1',
			'processed_by' => '11',
			'processed_at' => '2026-12-11 09:30:00',
		] );
		$form_row = $this->make_form_row( [
			'id'          => '10',
			'title'       => 'Kontaktformular',
			'legal_basis' => 'consent',
		] );
		$submission = $this->hydrate_submission( $sub_row );
		$form = new Form();
		$form->id = 10;
		$form->title = 'Kontaktformular';
		$form->legal_basis = 'consent';
		$method = new \ReflectionMethod( SubmissionDetailView::class, 'render_metadata' );
		$method->setAccessible( true );

		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_nonce_url' )->alias(
			function ( string $url ): string {
				return $url . '&_wpnonce=xxx';
			}
		);
		Functions\when( 'wp_date' )->justReturn( '01.01.2026 00:00' );
		Functions\when( 'get_option' )->alias(
			static fn ( string $key ): string => 'date_format' === $key ? 'd.m.Y' : 'H:i'
		);
		Functions\when( 'get_userdata' )->justReturn( (object) array( 'display_name' => 'Ava <script>alert(1)</script>' ) );
		$localized_timestamp = null;
		Functions\when( 'get_date_from_gmt' )->alias(
			static function ( string $utc, string $format ) use ( &$localized_timestamp ): string {
				$localized_timestamp = array( $utc, $format );
				return '11.12.2026 10:30';
			}
		);
		Functions\when( 'esc_html' )->alias(
			static fn ( $text ): string => htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' )
		);
		Functions\when( 'wp_unslash' )->returnArg();

		ob_start();
		$method->invoke( $this->view, $submission, $form );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Metadaten', $output );
		$this->assertStringContainsString( 'Kontaktformular', $output );
		$this->assertStringContainsString( 'consent', $output );
		$this->assertStringContainsString( 'Rechtsgrundlage', $output );
		$this->assertStringContainsString( 'Bearbeitet', $output );
		$this->assertStringContainsString( 'Ava &lt;script&gt;alert(1)&lt;/script&gt;', $output );
		$this->assertStringNotContainsString( '<script>alert(1)</script>', $output );
		$this->assertMatchesRegularExpression( '/<th\b[^>]*\bscope="row"[^>]*>\s*Bearbeitet\s*<\/th>/', $output );
		$this->assertIsArray( $localized_timestamp );
		$this->assertSame( '2026-12-11 09:30:00', $localized_timestamp[0] );
		$this->assertSame( 'd.m.Y H:i', $localized_timestamp[1] );
		$this->assertStringContainsString( '11.12.2026 10:30', $output );
	}

	/**
	 * @test
	 */
	public function test_render_shows_irreversibility_warning_before_processing(): void {
		$submission = $this->hydrate_submission( $this->make_submission_row( array( 'id' => '5', 'form_id' => '10', 'is_read' => '1' ) ) );
		$method     = new \ReflectionMethod( SubmissionDetailView::class, 'render_dsgvo_actions' );
		$method->setAccessible( true );

		ob_start();
		$method->invoke( $this->view, $submission );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Diese Markierung ist dauerhaft und kann nicht rueckgaengig gemacht werden.', $output );
		$this->assertStringContainsString( 'Als bearbeitet markieren', $output );
		$this->assertStringContainsString( 'data-nonce-action="dsgvo_recipient_process_5"', $output );
	}

	/**
	 * @test
	 * The processing metadata renderer continues to display a successful first marker.
	 */
	public function test_successful_processing_marker_is_shown_by_status_renderer(): void {
		$row = $this->make_submission_row(
			array(
				'id'           => '5',
				'form_id'      => '10',
				'processed_by' => '1',
				'processed_at' => '2026-12-11 10:15:30',
			)
		);
		$view = new SubmissionDetailView( $this->access_control, $this->encryption, $this->audit_logger );
		$notice = $this->capture_status_notice( $view, $row, 'processed' );
		$this->assertStringContainsString( 'Einsendung wurde als bearbeitet markiert.', $notice );
	}

	/**
	 * @test
	 */
	public function test_post_processing_action_shows_success_after_first_marker(): void {
		$stored_row = $this->make_submission_row(
			array(
				'id'           => '5',
				'form_id'      => '10',
				'is_read'      => '1',
				'processed_by' => '1',
				'processed_at' => '2026-12-11 10:15:30',
			)
		);
		$this->prepare_processing_post( $this->make_submission_row( array( 'id' => '5', 'form_id' => '10' ) ), $stored_row );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( Mockery::on( static fn ( string $sql ): bool => str_starts_with( $sql, 'UPDATE `wp_dsgvo_submissions`' ) ) )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'COMMIT' )->andReturn( 1 );
		$this->audit_logger->shouldReceive( 'log_without_ip' )->once()->with( 1, 'processed', 5, 10, '2026-12-11 10:15:30' )->andReturn( true );

		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();
		$this->assertStringContainsString( 'nicht sicher entschlüsselt', $output );
		$notice = $this->capture_status_notice( $this->view, $stored_row, 'processed' );
		$this->assertStringContainsString( 'Einsendung wurde als bearbeitet markiert.', $notice );
	}

	/**
	 * @test
	 */
	public function test_post_replay_shows_already_processed_notice_without_new_audit(): void {
		$stored_row = $this->make_submission_row(
			array(
				'id'           => '5',
				'form_id'      => '10',
				'is_read'      => '1',
				'processed_by' => '2',
				'processed_at' => '2026-12-10 08:00:00',
			)
		);
		$this->prepare_processing_post( $stored_row, $stored_row );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'COMMIT' )->andReturn( 1 );
		$this->audit_logger->shouldReceive( 'log_without_ip' )->never();

		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'nicht sicher entschlüsselt', $output );
		$notice = $this->capture_status_notice( $this->view, $stored_row, 'already_processed' );
		$this->assertStringContainsString( 'Einsendung ist bereits als bearbeitet markiert.', $notice );
		$this->assertStringNotContainsString( 'Einsendung wurde als bearbeitet markiert.', $notice );
	}

	/**
	 * @test
	 */
	public function test_processing_failure_notice_is_neutral_for_restricted_submission(): void {
		$restricted_row = $this->make_submission_row(
			array(
				'id'            => '5',
				'form_id'       => '10',
				'is_read'       => '1',
				'is_restricted' => '1',
			)
		);
		$this->prepare_processing_post( $restricted_row, $restricted_row );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'ROLLBACK' )->andReturn( 1 );
		$this->audit_logger->shouldReceive( 'log_without_ip' )->never();

		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Die Einsendung konnte nicht als bearbeitet markiert werden.', $output );
		$this->assertStringNotContainsString( 'Gesperrte Einsendungen koennen nicht als bearbeitet markiert werden.', $output );
	}

	/**
	 * @test
	 */
	public function test_processing_nonce_is_bound_to_action_and_submission_object(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->once()->with( 1, 5 )->andReturn( true );
		$_GET = array();
		$_POST = array( 'dsgvo_mark_processed' => '1', '_wpnonce' => 'wrong-object-nonce' );
		$_SERVER['REQUEST_METHOD'] = 'POST';
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\expect( 'wp_verify_nonce' )
			->once()
			->with( 'wrong-object-nonce', 'dsgvo_recipient_process_5' )
			->andReturn( false );
		Functions\when( 'wp_die' )->alias(
			static function ( string $message ): void {
				throw new RecipientDetailViewWpDieException( $message );
			}
		);

		$this->expectException( RecipientDetailViewWpDieException::class );
		$this->expectExceptionMessage( 'Ungueltige Sicherheitspruefung.' );
		$this->view->render( 1, 5 );
	}

	/**
	 * Configures a public detail-page POST and its subsequent page render.
	 *
	 * @param array<string, mixed> $locked_row   Row returned under the service lock.
	 * @param array<string, mixed> $loaded_row   Row reloaded by the detail page.
	 */
	private function prepare_processing_post( array $locked_row, array $loaded_row ): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->zeroOrMoreTimes()->with( 1, 5 )->andReturn( true );
		$_GET     = array();
		$_POST    = array( 'dsgvo_mark_processed' => '1', '_wpnonce' => 'valid-nonce' );
		$_SERVER['REQUEST_METHOD'] = 'POST';
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\expect( 'wp_verify_nonce' )
			->once()
			->with( 'valid-nonce', 'dsgvo_recipient_process_5' )
			->andReturn( true );
		Functions\when( 'wp_nonce_url' )->alias( static fn ( string $url ): string => $url . '&_wpnonce=test' );
		Functions\when( 'wp_date' )->justReturn( '11.12.2026 10:15' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'get_userdata' )->justReturn( null );
		Functions\when( 'get_date_from_gmt' )->justReturn( '11.12.2026 10:15' );
		$this->wpdb->shouldReceive( 'get_var' )->twice()->andReturn( 'InnoDB', 'InnoDB' );
		$this->wpdb->shouldReceive( 'prepare' )->andReturnUsing( static fn ( string $sql ): string => $sql );
		$form_row = $this->make_form_row( array( 'id' => '10' ) );
		$this->wpdb->shouldReceive( 'get_row' )->andReturnUsing(
			static function ( string $sql ) use ( $locked_row, $loaded_row, $form_row ) {
				if ( str_contains( $sql, 'FOR UPDATE' ) ) {
					return $locked_row;
				}
				if ( str_contains( $sql, 'form_deletion_pending' ) ) {
					return array(
						'form_id'                     => $loaded_row['form_id'],
						'is_restricted'               => $loaded_row['is_restricted'] ?? '0',
						'submission_deletion_pending' => $loaded_row['deletion_pending'] ?? '0',
						'form_deletion_pending'       => $form_row['deletion_pending'] ?? '0',
					);
				}
				if ( str_contains( $sql, 'dsgvo_forms' ) ) {
					return $form_row;
				}
				return $loaded_row;
			}
		);
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		Functions\when( 'current_time' )->justReturn( '2026-12-11 10:15:30' );
	}

	// ------------------------------------------------------------------
	// Helpers
	// ------------------------------------------------------------------

	/**
	 * Creates a fake submission row (ARRAY_A format for Submission::from_row).
	 */
	private function make_submission_row( array $overrides = [] ): array {
		return array_merge(
			[
				'id'                   => '1',
				'form_id'              => '10',
				'encrypted_data'       => 'encrypted_blob',
				'iv'                   => 'iv_value',
				'auth_tag'             => 'tag_value',
				'submitted_at'        => '2026-01-01 12:00:00',
				'is_read'              => '0',
				'expires_at'           => '2026-07-01 12:00:00',
				'consent_text_version' => '1',
				'consent_timestamp'    => '2026-01-01 12:00:00',
				'email_lookup_hash'    => null,
				'consent_locale'       => null,
				'is_restricted'        => '0',
				'deletion_pending'     => '0',
				'form_deletion_pending' => '0',
				'crypto_version'       => '0',
				'crypto_mac'           => null,
				'processed_by'         => null,
				'processed_at'         => null,
			],
			$overrides
		);
	}

	/**
	 * Hydrates the public metadata required by direct renderer regression tests.
	 *
	 * @param array<string, mixed> $row Submission row values.
	 */
	private function hydrate_submission( array $row ): Submission {
		$submission                       = new Submission();
		$submission->id                   = (int) $row['id'];
		$submission->form_id              = (int) $row['form_id'];
		$submission->encrypted_data       = (string) $row['encrypted_data'];
		$submission->iv                   = (string) $row['iv'];
		$submission->auth_tag             = (string) $row['auth_tag'];
		$submission->submitted_at         = (string) $row['submitted_at'];
		$submission->is_read              = (bool) $row['is_read'];
		$submission->expires_at           = $row['expires_at'];
		$submission->consent_text_version = null === $row['consent_text_version'] ? null : (int) $row['consent_text_version'];
		$submission->consent_timestamp    = $row['consent_timestamp'];
		$submission->email_lookup_hash    = $row['email_lookup_hash'];
		$submission->consent_locale       = $row['consent_locale'];
		$submission->consent_version_id   = $row['consent_version_id'] ?? null;
		$submission->is_restricted        = (bool) $row['is_restricted'];
		$submission->deletion_pending     = (bool) ( $row['deletion_pending'] ?? false );
		$submission->crypto_version       = (int) ( $row['crypto_version'] ?? 0 );
		$submission->crypto_mac           = $row['crypto_mac'] ?? null;
		$submission->processed_by         = null === ( $row['processed_by'] ?? null ) ? null : (int) $row['processed_by'];
		$submission->processed_at         = $row['processed_at'] ?? null;
		return $submission;
	}

	/**
	 * Captures processing status notices independently of authenticated payload rendering.
	 */
	private function capture_status_notice( SubmissionDetailView $view, array $row, string $action_type ): string {
		$performed = new \ReflectionProperty( SubmissionDetailView::class, 'action_performed' );
		$performed->setAccessible( true );
		$performed->setValue( $view, true );
		$type = new \ReflectionProperty( SubmissionDetailView::class, 'action_type' );
		$type->setAccessible( true );
		$type->setValue( $view, $action_type );
		$method = new \ReflectionMethod( SubmissionDetailView::class, 'render_status_notices' );
		$method->setAccessible( true );
		ob_start();
		$method->invoke( $view, $this->hydrate_submission( $row ) );
		return ob_get_clean();
	}

	/**
	 * Creates a fake form row (ARRAY_A format for Form::from_row).
	 */
	private function make_form_row( array $overrides = [] ): array {
		return array_merge(
			[
				'id'                   => '10',
				'title'                => 'Test Form',
				'slug'                 => 'test-form',
				'is_active'            => '1',
				'retention_days'       => '90',
				'legal_basis'          => 'consent',
				'consent_text'         => 'Ich stimme zu.',
				'consent_text_version' => '1',
				'consent_locale'       => 'de_DE',
				'recipient_email'      => null,
				'encrypted_dek'        => null,
				'dek_iv'               => null,
				'deletion_pending'     => '0',
				'crypto_version'       => '0',
				'crypto_mac'           => null,
				'created_at'           => '2026-01-01 00:00:00',
				'updated_at'           => '2026-01-01 00:00:00',
			],
			$overrides
		);
	}
}

/**
 * Exception used to assert WordPress wp_die() behavior without terminating tests.
 */
final class RecipientDetailViewWpDieException extends \RuntimeException {}
