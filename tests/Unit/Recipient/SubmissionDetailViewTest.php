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
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Field;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Recipient\RecipientPage;
use WpDsgvoForm\Recipient\SubmissionDetailView;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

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
		$this->access_control->shouldReceive( 'is_supervisor' )->byDefault()->andReturn( false );
		$this->access_control->shouldReceive( 'is_admin' )->byDefault()->andReturn( false );
		$this->encryption     = Mockery::mock( EncryptionService::class );
		$this->audit_logger   = Mockery::mock( AuditLogger::class );
		$this->audit_logger->shouldReceive( 'log' )->byDefault()->andReturn( true );
		Functions\when( 'user_can' )->justReturn( true );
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
		Functions\when( 'wp_verify_nonce' )->justReturn( 1 );

		// Submission::set_restricted is called.
		$this->wpdb->shouldReceive( 'update' )->andReturn( 1 );

		// AuditLogger::log (restrict + view).
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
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
			->andReturn( $sub_row, $sub_row, $form_row );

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

		// Restrict action notice should be displayed.
		$this->assertStringContainsString( 'Art. 18 DSGVO', $output );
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
		Functions\when( 'wp_verify_nonce' )->justReturn( 1 );

		$this->wpdb->shouldReceive( 'update' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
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
			->andReturn( $sub_row, $sub_row, $form_row );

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

		$this->assertStringContainsString( 'Sperre aufgehoben', $output );
	}

	// ------------------------------------------------------------------
	// handle_actions — skip when no nonce
	// ------------------------------------------------------------------

	public function test_handle_actions_skips_without_nonce(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )
			->with( 1, 5 )
			->andReturn( true );

		$_GET = [
			'do' => 'restrict',
			// No _wpnonce.
		];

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

		// No restrict/unrestrict notice should appear.
		$this->assertStringNotContainsString( 'Sperre aufgehoben', $output );
		$this->assertStringNotContainsString( 'Gesperrt (Art. 18 DSGVO).', $output );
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
		Functions\when( 'wp_verify_nonce' )->justReturn( false );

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

		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		// Action should NOT have been performed.
		$this->assertStringNotContainsString( 'Sperre aufgehoben', $output );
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

		// DSGVO_FORM_ENCRYPTION_KEY is not defined in tests → decrypt returns null.
		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Entschluesselung fehlgeschlagen', $output );
	}

	// ------------------------------------------------------------------
	// render — restricted submission shows warning
	// ------------------------------------------------------------------

	public function test_render_shows_restricted_warning(): void {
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
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );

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

		$this->assertStringContainsString( 'Gesperrt (Art. 18 DSGVO)', $output );
		// DSGVO action button should show "unrestrict".
		$this->assertStringContainsString( 'Sperre aufheben', $output );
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

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->andReturn( $sub_row, $form_row );
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( [] );
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );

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
		$this->view->render( 1, 5 );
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
		$this->access_control->shouldReceive( 'can_view_submission' )->with( 1, 5 )->andReturn( true );
		$_GET = array();
		Functions\when( 'sanitize_text_field' )->returnArg();
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->andReturn(
			$this->make_submission_row( array( 'id' => '5', 'form_id' => '10', 'is_read' => '1' ) ),
			$this->make_form_row( array( 'id' => '10' ) )
		);
		$this->wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		$this->wpdb->shouldReceive( 'insert' )->andReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2026-12-11 10:15:30' );
		Functions\when( 'wp_nonce_url' )->alias( static fn ( string $url ): string => $url . '&_wpnonce=test' );
		Functions\when( 'wp_date' )->justReturn( '11.12.2026 10:15' );
		Functions\when( 'get_option' )->justReturn( 'Y-m-d' );
		Functions\when( 'wp_unslash' )->returnArg();

		ob_start();
		$this->view->render( 1, 5 );
		$output = ob_get_clean();

		$this->assertStringContainsString( 'Diese Markierung ist dauerhaft und kann nicht rueckgaengig gemacht werden.', $output );
		$this->assertStringContainsString( 'Als bearbeitet markieren', $output );
		$this->assertStringContainsString( 'data-nonce-action="dsgvo_recipient_process_5"', $output );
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

		$this->assertStringContainsString( 'Einsendung wurde als bearbeitet markiert.', $output );
		$this->assertStringContainsString( 'Benutzer #1', $output );
		$this->assertStringContainsString( '11.12.2026 10:15', $output );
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

		$this->assertStringContainsString( 'Einsendung ist bereits als bearbeitet markiert.', $output );
		$this->assertStringNotContainsString( 'Einsendung wurde als bearbeitet markiert.', $output );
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
		$this->access_control->shouldReceive( 'can_view_submission' )->twice()->with( 1, 5 )->andReturn( true );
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
		$this->wpdb->shouldReceive( 'get_row' )->andReturn(
			$locked_row,
			$loaded_row,
			$this->make_form_row( array( 'id' => '10' ) )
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
				'processed_by'         => null,
				'processed_at'         => null,
			],
			$overrides
		);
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
