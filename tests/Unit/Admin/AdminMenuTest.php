<?php
/**
 * Unit tests for AdminMenu class.
 *
 * @package WpDsgvoForm\Tests\Unit\Admin
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Admin;

use WpDsgvoForm\Admin\AdminMenu;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\ServiceContainer;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Actions;
use Brain\Monkey\Functions;

/**
 * Tests for admin menu registration, asset enqueueing, and page routing.
 */
class AdminMenuTest extends TestCase {

	/**
	 * Backup of $_GET superglobal.
	 *
	 * @var array<string, mixed>
	 */
	private array $original_get = array();

	private ServiceContainer $container;

	/**
	 * @inheritDoc
	 */
	protected function setUp(): void {
		parent::setUp();
		$this->original_get = $_GET;
		$this->container    = \Mockery::mock( ServiceContainer::class );
		$this->container->shouldReceive( 'encryption' )->byDefault()->andReturn(
			\Mockery::mock( \WpDsgvoForm\Encryption\EncryptionService::class )
		);
		$this->container->shouldReceive( 'audit_logger' )->byDefault()->andReturn(
			\Mockery::mock( \WpDsgvoForm\Audit\AuditLogger::class )
		);
		$this->container->shouldReceive( 'capability_manager' )->byDefault()->andReturn(
			\Mockery::mock( \WpDsgvoForm\Auth\CapabilityManager::class )
		);
	}

	/**
	 * @inheritDoc
	 */
	protected function tearDown(): void {
		$_GET = $this->original_get;
		parent::tearDown();
	}

	/**
	 * Stub common WordPress functions used by AdminMenu.
	 *
	 * @param string[] $skip Function names to NOT stub.
	 */
	private function stub_admin_functions( array $skip = array() ): void {
		$return_arg = array( '__', 'esc_html__', 'esc_html', 'esc_url', 'esc_attr', 'esc_textarea', 'wp_unslash', 'sanitize_key', 'sanitize_text_field' );

		$aliases = array(
			'esc_html_e'    => function ( string $text, string $domain = '' ): void {
				echo $text;
			},
			'esc_attr_e'    => function ( string $text, string $domain = '' ): void {
				echo $text;
			},
			'admin_url'     => function ( string $path = '' ): string {
				return 'https://example.com/wp-admin/' . $path;
			},
			'absint'        => function ( $val ): int {
				return abs( (int) $val );
			},
			'selected'      => function ( $selected, $current = true, bool $echo = true ): string {
				$result = $selected == $current ? ' selected="selected"' : '';
				if ( $echo ) {
					echo $result;
				}
				return $result;
			},
			'checked'       => function ( $checked, $current = true, bool $echo = true ): string {
				$result = $checked == $current ? ' checked="checked"' : '';
				if ( $echo ) {
					echo $result;
				}
				return $result;
			},
			'submit_button' => function ( string $text = 'Save' ): void {
				echo '<input type="submit" value="' . $text . '">';
			},
		);

		$null_returns = array(
			'add_menu_page',
			'add_submenu_page',
			'wp_enqueue_script',
			'wp_enqueue_style',
			'wp_localize_script',
			'rest_url',
			'wp_create_nonce',
			'settings_errors',
			'wp_nonce_field',
		);

		foreach ( $return_arg as $func ) {
			if ( ! in_array( $func, $skip, true ) ) {
				Functions\when( $func )->returnArg();
			}
		}

		foreach ( $aliases as $func => $callback ) {
			if ( ! in_array( $func, $skip, true ) ) {
				Functions\when( $func )->alias( $callback );
			}
		}

		foreach ( $null_returns as $func ) {
			if ( ! in_array( $func, $skip, true ) ) {
				Functions\when( $func )->justReturn( null );
			}
		}

		if ( ! in_array( 'current_user_can', $skip, true ) ) {
			Functions\when( 'current_user_can' )->justReturn( true );
		}
	}

	/**
	 * @test
	 */
	public function test_register_hooks_adds_admin_menu_and_enqueue_actions(): void {
		Actions\expectAdded( 'admin_menu' )->once();
		Actions\expectAdded( 'admin_enqueue_scripts' )->once();

		$menu = new AdminMenu( $this->container );
		$menu->register_hooks();
	}

	/**
	 * @test
	 */
	public function test_register_menus_creates_main_menu_with_manage_capability(): void {
		$this->stub_admin_functions( array( 'add_menu_page', 'add_submenu_page' ) );

		$captured_capability = '';

		Functions\expect( 'add_menu_page' )
			->once()
			->andReturnUsing(
				function () use ( &$captured_capability ): string {
					$args                = func_get_args();
					$captured_capability = $args[2];
					return 'toplevel_page_dsgvo-form';
				}
			);

		Functions\expect( 'add_submenu_page' )
			->andReturn( 'submenu_hook' );

		$menu = new AdminMenu( $this->container );
		$menu->register_menus();

		$this->assertSame( 'dsgvo_form_manage', $captured_capability );
	}

	/**
	 * @test
	 */
	public function test_register_menus_creates_five_submenus(): void {
		$this->stub_admin_functions( array( 'add_menu_page', 'add_submenu_page' ) );

		Functions\expect( 'add_menu_page' )
			->once()
			->andReturn( 'toplevel_page_dsgvo-form' );

		$submenu_slugs = array();

		Functions\expect( 'add_submenu_page' )
			->times( 5 )
			->andReturnUsing(
				function () use ( &$submenu_slugs ): string {
					$args            = func_get_args();
					$submenu_slugs[] = $args[4];
					return 'submenu_hook';
				}
			);

		$menu = new AdminMenu( $this->container );
		$menu->register_menus();

		$this->assertContains( 'dsgvo-form', $submenu_slugs );
		$this->assertContains( 'dsgvo-form-submissions', $submenu_slugs );
		$this->assertContains( 'dsgvo-form-recipients', $submenu_slugs );
		$this->assertContains( 'dsgvo-form-settings', $submenu_slugs );
		$this->assertContains( 'dsgvo-form-subject-search', $submenu_slugs );
	}

	/**
	 * @test
	 */
	public function test_register_menus_submissions_submenu_requires_view_submissions_capability(): void {
		$this->stub_admin_functions( array( 'add_menu_page', 'add_submenu_page' ) );

		Functions\expect( 'add_menu_page' )
			->andReturn( 'toplevel_page_dsgvo-form' );

		$submenu_capabilities = array();

		Functions\expect( 'add_submenu_page' )
			->andReturnUsing(
				function () use ( &$submenu_capabilities ): string {
					$args                              = func_get_args();
					$submenu_capabilities[ $args[4] ] = $args[3];
					return 'submenu_hook';
				}
			);

		$menu = new AdminMenu( $this->container );
		$menu->register_menus();

		$this->assertSame(
			'dsgvo_form_view_submissions',
			$submenu_capabilities['dsgvo-form-submissions'],
			'Submissions submenu must require dsgvo_form_view_submissions capability.'
		);
	}

	/**
	 * @test
	 */
	public function test_enqueue_assets_skips_non_plugin_pages(): void {
		$this->stub_admin_functions( array( 'wp_enqueue_script', 'wp_enqueue_style' ) );

		Functions\expect( 'wp_enqueue_script' )->never();
		Functions\expect( 'wp_enqueue_style' )->never();

		$menu = new AdminMenu( $this->container );
		$menu->enqueue_assets( 'edit-post' );
	}

	/**
	 * @test
	 */
	public function test_enqueue_assets_skips_on_non_plugin_page(): void {
		$this->stub_admin_functions( array( 'wp_enqueue_script', 'wp_enqueue_style' ) );

		Functions\expect( 'wp_enqueue_script' )->never();
		Functions\expect( 'wp_enqueue_style' )->never();

		$menu = new AdminMenu( $this->container );
		$menu->enqueue_assets( 'edit.php' );
	}

	/**
	 * @test
	 *
	 * FormEditPage is now PHP-based — enqueue_assets() no longer loads
	 * React admin scripts even on plugin pages.
	 */
	public function test_enqueue_assets_no_scripts_on_plugin_page(): void {
		$this->stub_admin_functions( array( 'wp_enqueue_script', 'wp_enqueue_style' ) );

		Functions\expect( 'wp_enqueue_script' )->never();
		Functions\expect( 'wp_enqueue_style' )->never();

		$menu = new AdminMenu( $this->container );
		$menu->enqueue_assets( 'toplevel_page_dsgvo-form' );
	}

	/**
	 * @test
	 *
	 * Legacy test removed — React admin assets no longer loaded.
	 * See test_enqueue_assets_no_scripts_on_plugin_page() above.
	 */

	/**
	 * @test
	 */
	public function test_render_form_list_page_delegates_to_edit_page_on_edit_action(): void {
		$this->stub_admin_functions();

		// Mocks needed by Form::find() and Field::find_by_form_id() inside FormEditPage.
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn();

		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->andReturn( '' );
		$wpdb->shouldReceive( 'get_row' )->andReturn( null );
		$wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		$GLOBALS['wpdb'] = $wpdb;

		$_GET['action']  = 'edit';
		$_GET['form_id'] = '5';

		$menu   = new AdminMenu( $this->container );
		$output = $this->capture_render( array( $menu, 'render_form_list_page' ) );

		$this->assertStringContainsString( 'form-table', $output );
		$this->assertStringContainsString( 'dsgvo-fields-container', $output );
	}

	/**
	 * @test
	 */
	public function test_render_form_list_page_shows_list_when_no_action(): void {
		$this->stub_admin_functions();

		// Additional stubs needed by FormListPage and FormListTable.
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'settings_errors' )->justReturn( null );

		// Mock wpdb for Form::find_all() (returns empty list).
		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		$wpdb->shouldReceive( 'prepare' )->andReturn( '' );
		$GLOBALS['wpdb'] = $wpdb;

		unset( $_GET['action'] );

		$menu   = new AdminMenu( $this->container );
		$output = $this->capture_render( array( $menu, 'render_form_list_page' ) );

		$this->assertStringContainsString( 'Formulare', $output );
		$this->assertStringContainsString( 'Neues Formular', $output );
		$this->assertStringNotContainsString( 'dsgvo-form-builder', $output );
	}

	/**
	 * @test
	 */
	public function test_render_submission_list_page_routes_to_view_and_fails_closed_on_audit_error(): void {
		$this->stub_admin_functions();

		// Additional stubs needed by SubmissionViewPage.
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		// Access status and payload load, then mandatory view auditing fails closed.
		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->andReturnUsing(
			static fn ( string $sql, ...$args ): string => str_contains( $sql, 'submission_deletion_pending' ) ? 'ACCESS_STATE' : 'PAYLOAD'
		);
		$wpdb->last_error = '';
		$wpdb->shouldReceive( 'get_row' )->with( 'ACCESS_STATE', ARRAY_A )->twice()->andReturn(
			array( 'form_id' => '10', 'is_restricted' => '0', 'submission_deletion_pending' => '0', 'form_deletion_pending' => '0' )
		);
		$wpdb->shouldReceive( 'get_row' )->with( 'PAYLOAD', ARRAY_A )->once()->andReturn(
			array(
				'id' => '42', 'form_id' => '10', 'encrypted_data' => 'fixture-ciphertext',
				'iv' => 'fixture-iv', 'auth_tag' => 'fixture-tag', 'submitted_at' => '2026-01-01 00:00:00',
				'is_read' => '1', 'is_restricted' => '0', 'deletion_pending' => '0',
				'crypto_version' => '0', 'crypto_mac' => null,
			)
		);
		$GLOBALS['wpdb'] = $wpdb;
		$_SERVER['REQUEST_METHOD'] = 'GET';
		$_POST = array();
		$audit_logger = \Mockery::mock( AuditLogger::class );
		$this->container->shouldReceive( 'audit_logger' )->once()->andReturn( $audit_logger );
		$audit_logger->shouldReceive( 'require_log' )->once()->with( 1, 'view', 42, 10 )->andThrow( new AuditException( 'audit unavailable' ) );

		$_GET = array( 'action' => 'view', 'submission_id' => '42' );

		// The routed detail view must stop before decrypting or emitting payload.
		Functions\expect( 'wp_die' )
			->once()
			->with( 'Der Zugriff konnte nicht protokolliert werden. Die Einsendung wird daher nicht angezeigt.', 500 )
			->andReturnUsing(
				function (): never {
					throw new \RuntimeException( 'wp_die: audit failed' );
				}
			);

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'wp_die: audit failed' );

		$menu = new AdminMenu( $this->container );
		$menu->render_submission_list_page();
	}

	// ──────────────────────────────────────────────────
	// PRG pattern: load-{page} hook + handle_form_page_load (Bug-Fix 1)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 */
	public function test_register_menus_adds_load_hook_for_forms_page(): void {
		$this->stub_admin_functions( array( 'add_menu_page', 'add_submenu_page' ) );

		Functions\expect( 'add_menu_page' )
			->once()
			->andReturn( 'toplevel_page_dsgvo-form' );

		Functions\expect( 'add_submenu_page' )
			->andReturn( 'submenu_hook' );

		Actions\expectAdded( 'load-toplevel_page_dsgvo-form' )->once();

		$menu = new AdminMenu( $this->container );
		$menu->register_menus();
	}

	/**
	 * @test
	 */
	public function test_handle_form_page_load_skips_when_no_edit_action(): void {
		$this->stub_admin_functions();

		$_GET['action'] = 'list';

		$menu = new AdminMenu( $this->container );
		$menu->handle_form_page_load();

		// No exception, no side effects — method returns silently.
		$this->assertTrue( true );
	}

	/**
	 * @test
	 */
	public function test_handle_form_page_load_skips_when_action_not_set(): void {
		unset( $_GET['action'] );

		$menu = new AdminMenu( $this->container );
		$menu->handle_form_page_load();

		$this->assertTrue( true );
	}

	/**
	 * @test
	 */
	public function test_handle_form_page_load_creates_shared_form_edit_page_on_edit_action(): void {
		$this->stub_admin_functions();

		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn();

		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->andReturn( '' );
		$wpdb->shouldReceive( 'get_row' )->andReturn( null );
		$wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		$GLOBALS['wpdb'] = $wpdb;

		$_GET['action']            = 'edit';
		$_GET['form_id']           = '0';
		$_SERVER['REQUEST_METHOD'] = 'GET'; // so maybe_save_and_redirect returns early.

		$menu = new AdminMenu( $this->container );
		$menu->handle_form_page_load();

		// Shared FormEditPage instance set — render_form_list_page should reuse it.
		$output = $this->capture_render( array( $menu, 'render_form_list_page' ) );

		$this->assertStringContainsString( 'form-table', $output );
		$this->assertStringContainsString( 'dsgvo-fields-container', $output );
	}

	/**
	 * Capture output from a render callback.
	 *
	 * @param callable $callback The render method to invoke.
	 * @return string Captured output.
	 */
	private function capture_render( callable $callback ): string {
		ob_start();
		$callback();
		return (string) ob_get_clean();
	}

	// ──────────────────────────────────────────────────
	// sanitize_key() on $_GET['action'] — Task #177
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @security-relevant OWASP — $_GET['action'] sanitized before routing comparison
	 */
	public function test_sanitize_key_normalizes_action_for_form_page_routing(): void {
		$this->stub_admin_functions( array( 'sanitize_key', 'wp_unslash' ) );

		// sanitize_key lowercases and strips non-alphanumeric/dash/underscore chars.
		Functions\when( 'sanitize_key' )->alias(
			function ( $key ): string {
				return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
			}
		);
		Functions\when( 'wp_unslash' )->alias(
			function ( $value ) {
				return is_string( $value ) ? stripslashes( $value ) : $value;
			}
		);

		// Mocks for FormEditPage (form not found → renders empty form builder).
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn();

		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->andReturn( '' );
		$wpdb->shouldReceive( 'get_row' )->andReturn( null );
		$wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		$GLOBALS['wpdb'] = $wpdb;

		// Malicious action value: UPPERCASE + backslash + special chars.
		$_GET['action']  = 'EDIT\\';
		$_GET['form_id'] = '0';

		$menu   = new AdminMenu( $this->container );
		$output = $this->capture_render( array( $menu, 'render_form_list_page' ) );

		// sanitize_key('EDIT\\') → 'edit' → routes to FormEditPage.
		$this->assertStringContainsString( 'form-table', $output );
		$this->assertStringContainsString( 'dsgvo-fields-container', $output );
	}

	/**
	 * @test
	 */
	public function test_sanitize_key_rejects_invalid_action_as_non_match(): void {
		$this->stub_admin_functions( array( 'sanitize_key', 'wp_unslash' ) );

		Functions\when( 'sanitize_key' )->alias(
			function ( $key ): string {
				return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
			}
		);
		Functions\when( 'wp_unslash' )->alias(
			function ( $value ) {
				return is_string( $value ) ? stripslashes( $value ) : $value;
			}
		);
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		// Mock wpdb for FormListPage.
		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		$wpdb->shouldReceive( 'prepare' )->andReturn( '' );
		$GLOBALS['wpdb'] = $wpdb;

		// Action that sanitizes to something that doesn't match any route.
		$_GET['action'] = '../../etc/passwd';

		$menu   = new AdminMenu( $this->container );
		$output = $this->capture_render( array( $menu, 'render_form_list_page' ) );

		// Falls through to default form list page (no edit/consent/view match).
		$this->assertStringContainsString( 'Formulare', $output );
		$this->assertStringNotContainsString( 'dsgvo-fields-container', $output );
	}

	/**
	 * @test
	 */
	public function test_handle_form_page_load_sanitizes_action(): void {
		$this->stub_admin_functions( array( 'sanitize_key', 'wp_unslash' ) );

		Functions\when( 'sanitize_key' )->alias(
			function ( $key ): string {
				return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
			}
		);
		Functions\when( 'wp_unslash' )->alias(
			function ( $value ) {
				return is_string( $value ) ? stripslashes( $value ) : $value;
			}
		);

		// Action that sanitizes to 'edit'.
		$_GET['action'] = 'EDIT';
		$_SERVER['REQUEST_METHOD'] = 'GET';

		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn();

		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->andReturn( '' );
		$wpdb->shouldReceive( 'get_row' )->andReturn( null );
		$wpdb->shouldReceive( 'get_results' )->andReturn( array() );
		$GLOBALS['wpdb'] = $wpdb;

		$menu = new AdminMenu( $this->container );
		$menu->handle_form_page_load();

		// If sanitize_key works, 'EDIT' → 'edit' → FormEditPage created.
		// We can verify by rendering — the shared instance should be used.
		$output = $this->capture_render( array( $menu, 'render_form_list_page' ) );
		$this->assertStringContainsString( 'dsgvo-fields-container', $output );
	}

	/**
	 * @test
	 */
	public function test_handle_submission_page_load_sanitizes_action_and_do(): void {
		$this->stub_admin_functions( array( 'sanitize_key', 'wp_unslash' ) );

		Functions\when( 'sanitize_key' )->alias(
			function ( $key ): string {
				return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
			}
		);
		Functions\when( 'wp_unslash' )->alias(
			function ( $value ) {
				return is_string( $value ) ? stripslashes( $value ) : $value;
			}
		);

		// Backslash-injected action and do params.
		$_GET = array( 'action' => 'VIEW\\', 'do' => 'EXPORT\\', 'submission_id' => '42' );
		$_POST                     = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';

		// sanitize_key('VIEW\\') → 'view', sanitize_key('EXPORT\\') → 'export'
		// This would call SubmissionViewPage::handle_export() which needs many mocks.
		// Instead, we verify the routing check passes by mocking the expected chain.
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'check_admin_referer' )->justReturn( 1 );

		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->andReturnUsing(
			static fn ( string $sql, ...$args ): string => str_contains( $sql, 'submission_deletion_pending' ) ? 'ACCESS_STATE' : 'PAYLOAD'
		);
		$wpdb->last_error = '';
		$wpdb->shouldReceive( 'get_row' )->with( 'ACCESS_STATE', ARRAY_A )->once()->andReturn(
			array( 'form_id' => '10', 'is_restricted' => '0', 'submission_deletion_pending' => '0', 'form_deletion_pending' => '0' )
		);
		$wpdb->shouldReceive( 'get_row' )->with( 'PAYLOAD', ARRAY_A )->once()->andReturn( null );
		$GLOBALS['wpdb'] = $wpdb;

		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		// SubmissionViewPage::handle_export calls wp_die when submission not found.
		Functions\expect( 'wp_die' )
			->once()
			->andReturnUsing(
				function (): never {
					throw new \RuntimeException( 'wp_die: export not found' );
				}
			);

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'wp_die: export not found' );

		$menu = new AdminMenu( $this->container );
		$menu->handle_submission_page_load();
	}

	/**
	 * @test
	 */
	public function test_render_submission_page_sanitizes_view_action(): void {
		$this->stub_admin_functions( array( 'sanitize_key', 'wp_unslash' ) );

		Functions\when( 'sanitize_key' )->alias(
			function ( $key ): string {
				return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
			}
		);
		Functions\when( 'wp_unslash' )->alias(
			function ( $value ) {
				return is_string( $value ) ? stripslashes( $value ) : $value;
			}
		);
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );

		$wpdb         = \Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->andReturnUsing( static fn ( string $sql ): string => $sql );
		$wpdb->last_error = '';
		$wpdb->shouldReceive( 'get_row' )->andReturnUsing(
			static function ( string $sql ) {
				return str_contains( $sql, 'submission_deletion_pending' )
					? array(
						'form_id'                     => '10',
						'is_restricted'               => '0',
						'submission_deletion_pending' => '0',
						'form_deletion_pending'       => '0',
					)
					: null;
			}
		);
		$GLOBALS['wpdb'] = $wpdb;

		// UPPERCASE 'VIEW' + backslash should sanitize to 'view'.
		$_GET['action']        = 'VIEW\\';
		$_GET['submission_id'] = '42';

		Functions\expect( 'wp_die' )
			->once()
			->andReturnUsing(
				function (): never {
					throw new \RuntimeException( 'wp_die: not found' );
				}
			);

		$this->expectException( \RuntimeException::class );

		$menu = new AdminMenu( $this->container );
		$menu->render_submission_list_page();
	}
}
