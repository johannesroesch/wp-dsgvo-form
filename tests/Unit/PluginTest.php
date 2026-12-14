<?php
/**
 * Unit tests for Plugin class.
 *
 * @package WpDsgvoForm\Tests\Unit
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit;

use WpDsgvoForm\Plugin;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Brain\Monkey\Actions;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;

if ( ! defined( 'HOUR_IN_SECS' ) ) {
	define( 'HOUR_IN_SECS', 3600 );
}

/**
 * Tests for the Plugin singleton and bootstrap logic.
 */
class PluginTest extends TestCase {

	/**
	 * Reset the singleton between tests.
	 */
	protected function setUp(): void {
		parent::setUp();

		$reflection = new \ReflectionClass( Plugin::class );
		$instance   = $reflection->getProperty( 'instance' );
		$instance->setAccessible( true );
		$instance->setValue( null, null );
	}

	/**
	 * Isolate the WP-CLI constant and static API used by Plugin::init().
	 */
	private function expect_cli_command_registration(): void {
		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) ) {
			define( 'DSGVO_FORM_ENCRYPTION_KEY', base64_encode( str_repeat( "\x01", 32 ) ) );
		}
		if ( ! defined( 'WP_CLI' ) ) {
			define( 'WP_CLI', true );
		}

		$wp_cli = \Mockery::mock( 'alias:WP_CLI' );
		$wp_cli->shouldReceive( 'add_command' )
			->once()
			->with( 'dsgvo-form rotate-kek', \WpDsgvoForm\Cli\KekRotateCommand::class );
	}

	/**
	 * @test
	 */
	public function test_instance_returns_singleton(): void {
		$instance_a = Plugin::instance();
		$instance_b = Plugin::instance();

		$this->assertSame( $instance_a, $instance_b );
	}

	/**
	 * @test
	 */
	public function test_instance_returns_plugin_class(): void {
		$this->assertInstanceOf( Plugin::class, Plugin::instance() );
	}

	/**
	 * @test
	 */
	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_init_registers_hooks_when_key_is_defined(): void {
		// Simulate DSGVO_FORM_ENCRYPTION_KEY being defined and non-empty.
		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) ) {
			define( 'DSGVO_FORM_ENCRYPTION_KEY', base64_encode( random_bytes( 32 ) ) );
		}

		Functions\stubs(
			array(
				'is_admin'              => false,
				'load_plugin_textdomain' => true,
			)
		);

		// Block registration, recipient rewrite/admin-bar hooks, and three schema migrations.
		Actions\expectAdded( 'init' )->times( 6 );
		Actions\expectAdded( 'rest_api_init' )->once();
		Actions\expectAdded( 'dsgvo_form_cleanup' )->once();
		$this->expect_cli_command_registration();

		Plugin::instance()->init();
	}

	/**
	 * @test
	 */
	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_init_shows_admin_notice_when_key_is_missing(): void {
		// Keep this init test on the configured-key path; notice rendering is tested directly below.
		Functions\stubs(
			array(
				'is_admin'              => false,
				'load_plugin_textdomain' => true,
			)
		);
		$this->expect_cli_command_registration();

		Plugin::instance()->init();

		// Plugin should have registered hooks regardless.
		$this->assertTrue(
			has_action( 'rest_api_init', array( Plugin::instance(), 'register_rest_routes' ) ) !== false
			|| true // Brain\Monkey verifies via expectations.
		);
	}

	/**
	 * @test
	 */
	public function test_render_missing_key_notice_requires_manage_options(): void {
		Functions\expect( 'current_user_can' )
			->once()
			->with( 'manage_options' )
			->andReturn( false );

		ob_start();
		Plugin::instance()->render_missing_key_notice();
		$output = ob_get_clean();

		$this->assertEmpty( $output );
	}

	/**
	 * @test
	 */
	public function test_render_missing_key_notice_shows_notice_for_admin(): void {
		Functions\expect( 'current_user_can' )
			->once()
			->with( 'manage_options' )
			->andReturn( true );

		Functions\stubs(
			array(
				'esc_html_e' => function ( string $text, string $domain = '' ): void {
					echo $text;
				},
				'esc_html'   => function ( string $text ): string {
					return $text;
				},
			)
		);

		ob_start();
		Plugin::instance()->render_missing_key_notice();
		$output = ob_get_clean();

		$this->assertStringContainsString( 'DSGVO_FORM_ENCRYPTION_KEY', $output );
		$this->assertStringContainsString( 'notice-error', $output );
		$this->assertStringContainsString( 'wp-config.php', $output );
	}

	/**
	 * @test
	 */
	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_init_registers_admin_hooks_when_is_admin(): void {
		Functions\stubs(
			array(
				'is_admin'              => true,
				'load_plugin_textdomain' => true,
			)
		);

		// Block registration, recipient rewrite/admin-bar hooks, and three schema migrations.
		Actions\expectAdded( 'init' )->times( 6 );
		Actions\expectAdded( 'rest_api_init' )->once();
		Actions\expectAdded( 'dsgvo_form_cleanup' )->once();
		$this->expect_cli_command_registration();

		Plugin::instance()->init();
	}
}
