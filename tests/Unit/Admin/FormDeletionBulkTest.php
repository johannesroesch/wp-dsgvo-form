<?php
/**
 * Integration-focused tests for bulk form deletion result handling.
 *
 * Database and file-path values are test-only fixtures; path failures are
 * triggered before FileHandler can access the filesystem.
 *
 * @package WpDsgvoForm\Tests\Unit\Admin
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Admin;

use Brain\Monkey\Functions;
use Mockery;
use WpDsgvoForm\Admin\FormListTable;
use WpDsgvoForm\Tests\TestCase;

class FormDeletionBulkTest extends TestCase {

	private array $notices = array();
	private array $saved_request = array();
	private array $saved_post = array();

	protected function setUp(): void {
		parent::setUp();
		$this->saved_request = $_REQUEST;
		$this->saved_post    = $_POST;
		$_REQUEST            = array( 'action' => 'delete' );
		$_POST                = array( 'form_ids' => array( '17' ) );
		$this->notices        = array();

		Functions\when( '__' )->returnArg();
		Functions\when( '_n' )->alias(
			static fn ( string $single, string $plural, int $number ): string => 1 === $number ? $single : $plural
		);
		Functions\when( 'get_current_user_id' )->justReturn( 9 );
		Functions\when( 'current_time' )->justReturn( '2026-12-14 12:00:00' );
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'check_admin_referer' )->justReturn( true );
		Functions\when( 'delete_transient' )->justReturn( true );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'absint' )->alias( 'intval' );
		Functions\expect( 'add_settings_error' )->andReturnUsing(
			function ( string $setting, string $code, string $message, string $type = 'error' ): void {
				$this->notices[] = array( $setting, $code, $message, $type );
			}
		);
	}

	protected function tearDown(): void {
		$_REQUEST = $this->saved_request;
		$_POST    = $this->saved_post;
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	public function test_bulk_delete_reports_success_only_when_coordinator_deletes_form(): void {
		$state = $this->make_wpdb_fixture( 'success' );

		$table = new FormListTable();
		$table->prepare_items();

		$this->assertTrue( $state->form_deleted );
		$this->assertNotEmpty( $this->notices );
		$this->assertContains( 'success', array_column( $this->notices, 3 ) );
		$this->assertNotContains( 'error', array_column( $this->notices, 3 ) );
	}

	/**
	 * @dataProvider failed_deletion_modes
	 * A failed audit, failed safe file-path validation, or an Art. 18 hold must
	 * never emit a success notice for the selected form.
	 */
	public function test_bulk_delete_never_reports_success_for_held_or_failed_form( string $mode ): void {
		$state = $this->make_wpdb_fixture( $mode );

		$table = new FormListTable();
		$table->prepare_items();

		$this->assertFalse( $state->form_deleted );
		$this->assertNotContains( 'success', array_column( $this->notices, 3 ) );
		$this->assertContains( 'error', array_column( $this->notices, 3 ) );
		if ( 'audit_failure' === $mode || 'restricted' === $mode ) {
			$this->assertFalse( $state->form_pending );
			$this->assertSame( array(), $state->deleted_tables );
		}
		if ( 'file_io_failure' === $mode ) {
			$this->assertTrue( $state->form_pending );
			$this->assertFalse( $state->form_active );
			$this->assertTrue( $state->child_pending );
			$this->assertSame( array( 'file-reference-71' ), $state->file_references );
			$this->assertSame( 'fixture-encrypted-dek', $state->encrypted_dek );
			$this->assertSame( array(), $state->deleted_tables );
		}
	}

	public static function failed_deletion_modes(): array {
		return array(
			'audit failure before mutation' => array( 'audit_failure' ),
			'file deletion validation failure after pending transition' => array( 'file_io_failure' ),
			'restricted child hold' => array( 'restricted' ),
		);
	}

	/**
	 * Provides a transaction-aware fake wpdb backed only by in-memory values.
	 *
	 * @param string $mode Fixture behavior.
	 */
	private function make_wpdb_fixture( string $mode ): object {
		$state                           = (object) array(
			'mode'           => $mode,
			'form_pending'   => false,
			'form_active'    => true,
			'child_pending'  => false,
			'form_deleted'   => false,
			'encrypted_dek'  => 'fixture-encrypted-dek',
			'file_references' => 'file_io_failure' === $mode ? array( 'file-reference-71' ) : array(),
			'deleted_tables' => array(),
			'staged_tables'  => array(),
		);
		$wpdb                           = Mockery::mock( 'wpdb' );
		$wpdb->prefix                   = 'wp_';
		$wpdb->last_error               = '';
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $sql, ...$args ): string {
				$values = array_map( static fn ( $value ) => is_int( $value ) ? (string) $value : "'" . (string) $value . "'", $args );
				return vsprintf( str_replace( array( '%d', '%s' ), '%s', $sql ), $values );
			}
		);
		$wpdb->shouldReceive( 'esc_like' )->byDefault()->andReturnUsing( static fn ( string $value ): string => addcslashes( $value, '_%\\' ) );
		$wpdb->shouldReceive( 'get_charset_collate' )->byDefault()->andReturn( 'DEFAULT CHARACTER SET utf8mb4' );
		$wpdb->shouldReceive( 'get_row' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( str_contains( $sql, 'SHOW TABLE STATUS' ) ) {
					return array( 'Engine' => 'InnoDB' );
				}
				if ( str_contains( $sql, 'FROM `wp_dsgvo_forms`' ) ) {
					if ( str_contains( $sql, 'FOR UPDATE' ) ) {
						return array( 'id' => 17 );
					}
					if ( str_contains( $sql, 'SELECT deletion_pending, is_active' ) ) {
						return array( 'deletion_pending' => (int) $state->form_pending, 'is_active' => (int) $state->form_active );
					}
					return array( 'id' => 17, 'is_active' => (int) $state->form_active, 'deletion_pending' => (int) $state->form_pending );
				}
				return null;
			}
		);
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( str_contains( $sql, 'SELECT deletion_pending FROM `wp_dsgvo_forms`' ) ) {
					return (string) (int) $state->form_pending;
				}
				if ( str_contains( $sql, 'COUNT(*)' ) && 'restricted' === $state->mode ) {
					return '1';
				}
				return '0';
			}
		);
		$wpdb->shouldReceive( 'get_col' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				return str_contains( $sql, 'FOR UPDATE' ) || str_contains( $sql, 'WHERE form_id' )
					? ( 'file_io_failure' === $state->mode ? array( '71' ) : array() )
					: array();
			}
		);
		$wpdb->shouldReceive( 'get_results' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( str_contains( $sql, 'dsgvo_submission_files' ) && 'file_io_failure' === $state->mode ) {
					return array( array( 'id' => 901, 'file_path' => '../outside-test-fixture.enc' ) );
				}
				return array(); // Form::find_all() sees no remaining fixture rows after action processing.
			}
		);
		$wpdb->shouldReceive( 'query' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( 'START TRANSACTION' === $sql ) {
					$state->staged_tables = array();
					return 1;
				}
				if ( 'COMMIT' === $sql ) {
					$state->deleted_tables = array_merge( $state->deleted_tables, $state->staged_tables );
					if ( in_array( 'wp_dsgvo_forms', $state->staged_tables, true ) ) {
						$state->form_deleted = true;
					}
					return 1;
				}
				if ( 'ROLLBACK' === $sql ) {
					$state->staged_tables = array();
					return 1;
				}
				if ( str_contains( $sql, 'UPDATE `wp_dsgvo_forms` SET deletion_pending' ) ) {
					$state->form_pending = true;
					$state->form_active  = false;
					return 1;
				}
				if ( str_contains( $sql, 'UPDATE `wp_dsgvo_submissions` SET deletion_pending' ) ) {
					$state->child_pending = true;
					return 1;
				}
				return str_starts_with( $sql, 'DELETE FROM `wp_dsgvo_submission_files`' ) ? 1 : 0;
			}
		);
		$wpdb->shouldReceive( 'delete' )->byDefault()->andReturnUsing(
			static function ( string $table ) use ( $state ) {
				$state->staged_tables[] = $table;
				return 'wp_dsgvo_forms' === $table ? 1 : 0;
			}
		);
		$wpdb->shouldReceive( 'insert' )->byDefault()->andReturnUsing(
			static fn (): bool => 'audit_failure' !== $state->mode
		);

		$GLOBALS['wpdb'] = $wpdb;
		return $state;
	}
}
