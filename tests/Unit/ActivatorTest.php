<?php
/**
 * Unit tests for Activator class.
 *
 * @package WpDsgvoForm\Tests\Unit
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit;

use WpDsgvoForm\Activator;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for plugin activation logic.
 */
class ActivatorTest extends TestCase {

	/**
	 * Set up common stubs needed by every Activator test.
	 *
	 * @param string[] $skip Function names to NOT stub (handled by test).
	 */
	private function stub_activation_deps( array $skip = array() ): void {
		$wpdb                = \Mockery::mock( 'wpdb' );
		$wpdb->prefix        = 'wp_';
		$wpdb->last_error    = '';
		$wpdb->shouldReceive( 'get_charset_collate' )
			->andReturn( 'DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci' );
		$wpdb->shouldReceive( 'get_results' )->byDefault()->andReturn( array() );
		$wpdb->shouldReceive( 'esc_like' )->byDefault()->andReturnUsing(
			static fn ( string $value ): string => addcslashes( $value, '_%\\' )
		);

		$GLOBALS['wpdb'] = $wpdb;

		$defaults = array(
			'__'                  => 'returnArg',
			'dbDelta'             => array(),
			'add_role'            => null,
			'get_role'            => null,
			'wp_next_scheduled'   => false,
			'wp_schedule_event'   => true,
			'add_option'          => true,
			'update_option'       => true,
			'delete_option'       => true,
			'flush_rewrite_rules' => null,
			'get_users'           => array(),
			'get_current_user_id' => 1,
		);

		foreach ( $defaults as $func => $return ) {
			if ( in_array( $func, $skip, true ) ) {
				continue;
			}
			if ( 'returnArg' === $return ) {
				Functions\when( $func )->returnArg();
			} elseif ( null === $return ) {
				Functions\when( $func )->justReturn( null );
			} else {
				Functions\when( $func )->justReturn( $return );
			}
		}
	}

	/**
	 * Existing maybe_upgrade scenarios use a database where this independent migration is complete.
	 */
	private function expect_processing_schema_migrated(): void {
		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '1' );
		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_deletion_schema_version', '0' )
			->andReturn( '1' );
		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_crypto_mac_schema_version', '0' )
			->andReturn( '1' );
	}

	/**
	 * Expects the safely escaped SHOW TABLES LIKE check.
	 *
	 * @param object     $wpdb       Database mock.
	 * @param int|false  $query_result Result from the SHOW TABLES query.
	 * @param string|null $found_table Table name returned by get_var when present.
	 */
	private function expect_submission_table_lookup( object $wpdb, $query_result, ?string $found_table = null ): void {
		$escaped_table = 'wp\\_dsgvo\\_submissions';
		$wpdb->shouldReceive( 'esc_like' )
			->once()
			->with( 'wp_dsgvo_submissions' )
			->andReturn( $escaped_table );
		$wpdb->shouldReceive( 'prepare' )
			->once()
			->with( 'SHOW TABLES LIKE %s', $escaped_table )
			->andReturn( 'PREPARED SHOW TABLES' );
		$wpdb->shouldReceive( 'suppress_errors' )->once()->withNoArgs()->andReturn( true );
		$wpdb->shouldReceive( 'query' )->once()->with( 'PREPARED SHOW TABLES' )->andReturn( $query_result );
		$wpdb->shouldReceive( 'suppress_errors' )->once()->with( true )->andReturn( false );

		if ( false !== $query_result && 0 !== $query_result ) {
			$wpdb->shouldReceive( 'get_var' )->once()->withNoArgs()->andReturn( $found_table );
		}
	}

	/**
	 * Captures PHP error_log output in an isolated temporary file.
	 *
	 * @param callable():void $callback Operation that may log a diagnostic.
	 * @return string Captured log contents.
	 */
	private function capture_error_log( callable $callback ): string {
		$log_file = tempnam( sys_get_temp_dir(), 'wpdsgvo-test-log-' );
		if ( false === $log_file ) {
			$this->fail( 'Could not create a temporary error-log file.' );
			return '';
		}

		$previous_error_log = ini_get( 'error_log' );
		ini_set( 'error_log', $log_file );
		try {
			$callback();
			return (string) file_get_contents( $log_file );
		} finally {
			if ( false !== $previous_error_log ) {
				ini_set( 'error_log', $previous_error_log );
			}
			unlink( $log_file );
		}
	}

	/**
	 * @test
	 */
	public function test_activate_creates_six_database_tables(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$tables_created = array();

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$tables_created ): array {
					if ( preg_match( '/CREATE TABLE (\S+)/', $sql, $matches ) ) {
						$tables_created[] = $matches[1];
					}
					return array();
				}
			);

		Activator::activate();

		$expected_tables = array(
			'wp_dsgvo_forms',
			'wp_dsgvo_fields',
			'wp_dsgvo_submissions',
			'wp_dsgvo_submission_files',
			'wp_dsgvo_form_recipients',
			'wp_dsgvo_audit_log',
		);

		foreach ( $expected_tables as $table ) {
			$this->assertContains( $table, $tables_created, "Table {$table} was not created." );
		}
	}

	/**
	 * @test
	 */
	public function test_activate_creates_reader_role(): void {
		$this->stub_activation_deps( array( 'add_role' ) );

		$roles_created = array();

		Functions\expect( 'add_role' )
			->andReturnUsing(
				function ( string $role, string $display_name, array $capabilities ) use ( &$roles_created ): void {
					$roles_created[ $role ] = $capabilities;
				}
			);

		Activator::activate();

		$this->assertArrayHasKey( 'wp_dsgvo_form_reader', $roles_created );
		$this->assertTrue( $roles_created['wp_dsgvo_form_reader']['read'] );
		$this->assertTrue( $roles_created['wp_dsgvo_form_reader']['dsgvo_form_view_submissions'] );
	}

	/**
	 * @test
	 */
	public function test_activate_creates_supervisor_role(): void {
		$this->stub_activation_deps( array( 'add_role' ) );

		$roles_created = array();

		Functions\expect( 'add_role' )
			->andReturnUsing(
				function ( string $role, string $display_name, array $capabilities ) use ( &$roles_created ): void {
					$roles_created[ $role ] = $capabilities;
				}
			);

		Activator::activate();

		$this->assertArrayHasKey( 'wp_dsgvo_form_supervisor', $roles_created );
		$this->assertTrue( $roles_created['wp_dsgvo_form_supervisor']['read'] );
		$this->assertTrue( $roles_created['wp_dsgvo_form_supervisor']['dsgvo_form_view_submissions'] );
		$this->assertTrue( $roles_created['wp_dsgvo_form_supervisor']['dsgvo_form_view_all_submissions'] );
	}

	/**
	 * @test
	 */
	public function test_activate_grants_admin_all_dsgvo_capabilities(): void {
		$this->stub_activation_deps( array( 'get_role' ) );

		$admin_caps = array();
		$admin_role = \Mockery::mock( 'WP_Role' );
		$admin_role->shouldReceive( 'add_cap' )
			->andReturnUsing(
				function ( string $cap ) use ( &$admin_caps ): void {
					$admin_caps[] = $cap;
				}
			);

		Functions\expect( 'get_role' )
			->with( 'administrator' )
			->andReturn( $admin_role );

		Activator::activate();

		$expected_caps = array(
			'dsgvo_form_manage',
			'dsgvo_form_view_submissions',
			'dsgvo_form_view_all_submissions',
			'dsgvo_form_delete_submissions',
			'dsgvo_form_export',
		);

		foreach ( $expected_caps as $cap ) {
			$this->assertContains( $cap, $admin_caps, "Admin capability {$cap} was not granted." );
		}
	}

	/**
	 * @test
	 */
	public function test_activate_schedules_hourly_cron(): void {
		$this->stub_activation_deps( array( 'wp_next_scheduled', 'wp_schedule_event' ) );

		Functions\expect( 'wp_next_scheduled' )
			->with( 'dsgvo_form_cleanup' )
			->andReturn( false );

		Functions\expect( 'wp_schedule_event' )
			->once()
			->with( \Mockery::type( 'int' ), 'hourly', 'dsgvo_form_cleanup' )
			->andReturn( true );

		Activator::activate();
	}

	/**
	 * @test
	 */
	public function test_activate_does_not_reschedule_existing_cron(): void {
		$this->stub_activation_deps( array( 'wp_next_scheduled', 'wp_schedule_event' ) );

		Functions\expect( 'wp_next_scheduled' )
			->with( 'dsgvo_form_cleanup' )
			->andReturn( 1713350400 );

		Functions\expect( 'wp_schedule_event' )->never();

		Activator::activate();
	}

	/**
	 * @test
	 */
	public function test_activate_stores_db_version_option(): void {
		$this->stub_activation_deps( array( 'update_option' ) );

		Functions\expect( 'update_option' )
			->once()
			->with( 'wpdsgvo_db_version', WPDSGVO_VERSION )
			->andReturn( true );

		Activator::activate();
	}

	/**
	 * @test
	 */
	public function test_submissions_table_has_encryption_columns(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$submissions_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$submissions_sql ): array {
					if ( str_contains( $sql, 'dsgvo_submissions' ) && ! str_contains( $sql, 'submission_files' ) ) {
						$submissions_sql = $sql;
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertStringContainsString( 'encrypted_data', $submissions_sql );
		$this->assertStringContainsString( 'iv', $submissions_sql );
		$this->assertStringContainsString( 'auth_tag', $submissions_sql );
		$this->assertStringContainsString( 'email_lookup_hash', $submissions_sql );
	}

	/**
	 * @test
	 */
	public function test_submissions_table_has_dsgvo_columns(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$submissions_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$submissions_sql ): array {
					if ( str_contains( $sql, 'dsgvo_submissions' ) && ! str_contains( $sql, 'submission_files' ) ) {
						$submissions_sql = $sql;
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertStringContainsString( 'is_restricted', $submissions_sql );
		$this->assertStringContainsString( 'consent_timestamp', $submissions_sql );
		$this->assertStringContainsString( 'consent_text_version', $submissions_sql );
		$this->assertStringContainsString( 'expires_at', $submissions_sql );
	}

	/**
	 * @test
	 * Both parent forms and child submissions persist retry markers in schema.
	 */
	public function test_form_and_submission_tables_have_deletion_pending_columns(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$forms_sql       = '';
		$submissions_sql = '';
		Functions\expect( 'dbDelta' )->andReturnUsing(
			function ( string $sql ) use ( &$forms_sql, &$submissions_sql ): array {
				if ( str_contains( $sql, 'dsgvo_forms' ) && ! str_contains( $sql, 'form_recipients' ) ) {
					$forms_sql = $sql;
				}
				if ( str_contains( $sql, 'dsgvo_submissions' ) && ! str_contains( $sql, 'submission_files' ) ) {
					$submissions_sql = $sql;
				}
				return array();
			}
		);

		Activator::activate();

		$this->assertMatchesRegularExpression( '/deletion_pending tinyint\(1\) NOT NULL DEFAULT 0/', $forms_sql );
		$this->assertMatchesRegularExpression( '/deletion_pending tinyint\(1\) NOT NULL DEFAULT 0/', $submissions_sql );
	}

	/**
	 * @test
	 * Each one-time schema guard remains independent. A failed SHOW COLUMNS
	 * inspection is retried and cannot stamp the migration as complete.
	 */
	public function test_deletion_schema_guard_retries_after_inspection_failure_independently(): void {
		[ $wpdb, $state ] = $this->make_schema_migration_wpdb(
			array(
				'wp_dsgvo_forms'            => array( 'id', 'deletion_pending', 'crypto_version' ),
				'wp_dsgvo_submissions'      => array( 'id', 'deletion_pending', 'crypto_version' ),
				'wp_dsgvo_submission_files' => array( 'id', 'crypto_version' ),
			),
			true
		);
		$GLOBALS['wpdb'] = $wpdb;
		Functions\expect( 'get_option' )->twice()
			->with( 'wpdsgvo_deletion_schema_version', '0' )
			->andReturn( '0', '0' );
		Functions\expect( 'get_option' )->never()->with( 'wpdsgvo_crypto_mac_schema_version', '0' );
		$updated_guards = array();
		Functions\expect( 'update_option' )->once()->andReturnUsing(
			function ( string $name, string $value ) use ( &$updated_guards ): bool {
				$updated_guards[] = array( $name, $value );
				return true;
			}
		);

		Activator::maybe_migrate_deletion_schema();
		$this->assertSame( array(), $updated_guards, 'An unverified column inspection must not stamp the deletion guard.' );

		Activator::maybe_migrate_deletion_schema();

		$this->assertSame( array( array( 'wpdsgvo_deletion_schema_version', '1' ) ), $updated_guards );
		$this->assertSame( 7, $state->show_columns_reads );
	}

	/**
	 * @test
	 * Crypto schema migration guard can retry without reading or stamping the
	 * deletion migration guard. This exercises schema verification only.
	 */
	public function test_crypto_mac_schema_guard_retries_without_touching_deletion_guard(): void {
		[ $wpdb, $state ] = $this->make_schema_migration_wpdb(
			array(
				'wp_dsgvo_forms'            => array( 'id', 'crypto_mac' ),
				'wp_dsgvo_submissions'      => array( 'id', 'crypto_mac' ),
				'wp_dsgvo_submission_files' => array( 'id', 'crypto_mac', 'crypto_cipher_hash' ),
			),
			true
		);
		$GLOBALS['wpdb'] = $wpdb;
		Functions\expect( 'get_option' )->twice()
			->with( 'wpdsgvo_crypto_mac_schema_version', '0' )
			->andReturn( '0', '0' );
		Functions\expect( 'get_option' )->never()->with( 'wpdsgvo_deletion_schema_version', '0' );
		$updated_guards = array();
		Functions\expect( 'update_option' )->once()->andReturnUsing(
			function ( string $name, string $value ) use ( &$updated_guards ): bool {
				$updated_guards[] = array( $name, $value );
				return true;
			}
		);

		Activator::maybe_migrate_crypto_mac_schema();
		$this->assertSame( array(), $updated_guards, 'A failed schema inspection cannot stamp the crypto-MAC guard.' );

		Activator::maybe_migrate_crypto_mac_schema();

		$this->assertSame( array( array( 'wpdsgvo_crypto_mac_schema_version', '1' ) ), $updated_guards );
		$this->assertSame( 7, $state->show_columns_reads );
	}

	/** @test */
	public function test_deletion_schema_migration_does_not_inspect_columns_when_table_is_missing(): void {
		[ $wpdb, $state ] = $this->make_schema_migration_wpdb(
			array(),
			false,
			false
		);
		$GLOBALS['wpdb'] = $wpdb;
		Functions\expect( 'get_option' )->once()->with( 'wpdsgvo_deletion_schema_version', '0' )->andReturn( '0' );
		Functions\expect( 'update_option' )->never();
		$wpdb->shouldNotReceive( 'get_results' );
		$wpdb->shouldNotReceive( 'get_var' );

		Activator::maybe_migrate_deletion_schema();

		$this->assertSame( 0, $state->show_columns_reads );
	}

	/** @test */
	public function test_deletion_schema_guard_stays_unset_when_add_column_query_fails(): void {
		[ $wpdb, $state ] = $this->make_schema_migration_wpdb(
			array(
				'wp_dsgvo_forms'            => array( 'id' ),
				'wp_dsgvo_submissions'      => array( 'id', 'deletion_pending', 'crypto_version' ),
				'wp_dsgvo_submission_files' => array( 'id', 'crypto_version' ),
			),
			false,
			true,
			true
		);
		$GLOBALS['wpdb'] = $wpdb;
		Functions\expect( 'get_option' )->once()->with( 'wpdsgvo_deletion_schema_version', '0' )->andReturn( '0' );
		Functions\expect( 'update_option' )->never();

		Activator::maybe_migrate_deletion_schema();

		$this->assertSame( 1, $state->show_columns_reads );
		$this->assertContains( 'wp_dsgvo_forms:deletion_pending', $state->alter_attempts );
	}

	/** @test */
	public function test_schema_guard_stays_unset_when_verification_inspection_fails(): void {
		[ $wpdb, $state ] = $this->make_schema_migration_wpdb(
			array(
				'wp_dsgvo_forms'            => array( 'id', 'deletion_pending', 'crypto_version' ),
				'wp_dsgvo_submissions'      => array( 'id', 'deletion_pending', 'crypto_version' ),
				'wp_dsgvo_submission_files' => array( 'id', 'crypto_version' ),
			),
			false,
			true,
			false,
			4
		);
		$GLOBALS['wpdb'] = $wpdb;
		Functions\expect( 'get_option' )->once()->with( 'wpdsgvo_deletion_schema_version', '0' )->andReturn( '0' );
		Functions\expect( 'update_option' )->never();

		Activator::maybe_migrate_deletion_schema();

		$this->assertSame( 4, $state->show_columns_reads );
	}

	/** @test */
	public function test_schema_guard_stays_unset_when_verification_still_lacks_columns(): void {
		[ $wpdb, $state ] = $this->make_schema_migration_wpdb(
			array(
				'wp_dsgvo_forms'            => array( 'id' ),
				'wp_dsgvo_submissions'      => array( 'id', 'deletion_pending', 'crypto_version' ),
				'wp_dsgvo_submission_files' => array( 'id', 'crypto_version' ),
			),
			false,
			true,
			false,
			null,
			true
		);
		$GLOBALS['wpdb'] = $wpdb;
		Functions\expect( 'get_option' )->once()->with( 'wpdsgvo_deletion_schema_version', '0' )->andReturn( '0' );
		Functions\expect( 'update_option' )->never();

		Activator::maybe_migrate_deletion_schema();

		$this->assertSame( 4, $state->show_columns_reads );
		$this->assertNotContains( 'wp_dsgvo_forms:deletion_pending', $state->columns_by_table['wp_dsgvo_forms'] );
	}

	/**
	 * @test
	 */
	public function test_new_submission_schema_has_nullable_processing_columns(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$submissions_sql = '';
		Functions\expect( 'dbDelta' )->andReturnUsing(
			function ( string $sql ) use ( &$submissions_sql ): array {
				if ( str_contains( $sql, 'dsgvo_submissions' ) && ! str_contains( $sql, 'submission_files' ) ) {
					$submissions_sql = $sql;
				}
				return array();
			}
		);

		Activator::activate();

		$this->assertMatchesRegularExpression( '/processed_by bigint\(20\) unsigned NULL DEFAULT NULL/', $submissions_sql );
		$this->assertMatchesRegularExpression( '/processed_at datetime NULL DEFAULT NULL/', $submissions_sql );
	}

	/**
	 * @test
	 * Migration is independent of the plugin version and keeps old rows unset.
	 */
	public function test_processing_schema_migration_adds_nullable_columns_without_plugin_version_bump(): void {
		$wpdb             = Mockery::mock( 'wpdb' );
		$wpdb->prefix     = 'wp_';
		$wpdb->last_error = '';
		$GLOBALS['wpdb']  = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, 1, 'wp_dsgvo_submissions' );

		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		$old_columns = array_map(
			static fn ( string $name ): array => array( 'Field' => $name ),
			array( 'id', 'form_id', 'is_restricted' )
		);
		$new_columns = array_merge(
			$old_columns,
			array( array( 'Field' => 'processed_by' ), array( 'Field' => 'processed_at' ) )
		);
		$wpdb->shouldReceive( 'get_results' )->twice()->andReturn( $old_columns, $new_columns );
		$wpdb->shouldReceive( 'query' )
			->once()
			->with( Mockery::on( static function ( string $sql ): bool {
				return str_contains( $sql, 'processed_by bigint(20) unsigned NULL DEFAULT NULL AFTER is_restricted' )
					&& str_contains( $sql, 'processed_at datetime NULL DEFAULT NULL AFTER processed_by' );
			} ) )
			->andReturn( 0 );
		Functions\expect( 'update_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '1' )
			->andReturn( true );

		Activator::maybe_migrate_submission_processing_schema();
	}

	/**
	 * @test
	 * Partially migrated tables still add the timestamp after processed_by.
	 */
	public function test_processing_schema_migration_positions_missing_timestamp_after_existing_actor(): void {
		$wpdb             = Mockery::mock( 'wpdb' );
		$wpdb->prefix     = 'wp_';
		$wpdb->last_error = '';
		$GLOBALS['wpdb']  = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, 1, 'wp_dsgvo_submissions' );

		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		$columns_with_actor = array_map(
			static fn ( string $name ): array => array( 'Field' => $name ),
			array( 'id', 'is_restricted', 'processed_by' )
		);
		$complete_columns = array_merge( $columns_with_actor, array( array( 'Field' => 'processed_at' ) ) );
		$wpdb->shouldReceive( 'get_results' )->twice()->andReturn( $columns_with_actor, $complete_columns );
		$wpdb->shouldReceive( 'query' )
			->once()
			->with( 'ALTER TABLE `wp_dsgvo_submissions` ADD COLUMN processed_at datetime NULL DEFAULT NULL AFTER processed_by' )
			->andReturn( 0 );
		Functions\expect( 'update_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '1' )
			->andReturn( true );

		Activator::maybe_migrate_submission_processing_schema();
	}

	/**
	 * @test
	 * @dataProvider invalid_schema_inspection_results
	 *
	 * @param mixed $result Result of SHOW COLUMNS.
	 */
	public function test_initial_schema_inspection_failure_does_not_set_migration_guard( $result ): void {
		$wpdb            = Mockery::mock( 'wpdb' );
		$wpdb->prefix    = 'wp_';
		$GLOBALS['wpdb'] = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, 1, 'wp_dsgvo_submissions' );

		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		$wpdb->shouldReceive( 'get_results' )
			->once()
			->with( 'SHOW COLUMNS FROM `wp_dsgvo_submissions`', ARRAY_A )
			->andReturn( $result );
		Functions\expect( 'update_option' )->never();

		Activator::maybe_migrate_submission_processing_schema();
	}

	/**
	 * @test
	 * @dataProvider invalid_schema_inspection_results
	 *
	 * @param mixed $result Result of the verification SHOW COLUMNS.
	 */
	public function test_post_alter_schema_inspection_failure_does_not_set_migration_guard( $result ): void {
		$wpdb            = Mockery::mock( 'wpdb' );
		$wpdb->prefix    = 'wp_';
		$GLOBALS['wpdb'] = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, 1, 'wp_dsgvo_submissions' );

		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		$existing_columns = array_map(
			static fn ( string $name ): array => array( 'Field' => $name ),
			array( 'id', 'is_restricted' )
		);
		$wpdb->shouldReceive( 'get_results' )->twice()->andReturn( $existing_columns, $result );
		$wpdb->shouldReceive( 'query' )
			->once()
			->with( Mockery::on( static fn ( string $sql ): bool => str_starts_with( $sql, 'ALTER TABLE `wp_dsgvo_submissions`' ) ) )
			->andReturn( 0 );
		Functions\expect( 'update_option' )->never();

		Activator::maybe_migrate_submission_processing_schema();
	}

	/**
	 * @return array<string, array{mixed}>
	 */
	public static function invalid_schema_inspection_results(): array {
		return array(
			'null result'  => array( null ),
			'false result' => array( false ),
		);
	}

	/**
	 * @test
	 * A complete schema succeeds without ALTER and records the migration guard.
	 */
	public function test_complete_schema_without_changes_sets_migration_guard(): void {
		$wpdb            = Mockery::mock( 'wpdb' );
		$wpdb->prefix    = 'wp_';
		$GLOBALS['wpdb'] = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, 1, 'wp_dsgvo_submissions' );

		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		$complete_columns = array_map(
			static fn ( string $name ): array => array( 'Field' => $name ),
			array( 'id', 'is_restricted', 'processed_by', 'processed_at' )
		);
		$wpdb->shouldReceive( 'get_results' )->twice()->andReturn( $complete_columns, $complete_columns );
		Functions\expect( 'update_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '1' )
			->andReturn( true );

		Activator::maybe_migrate_submission_processing_schema();
	}

	/**
	 * @test
	 * A successful empty SHOW TABLES result is a quiet fresh-install no-op.
	 */
	public function test_missing_submission_table_skips_columns_and_guard_quietly(): void {
		$wpdb            = Mockery::mock( 'wpdb' );
		$wpdb->prefix    = 'wp_';
		$GLOBALS['wpdb'] = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, 0 );
		$wpdb->shouldNotReceive( 'get_results' );
		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		Functions\expect( 'update_option' )->never();

		ob_start();
		$log = $this->capture_error_log( static function (): void {
			Activator::maybe_migrate_submission_processing_schema();
		} );
		$output = ob_get_clean();

		$this->assertSame( '', $output );
		$this->assertSame( '', $log );
	}

	/**
	 * @test
	 * Query failure is distinguishable from a missing table, logs a safe diagnostic,
	 * restores WPDB error suppression, and does not mutate schema or guard options.
	 */
	public function test_table_lookup_query_failure_logs_safe_diagnostic_and_does_not_migrate(): void {
		$wpdb                = Mockery::mock( 'wpdb' );
		$wpdb->prefix        = 'wp_';
		$wpdb->last_error    = 'sensitive database detail';
		$GLOBALS['wpdb']     = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, false );
		$wpdb->shouldNotReceive( 'get_results' );
		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		Functions\expect( 'update_option' )->never();
		ob_start();
		$log = $this->capture_error_log( static function (): void {
			Activator::maybe_migrate_submission_processing_schema();
		} );
		$output = ob_get_clean();

		$this->assertSame( '', $output );
		$this->assertStringContainsString( '[wp-dsgvo-form] Could not check for the submissions table during schema migration.', $log );
		$this->assertStringNotContainsString( 'sensitive database detail', $log );
	}

	/**
	 * @test
	 * @dataProvider nonexact_submission_table_names
	 *
	 * @param string|null $found_table Table name returned by the matching query.
	 * A LIKE result with a similar but nonidentical name must not be migrated.
	 */
	public function test_nonexact_submission_table_name_is_not_accepted( ?string $found_table ): void {
		$wpdb            = Mockery::mock( 'wpdb' );
		$wpdb->prefix    = 'wp_';
		$GLOBALS['wpdb'] = $wpdb;
		$this->expect_submission_table_lookup( $wpdb, 1, $found_table );
		$wpdb->shouldNotReceive( 'get_results' );
		Functions\expect( 'get_option' )
			->once()
			->with( 'wpdsgvo_processing_schema_version', '0' )
			->andReturn( '0' );
		Functions\expect( 'update_option' )->never();
		$log = $this->capture_error_log( static function (): void {
			Activator::maybe_migrate_submission_processing_schema();
		} );

		$this->assertSame( '', $log );
	}

	/**
	 * @return array<string, array{string|null}>
	 */
	public static function nonexact_submission_table_names(): array {
		return array(
			'similar table name' => array( 'wp_dsgvo_submissions_archive' ),
			'null table name'    => array( null ),
		);
	}

	/**
	 * Creates a test-only wpdb schema catalog with one injected first inspection failure.
	 *
	 * @param array<string, string[]> $columns_by_table Existing fixture column names.
	 * @param bool                    $fail_first_show  Return null for the first SHOW COLUMNS.
	 * @return array{object, object}
	 */
	private function make_schema_migration_wpdb(
		array $columns_by_table,
		bool $fail_first_show,
		bool $table_exists = true,
		bool $fail_alter = false,
		?int $fail_show_read = null,
		bool $ignore_alter_effect = false
	): array {
		$state                        = (object) array(
			'columns_by_table'   => $columns_by_table,
			'lookup_table'       => null,
			'suppress_errors'    => false,
			'fail_first_show'    => $fail_first_show,
			'table_exists'       => $table_exists,
			'fail_alter'         => $fail_alter,
			'fail_show_read'     => $fail_show_read,
			'ignore_alter_effect' => $ignore_alter_effect,
			'show_columns_reads' => 0,
			'alter_attempts'     => array(),
		);
		$wpdb                         = Mockery::mock( 'wpdb' );
		$wpdb->prefix                 = 'wp_';
		$wpdb->last_error             = '';
		$wpdb->shouldReceive( 'esc_like' )->byDefault()->andReturnUsing(
			static fn ( string $table ): string => addcslashes( $table, '_%\\' )
		);
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $sql, ...$args ) use ( $state ): string {
				if ( str_starts_with( $sql, 'SHOW TABLES LIKE' ) ) {
					$state->lookup_table = stripcslashes( (string) $args[0] );
					return 'SHOW TABLES LIKE';
				}
				return vsprintf( str_replace( array( '%d', '%s' ), '%s', $sql ), $args );
			}
		);
		$wpdb->shouldReceive( 'suppress_errors' )->byDefault()->andReturnUsing(
			static function ( ?bool $suppress = null ) use ( $state ): bool {
				$previous = $state->suppress_errors;
				if ( null !== $suppress ) {
					$state->suppress_errors = $suppress;
				}
				return $previous;
			}
		);
		$wpdb->shouldReceive( 'query' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( str_starts_with( $sql, 'SHOW TABLES LIKE' ) ) {
					return $state->table_exists ? 1 : 0;
				}
				if ( str_starts_with( $sql, 'ALTER TABLE' ) && preg_match( '/ALTER TABLE `([^`]+)` ADD COLUMN `([^`]+)`/', $sql, $matches ) ) {
					$state->alter_attempts[] = $matches[1] . ':' . $matches[2];
					if ( $state->fail_alter ) {
						return false;
					}
					if ( ! $state->ignore_alter_effect ) {
						$state->columns_by_table[ $matches[1] ][] = $matches[2];
					}
				}
				return 0;
			}
		);
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			static fn (): ?string => $state->lookup_table
		);
		$wpdb->shouldReceive( 'get_results' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ): ?array {
				if ( ! preg_match( '/SHOW COLUMNS FROM `([^`]+)`/', $sql, $matches ) ) {
					return array();
				}
				++$state->show_columns_reads;
				if ( $state->fail_first_show ) {
					$state->fail_first_show = false;
					return null;
				}
				if ( $state->show_columns_reads === $state->fail_show_read ) {
					return null;
				}
				$table = $matches[1];
				return array_map(
					static fn ( string $column ): array => array( 'Field' => $column ),
					$state->columns_by_table[ $table ] ?? array()
				);
			}
		);
		return array( $wpdb, $state );
	}

	/**
	 * @test
	 */
	public function test_forms_table_has_consent_versioning(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$forms_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$forms_sql ): array {
					if ( str_contains( $sql, 'dsgvo_forms' ) && ! str_contains( $sql, 'form_recipients' ) ) {
						$forms_sql = $sql;
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertStringContainsString( 'legal_basis', $forms_sql );
		$this->assertStringContainsString( 'consent_text', $forms_sql );
		$this->assertStringContainsString( 'consent_version', $forms_sql );
	}

	/**
	 * @test
	 * Regression: purpose column must be in dsgvo_forms CREATE TABLE.
	 */
	public function test_forms_table_has_purpose_column(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$forms_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$forms_sql ): array {
					if ( str_contains( $sql, 'dsgvo_forms' ) && ! str_contains( $sql, 'form_recipients' ) ) {
						$forms_sql = $sql;
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertStringContainsString( 'purpose text', $forms_sql );
	}

	/**
	 * @test
	 * Regression: maybe_upgrade() triggers dbDelta with purpose column present.
	 */
	public function test_maybe_upgrade_runs_create_tables_with_purpose_column(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option', 'update_option' ) );
		$this->expect_processing_schema_migrated();

		Functions\expect( 'get_option' )
			->with( 'wpdsgvo_db_version', '0' )
			->andReturn( '0' );

		$forms_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$forms_sql ): array {
					if ( str_contains( $sql, 'dsgvo_forms' ) && ! str_contains( $sql, 'form_recipients' ) ) {
						$forms_sql = $sql;
					}
					return array();
				}
			);

		// migrate_consent_locale_default needs $wpdb->query.
		$GLOBALS['wpdb']->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( 0 );

		Functions\expect( 'update_option' )
			->atLeast()->once()
			->with( 'wpdsgvo_db_version', WPDSGVO_VERSION )
			->andReturn( true );

		Activator::maybe_upgrade();

		$this->assertStringContainsString( 'purpose text', $forms_sql );
	}

	/**
	 * @test
	 * maybe_upgrade() skips when DB version matches plugin version.
	 */
	public function test_maybe_upgrade_skips_when_version_matches(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option' ) );
		$this->expect_processing_schema_migrated();

		Functions\expect( 'get_option' )
			->with( 'wpdsgvo_db_version', '0' )
			->andReturn( WPDSGVO_VERSION );

		Functions\expect( 'dbDelta' )->never();

		Activator::maybe_upgrade();
	}

	/**
	 * @test
	 * Task #278: maybe_upgrade() deletes deprecated CAPTCHA options.
	 */
	public function test_maybe_upgrade_deletes_deprecated_captcha_options(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option', 'update_option', 'delete_option' ) );
		$this->expect_processing_schema_migrated();

		Functions\expect( 'get_option' )
			->with( 'wpdsgvo_db_version', '0' )
			->andReturn( '0' );

		Functions\when( 'dbDelta' )->justReturn( array() );

		// migrate_consent_locale_default needs $wpdb->query.
		$GLOBALS['wpdb']->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( 0 );

		Functions\when( 'update_option' )->justReturn( true );

		$deleted_options = array();

		Functions\expect( 'delete_option' )
			->times( 4 )
			->andReturnUsing(
				function ( string $option ) use ( &$deleted_options ): bool {
					$deleted_options[] = $option;
					return true;
				}
			);

		Activator::maybe_upgrade();

		$this->assertContains( 'wpdsgvo_captcha_provider', $deleted_options );
		$this->assertContains( 'wpdsgvo_captcha_base_url', $deleted_options );
		$this->assertContains( 'wpdsgvo_captcha_sitekey', $deleted_options );
		$this->assertContains( 'wpdsgvo_captcha_sri_hash', $deleted_options );
	}

	/**
	 * @test
	 * Activator creates 7 tables (including consent_versions).
	 */
	public function test_activate_creates_seven_database_tables(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$tables_created = array();

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$tables_created ): array {
					if ( preg_match( '/CREATE TABLE (\S+)/', $sql, $matches ) ) {
						$tables_created[] = $matches[1];
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertCount( 7, $tables_created );
		$this->assertContains( 'wp_dsgvo_consent_versions', $tables_created );
	}

	// ──────────────────────────────────────────────────
	// Fields table — width column (FEP-01, Task #347)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * Fields table must include the width column with DEFAULT 'full'.
	 */
	public function test_fields_table_has_width_column(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$fields_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$fields_sql ): array {
					if ( str_contains( $sql, 'dsgvo_fields' ) ) {
						$fields_sql = $sql;
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertStringContainsString( 'width', $fields_sql );
		$this->assertStringContainsString( "DEFAULT 'full'", $fields_sql );
	}

	/**
	 * @test
	 * Fields table schema via maybe_upgrade also includes width column.
	 */
	public function test_maybe_upgrade_fields_table_has_width_column(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option', 'update_option' ) );
		$this->expect_processing_schema_migrated();

		Functions\expect( 'get_option' )
			->with( 'wpdsgvo_db_version', '0' )
			->andReturn( '0' );

		$fields_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$fields_sql ): array {
					if ( str_contains( $sql, 'dsgvo_fields' ) ) {
						$fields_sql = $sql;
					}
					return array();
				}
			);

		$GLOBALS['wpdb']->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( 0 );

		Functions\expect( 'update_option' )
			->atLeast()->once()
			->with( 'wpdsgvo_db_version', WPDSGVO_VERSION )
			->andReturn( true );

		Activator::maybe_upgrade();

		$this->assertStringContainsString( 'width', $fields_sql );
		$this->assertStringContainsString( "DEFAULT 'full'", $fields_sql );
	}

	// ──────────────────────────────────────────────────
	// Forms table — locale_override column (FEP-03, Task #347)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * Forms table must include the locale_override column.
	 */
	public function test_forms_table_has_locale_override_column(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$forms_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$forms_sql ): array {
					if ( str_contains( $sql, 'dsgvo_forms' ) && ! str_contains( $sql, 'form_recipients' ) ) {
						$forms_sql = $sql;
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertStringContainsString( 'locale_override', $forms_sql );
		$this->assertStringContainsString( 'DEFAULT NULL', $forms_sql );
	}

	// ──────────────────────────────────────────────────
	// migrate_capabilities() — Version guard (DPO-SOLL-F06)
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * migrate_capabilities() skips when cap_migration_version >= 1.
	 */
	public function test_maybe_upgrade_skips_capability_migration_when_already_done(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option', 'update_option', 'delete_option' ) );
		$this->expect_processing_schema_migrated();

		$option_calls = array();

		Functions\expect( 'get_option' )
			->andReturnUsing(
				function ( string $key, $default = false ) use ( &$option_calls ) {
					$option_calls[] = $key;
					if ( $key === 'wpdsgvo_db_version' ) {
						return '0'; // Trigger upgrade.
					}
					if ( $key === 'wpdsgvo_cap_migration_version' ) {
						return '1'; // Already migrated.
					}
					return $default;
				}
			);

		Functions\when( 'dbDelta' )->justReturn( array() );
		Functions\when( 'delete_option' )->justReturn( true );
		Functions\when( 'update_option' )->justReturn( true );

		// migrate_consent_locale_default needs $wpdb->query.
		$GLOBALS['wpdb']->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( 0 );

		// get_users should NOT be called — migration skipped.
		Functions\expect( 'get_users' )->never();

		Activator::maybe_upgrade();
	}

	/**
	 * @test
	 * migrate_capabilities() runs when cap_migration_version = '0'.
	 */
	public function test_maybe_upgrade_runs_capability_migration_when_version_zero(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option', 'update_option', 'get_role', 'get_users', 'delete_option' ) );
		$this->expect_processing_schema_migrated();

		Functions\expect( 'get_option' )
			->andReturnUsing(
				function ( string $key, $default = false ) {
					if ( $key === 'wpdsgvo_db_version' ) {
						return '0'; // Trigger upgrade.
					}
					if ( $key === 'wpdsgvo_cap_migration_version' ) {
						return '0'; // Not yet migrated.
					}
					return $default;
				}
			);

		Functions\when( 'dbDelta' )->justReturn( array() );
		Functions\when( 'delete_option' )->justReturn( true );

		$updated_options = array();
		Functions\expect( 'update_option' )
			->andReturnUsing(
				function ( string $key, $value ) use ( &$updated_options ): bool {
					$updated_options[ $key ] = $value;
					return true;
				}
			);

		// Phase 1: admin role gets dsgvo_form_recipient.
		$admin_role = Mockery::mock( 'WP_Role' );
		$admin_caps = array();
		$admin_role->shouldReceive( 'add_cap' )
			->andReturnUsing(
				function ( string $cap ) use ( &$admin_caps ): void {
					$admin_caps[] = $cap;
				}
			);

		Functions\expect( 'get_role' )
			->with( 'administrator' )
			->andReturn( $admin_role );

		// Phase 2: No users to migrate (empty).
		Functions\expect( 'get_users' )->andReturn( array() );

		$GLOBALS['wpdb']->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( 0 );

		Activator::maybe_upgrade();

		// Phase 1: admin role gets dsgvo_form_recipient cap.
		$this->assertContains( 'dsgvo_form_recipient', $admin_caps );

		// Version stamped.
		$this->assertSame( '1', $updated_options['wpdsgvo_cap_migration_version'] );
	}

	/**
	 * @test
	 * migrate_capabilities() maps reader role to correct capabilities.
	 */
	public function test_maybe_upgrade_migrates_reader_role_capabilities(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option', 'update_option', 'get_role', 'get_users', 'get_userdata', 'delete_option' ) );
		$this->expect_processing_schema_migrated();

		Functions\expect( 'get_option' )
			->andReturnUsing(
				function ( string $key, $default = false ) {
					if ( $key === 'wpdsgvo_db_version' ) {
						return '0';
					}
					if ( $key === 'wpdsgvo_cap_migration_version' ) {
						return '0';
					}
					return $default;
				}
			);

		Functions\when( 'dbDelta' )->justReturn( array() );
		Functions\when( 'delete_option' )->justReturn( true );
		Functions\when( 'update_option' )->justReturn( true );

		$admin_role = Mockery::mock( 'WP_Role' );
		$admin_role->shouldReceive( 'add_cap' );

		Functions\expect( 'get_role' )
			->with( 'administrator' )
			->andReturn( $admin_role );

		// Track capability grants.
		$grants = array();

		$reader_user = Mockery::mock( 'WP_User' );
		$reader_user->ID         = 10;
		$reader_user->user_login = 'reader1';
		$reader_user->shouldReceive( 'add_cap' )
			->andReturnUsing(
				function ( string $cap ) use ( &$grants ): void {
					$grants[] = array( 'user_id' => 10, 'cap' => $cap );
				}
			);

		Functions\expect( 'get_users' )
			->andReturnUsing(
				function ( array $args ) use ( $reader_user ): array {
					if ( $args['role'] === 'wp_dsgvo_form_reader' && $args['offset'] === 0 ) {
						return array( 10 ); // Return user ID.
					}
					return array();
				}
			);

		Functions\expect( 'get_userdata' )
			->andReturnUsing(
				function ( int $uid ) use ( $reader_user ) {
					return $uid === 10 ? $reader_user : false;
				}
			);

		// AuditLogger needs current_time + $wpdb->insert for audit log entries.
		Functions\when( 'current_time' )->justReturn( '2026-04-21 12:00:00' );

		$GLOBALS['wpdb']->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( 0 );
		$GLOBALS['wpdb']->shouldReceive( 'insert' )->andReturn( 1 );

		Activator::maybe_upgrade();

		// Reader should get view_submissions + recipient.
		$reader_caps = array_column(
			array_filter( $grants, fn( $g ) => $g['user_id'] === 10 ),
			'cap'
		);

		$this->assertContains( 'dsgvo_form_view_submissions', $reader_caps );
		$this->assertContains( 'dsgvo_form_recipient', $reader_caps );
		// SEC-ARCH-03: delete_submissions must NOT be migrated.
		$this->assertNotContains( 'dsgvo_form_delete_submissions', $reader_caps );
	}

	/**
	 * @test
	 * migrate_capabilities() maps supervisor role to correct capabilities.
	 */
	public function test_maybe_upgrade_migrates_supervisor_role_capabilities(): void {
		$this->stub_activation_deps( array( 'dbDelta', 'get_option', 'update_option', 'get_role', 'get_users', 'get_userdata', 'delete_option' ) );
		$this->expect_processing_schema_migrated();

		Functions\expect( 'get_option' )
			->andReturnUsing(
				function ( string $key, $default = false ) {
					if ( $key === 'wpdsgvo_db_version' ) {
						return '0';
					}
					if ( $key === 'wpdsgvo_cap_migration_version' ) {
						return '0';
					}
					return $default;
				}
			);

		Functions\when( 'dbDelta' )->justReturn( array() );
		Functions\when( 'delete_option' )->justReturn( true );
		Functions\when( 'update_option' )->justReturn( true );

		$admin_role = Mockery::mock( 'WP_Role' );
		$admin_role->shouldReceive( 'add_cap' );

		Functions\expect( 'get_role' )
			->with( 'administrator' )
			->andReturn( $admin_role );

		$grants = array();

		$supervisor_user = Mockery::mock( 'WP_User' );
		$supervisor_user->ID         = 20;
		$supervisor_user->user_login = 'supervisor1';
		$supervisor_user->shouldReceive( 'add_cap' )
			->andReturnUsing(
				function ( string $cap ) use ( &$grants ): void {
					$grants[] = array( 'user_id' => 20, 'cap' => $cap );
				}
			);

		Functions\expect( 'get_users' )
			->andReturnUsing(
				function ( array $args ) use ( $supervisor_user ): array {
					if ( $args['role'] === 'wp_dsgvo_form_supervisor' && $args['offset'] === 0 ) {
						return array( 20 );
					}
					return array();
				}
			);

		Functions\expect( 'get_userdata' )
			->andReturnUsing(
				function ( int $uid ) use ( $supervisor_user ) {
					return $uid === 20 ? $supervisor_user : false;
				}
			);

		// AuditLogger needs current_time + $wpdb->insert for audit log entries.
		Functions\when( 'current_time' )->justReturn( '2026-04-21 12:00:00' );

		$GLOBALS['wpdb']->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$GLOBALS['wpdb']->shouldReceive( 'query' )->andReturn( 0 );
		$GLOBALS['wpdb']->shouldReceive( 'insert' )->andReturn( 1 );

		Activator::maybe_upgrade();

		$sup_caps = array_column(
			array_filter( $grants, fn( $g ) => $g['user_id'] === 20 ),
			'cap'
		);

		$this->assertContains( 'dsgvo_form_view_submissions', $sup_caps );
		$this->assertContains( 'dsgvo_form_view_all_submissions', $sup_caps );
		$this->assertContains( 'dsgvo_form_export', $sup_caps );
		$this->assertContains( 'dsgvo_form_recipient', $sup_caps );
		// SEC-ARCH-03: delete_submissions must NOT be migrated.
		$this->assertNotContains( 'dsgvo_form_delete_submissions', $sup_caps );
	}

	/**
	 * @test
	 * Recipients table has access_level and role_justification columns.
	 */
	public function test_recipients_table_has_access_level_and_justification_columns(): void {
		$this->stub_activation_deps( array( 'dbDelta' ) );

		$recipients_sql = '';

		Functions\expect( 'dbDelta' )
			->andReturnUsing(
				function ( string $sql ) use ( &$recipients_sql ): array {
					if ( str_contains( $sql, 'form_recipients' ) ) {
						$recipients_sql = $sql;
					}
					return array();
				}
			);

		Activator::activate();

		$this->assertStringContainsString( 'access_level', $recipients_sql );
		$this->assertStringContainsString( "'reader'", $recipients_sql );
		$this->assertStringContainsString( 'role_justification', $recipients_sql );
	}

}
