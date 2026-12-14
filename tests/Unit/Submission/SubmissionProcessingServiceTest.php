<?php
/**
 * Unit tests for the irreversible submission processing marker.
 *
 * @package WpDsgvoForm\Tests\Unit\Submission
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Submission;

use Brain\Monkey\Functions;
use Mockery;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Submission\SubmissionProcessingException;
use WpDsgvoForm\Submission\SubmissionProcessingService;
use WpDsgvoForm\Tests\TestCase;

/**
 * Security and transaction tests for SubmissionProcessingService.
 */
class SubmissionProcessingServiceTest extends TestCase {

	private object $wpdb;
	private AccessControl $access_control;
	private AuditLogger $audit_logger;

	protected function setUp(): void {
		parent::setUp();

		$this->wpdb                = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix        = 'wp_';
		$this->wpdb->last_error    = '';
		$this->wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $query ): string {
				return $query;
			}
		);
		$this->wpdb->shouldReceive( 'get_var' )->byDefault()->andReturn( 'InnoDB' );
		$GLOBALS['wpdb'] = $this->wpdb;

		$this->access_control = Mockery::mock( AccessControl::class );
		$this->access_control->shouldReceive( 'can_view_submission' )->byDefault()->andReturn( true );
		$this->audit_logger = Mockery::mock( AuditLogger::class );

		Functions\when( 'user_can' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-12-11 10:15:30' );
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	/**
	 * @return array<string, mixed>
	 */
	private function make_row( array $overrides = array() ): array {
		return array_merge(
			array(
				'id'           => '42',
				'form_id'      => '7',
				'is_restricted' => '0',
				'deletion_pending' => '0',
				'form_deletion_pending' => '0',
				'crypto_version' => '0',
				'crypto_mac' => null,
				'processed_by' => null,
				'processed_at' => null,
			),
			$overrides
		);
	}

	private function service(): SubmissionProcessingService {
		return new SubmissionProcessingService( $this->audit_logger, $this->access_control );
	}

	/**
	 * Uses the real object authorization path and resolves test roles via user_can.
	 *
	 * @param string[] $capabilities Actor capabilities.
	 * @param bool     $assigned     Whether a reader is assigned to the target form.
	 * @param bool     $form_pending Whether the parent form is pending deletion.
	 */
	private function use_real_access_control( array $capabilities, bool $assigned = true, bool $form_pending = false ): void {
		$this->access_control = new AccessControl();
		Functions\when( 'user_can' )->alias(
			static fn ( int $user_id, string $capability ): bool => 9 === $user_id && in_array( $capability, $capabilities, true )
		);
		$this->wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $assigned ) {
				return match ( true ) {
					str_contains( $sql, 'information_schema.TABLES' ) => 'InnoDB',
					str_contains( $sql, 'dsgvo_form_recipients' ) => $assigned ? '1' : '0',
					default => null,
				};
			}
		);
		$this->wpdb->shouldReceive( 'get_row' )
			->with( Mockery::on( static fn ( string $sql ): bool => str_contains( $sql, 'submission_deletion_pending' ) ), ARRAY_A )
			->byDefault()
			->andReturn(
				array(
					'form_id'                     => '7',
					'is_restricted'               => '0',
					'submission_deletion_pending' => '0',
					'form_deletion_pending'       => $form_pending ? '1' : '0',
				)
			);
	}

	private function expect_first_marker_write_and_audit(): void {
		$this->wpdb->shouldReceive( 'get_row' )
			->once()
			->with( Mockery::on( static fn ( string $sql ): bool => str_contains( $sql, 'FOR UPDATE' ) ), ARRAY_A )
			->andReturnUsing(
			function ( string $sql ): array {
				$this->assertStringContainsString( 'FOR UPDATE', $sql );
				return $this->make_row();
			}
		);
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )
			->once()
			->with( Mockery::on( static fn ( string $sql ): bool => str_contains( $sql, 'processed_by IS NULL AND processed_at IS NULL' ) ) )
			->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'COMMIT' )->andReturn( 1 );
		$this->audit_logger->shouldReceive( 'log_without_ip' )->once()->with( 9, 'processed', 42, 7, '2026-12-11 10:15:30' )->andReturn( true );
	}

	/**
	 * Sets up the locked-row and table-engine reads for an allowed attempt.
	 *
	 * @param array<string, mixed> $row Locked submission row.
	 */
	private function expect_engine_checks_and_row( array $row ): void {
		$this->wpdb->shouldReceive( 'get_row' )
			->once()
			->with( Mockery::on( static fn ( string $sql ): bool => str_contains( $sql, 'FOR UPDATE' ) ), ARRAY_A )
			->andReturnUsing(
				function ( string $sql ) use ( $row ): array {
					$this->assertStringContainsString( 'FOR UPDATE', $sql );
					return $row;
				}
			);
	}

	/**
	 * @test
	 */
	public function test_first_mark_stores_utc_actor_and_audit_in_one_transaction(): void {
		$this->expect_engine_checks_and_row( $this->make_row() );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )
			->once()
			->with(
				Mockery::on(
					function ( string $sql ): bool {
						$this->assertStringContainsString( 'processed_by = %d', $sql );
						$this->assertStringContainsString( 'processed_at = %s', $sql );
						$this->assertStringContainsString( 'processed_by IS NULL AND processed_at IS NULL', $sql );
						$this->assertStringNotContainsString( 'is_read', $sql );
						return str_starts_with( $sql, 'UPDATE `wp_dsgvo_submissions`' );
					}
				)
			)
			->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'COMMIT' )->andReturn( 1 );
		$this->audit_logger->shouldReceive( 'log_without_ip' )
			->once()
			->with( 9, 'processed', 42, 7, '2026-12-11 10:15:30' )
			->andReturn( true );

		$this->assertSame( SubmissionProcessingService::RESULT_PROCESSED, $this->service()->mark_processed( 42, 9 ) );
	}

	/**
	 * @test
	 */
	public function test_replay_commits_without_new_timestamp_update_or_audit(): void {
		$this->expect_engine_checks_and_row(
			$this->make_row(
				array(
					'processed_by' => '9',
					'processed_at' => '2026-12-10 08:00:00',
				)
			)
		);
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'COMMIT' )->andReturn( 1 );

		$this->assertSame( SubmissionProcessingService::RESULT_ALREADY_PROCESSED, $this->service()->mark_processed( 42, 10 ) );
	}

	/**
	 * @test
	 * @dataProvider inconsistent_marker_rows
	 *
	 * @param array<string, mixed> $row Inconsistent stored marker.
	 */
	public function test_partial_or_invalid_marker_fails_closed( array $row ): void {
		$this->expect_engine_checks_and_row( $this->make_row( $row ) );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'ROLLBACK' )->andReturn( 1 );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @return array<string, array{array<string, mixed>}>
	 */
	public static function inconsistent_marker_rows(): array {
		return array(
			'actor without timestamp' => array( array( 'processed_by' => '9' ) ),
			'timestamp without actor' => array( array( 'processed_at' => '2026-12-10 08:00:00' ) ),
			'nonpositive actor'       => array( array( 'processed_by' => '0', 'processed_at' => '2026-12-10 08:00:00' ) ),
			'empty timestamp'         => array( array( 'processed_by' => '9', 'processed_at' => '' ) ),
		);
	}

	/**
	 * @test
	 * @dataProvider nontransactional_table_engines
	 *
	 * @param array<int, string|null> $engines
	 */
	public function test_non_innodb_table_fails_closed_before_transaction( array $engines ): void {
		$this->wpdb->shouldReceive( 'get_var' )->times( count( $engines ) )->andReturn( ...$engines );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @return array<string, array{array<int, string|null>}>
	 */
	public static function nontransactional_table_engines(): array {
		return array(
			'submission table engine unknown' => array( array( null ) ),
			'submission table is MyISAM'     => array( array( 'MyISAM' ) ),
			'audit table is MyISAM'          => array( array( 'InnoDB', 'MyISAM' ) ),
		);
	}

	/**
	 * @test
	 */
	public function test_transaction_start_failure_does_not_attempt_rollback(): void {
		$this->wpdb->shouldReceive( 'get_var' )->twice()->andReturn( 'InnoDB' );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( false );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 */
	public function test_missing_or_unlockable_row_rolls_back(): void {
		$this->wpdb->shouldReceive( 'get_var' )->twice()->andReturn( 'InnoDB' );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( null );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'ROLLBACK' )->andReturn( 1 );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 */
	public function test_restriction_race_is_denied_and_rolled_back_without_audit(): void {
		$this->use_real_access_control( array( 'dsgvo_form_view_submissions' ) );
		$this->expect_engine_checks_and_row( $this->make_row( array( 'is_restricted' => '1' ) ) );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'ROLLBACK' )->andReturn( 1 );
		$this->audit_logger->shouldNotReceive( 'log_without_ip' );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 * Parent-form pending state denies processing before transaction, audit, or marker mutation.
	 */
	public function test_parent_pending_form_denies_processing_before_transaction(): void {
		$this->use_real_access_control( array( 'dsgvo_form_view_submissions' ), true, true );
		$this->wpdb->shouldNotReceive( 'query' );
		$this->audit_logger->shouldNotReceive( 'log_without_ip' );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 */
	public function test_access_denial_prevents_any_database_or_audit_operation(): void {
		$this->access_control->shouldReceive( 'can_view_submission' )->once()->with( 9, 42 )->andReturn( false );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 * Object-level access alone must not bypass the processing capability check.
	 */
	public function test_missing_processing_capability_denies_even_with_object_access(): void {
		Functions\when( 'user_can' )->justReturn( false );
		// The default positive object access models an admin/supervisor shortcut.

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 */
	public function test_reader_assigned_to_submission_form_can_process(): void {
		$this->use_real_access_control( array( 'dsgvo_form_view_submissions' ) );
		$this->expect_first_marker_write_and_audit();

		$this->assertSame( SubmissionProcessingService::RESULT_PROCESSED, $this->service()->mark_processed( 42, 9 ) );
	}

	/**
	 * @test
	 */
	public function test_reader_not_assigned_to_submission_form_is_denied_before_mutation(): void {
		$this->use_real_access_control( array( 'dsgvo_form_view_submissions' ), false );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 * @dataProvider privileged_actor_capabilities
	 *
	 * @param string[] $capabilities
	 */
	public function test_admin_and_supervisor_can_process_with_required_view_capability( array $capabilities ): void {
		$this->use_real_access_control( $capabilities );
		$this->expect_first_marker_write_and_audit();

		$this->assertSame( SubmissionProcessingService::RESULT_PROCESSED, $this->service()->mark_processed( 42, 9 ) );
	}

	/**
	 * @return array<string, array{array<string>}>
	 */
	public static function privileged_actor_capabilities(): array {
		return array(
			'admin'      => array( array( 'dsgvo_form_manage', 'dsgvo_form_view_submissions' ) ),
			'supervisor' => array( array( 'dsgvo_form_view_all_submissions', 'dsgvo_form_view_submissions' ) ),
		);
	}

	/**
	 * @test
	 */
	public function test_legacy_submission_mapping_leaves_processing_marker_unset(): void {
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( array( 'id' => 42, 'form_id' => 7 ) );

		$submission = Submission::find( 42 );

		$this->assertNull( $submission->processed_by );
		$this->assertNull( $submission->processed_at );
	}

	/**
	 * @test
	 * @dataProvider failed_marker_update_results
	 *
	 * @param int|false $update_result
	 */
	public function test_update_failure_rolls_back_and_does_not_audit( $update_result ): void {
		$this->expect_engine_checks_and_row( $this->make_row() );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )
			->once()
			->with( Mockery::on( static fn ( string $sql ): bool => str_starts_with( $sql, 'UPDATE `wp_dsgvo_submissions`' ) ) )
			->andReturn( $update_result );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'ROLLBACK' )->andReturn( 1 );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @return array<string, array{int|false}>
	 */
	public static function failed_marker_update_results(): array {
		return array(
			'database query error' => array( false ),
			'no row updated'       => array( 0 ),
		);
	}

	/**
	 * @test
	 */
	public function test_audit_failure_rolls_back_marker_transaction(): void {
		$this->expect_engine_checks_and_row( $this->make_row() );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )
			->once()
			->with( Mockery::on( static fn ( string $sql ): bool => str_starts_with( $sql, 'UPDATE `wp_dsgvo_submissions`' ) ) )
			->andReturn( 1 );
		$this->audit_logger->shouldReceive( 'log_without_ip' )->once()->andReturn( false );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'ROLLBACK' )->andReturn( 1 );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}

	/**
	 * @test
	 */
	public function test_commit_failure_throws_and_attempts_rollback(): void {
		$this->expect_engine_checks_and_row( $this->make_row() );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'START TRANSACTION' )->andReturn( 1 );
		$this->wpdb->shouldReceive( 'query' )
			->once()
			->with( Mockery::on( static fn ( string $sql ): bool => str_starts_with( $sql, 'UPDATE `wp_dsgvo_submissions`' ) ) )
			->andReturn( 1 );
		$this->audit_logger->shouldReceive( 'log_without_ip' )->once()->andReturn( true );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'COMMIT' )->andReturn( false );
		$this->wpdb->shouldReceive( 'query' )->once()->with( 'ROLLBACK' )->andReturn( 1 );

		$this->expectException( SubmissionProcessingException::class );
		$this->service()->mark_processed( 42, 9 );
	}
}
