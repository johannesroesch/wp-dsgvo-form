<?php
/**
 * Regression tests for retry-safe, explicit deletion coordination.
 *
 * @package WpDsgvoForm\Tests\Unit\Submission
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Submission;

use Brain\Monkey\Functions;
use Mockery;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Submission\DeletionCoordinator;
use WpDsgvoForm\Tests\TestCase;
use WpDsgvoForm\Upload\FileHandler;

class DeletionCoordinatorTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		Functions\when( 'get_current_user_id' )->justReturn( 9 );
		Functions\when( 'current_time' )->justReturn( '2026-12-14 12:00:00' );
	}

	public function test_submission_cascade_is_explicit_and_removes_physical_file_before_metadata_and_submission(): void {
		$events = array();
		$state  = $this->make_submission_fixture( $events );
		[ $coordinator, $wpdb, $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$file_handler->shouldReceive( 'delete_file' )->once()->with( 'form-4/submission-12/file.enc' )
			->andReturnUsing( static function () use ( &$events ): bool { $events[] = 'physical-file'; return true; } );
		$audit_logger->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', 12, 4 )->andReturnUsing(
			static function () use ( &$events ): bool { $events[] = 'audit-intent'; return true; }
		);

		$this->assertTrue( $coordinator->delete_submission( 12 ) );

		$this->assertLessThan( array_search( 'pending-marker', $events, true ), array_search( 'audit-intent', $events, true ) );
		$this->assertLessThan( array_search( 'metadata-delete', $events, true ), array_search( 'physical-file', $events, true ) );
		$this->assertLessThan( array_search( 'submission-delete', $events, true ), array_search( 'metadata-delete', $events, true ) );
		$this->assertContains( 'wp_dsgvo_submission_files', $state->deleted_tables );
		$this->assertContains( 'wp_dsgvo_submissions', $state->deleted_tables );
		$this->assertSame( array( 'wp_dsgvo_submission_files', 'wp_dsgvo_submissions' ), $state->deleted_tables );
		$this->assertSame( 'INNODB', $state->engine_checked );
	}

	public function test_restricted_submission_is_held_without_audit_or_mutation(): void {
		$events             = array();
		$state              = $this->make_submission_fixture( $events );
		$state->restricted  = true;
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit_logger->shouldNotReceive( 'log' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertFalse( $state->pending );
		$this->assertNotContains( 'pending-marker', $events );
	}

	public function test_missing_submission_fails_closed_without_audit_or_mutation(): void {
		$events                      = array();
		$state                       = $this->make_submission_fixture( $events );
		$state->missing_submission   = true;
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit_logger->shouldNotReceive( 'log' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_object_level_access_denial_has_no_audit_or_mutation(): void {
		$events = array();
		$state  = $this->make_submission_fixture( $events );
		[ $coordinator, , $file_handler, $audit_logger, $access ] = $this->make_coordinator( $events, $state );
		$access->shouldReceive( 'can_view_submission' )->once()->with( 9, 12 )->andReturn( false );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit_logger->shouldNotReceive( 'log' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertFalse( $state->pending );
	}

	public function test_failed_required_audit_leaves_all_deletion_state_untouched(): void {
		$events = array();
		$state  = $this->make_submission_fixture( $events );
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$audit_logger->shouldReceive( 'log' )->once()->andReturn( false );
		$file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertNotContains( 'pending-marker', $events );
	}

	public function test_non_transactional_table_status_fails_closed_before_pending_or_file_work(): void {
		$events               = array();
		$state                = $this->make_submission_fixture( $events );
		$state->status_engine = null;
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$audit_logger->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', 12, 4 )->andReturn( true );
		$file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_pending_marker_write_failure_stops_before_file_metadata_or_filesystem_work(): void {
		$events                  = array();
		$state                   = $this->make_submission_fixture( $events );
		$state->fail_pending_mark = true;
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$audit_logger->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertNotContains( 'pending-marker', $events );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_file_io_failure_retains_pending_marker_and_references_for_retry(): void {
		$events = array();
		$state  = $this->make_submission_fixture( $events );
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$audit_logger->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler->shouldReceive( 'delete_file' )->once()->andThrow( new \RuntimeException( 'temporary IO failure' ) );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'pending-marker', $events );
	}

	public function test_file_metadata_read_failure_keeps_pending_marker_and_references_for_retry(): void {
		$events                         = array();
		$state                          = $this->make_submission_fixture( $events );
		$state->file_metadata_read_fail = true;
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$audit_logger->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_pending_retry_uses_retry_permission_without_restoring_view_access(): void {
		$events          = array();
		$state           = $this->make_submission_fixture( $events );
		$state->pending  = true;
		[ $coordinator, , $file_handler, $audit_logger, $access ] = $this->make_coordinator( $events, $state );
		$access->shouldReceive( 'can_retry_pending_deletion' )->once()->with( 9, 12 )->andReturn( true );
		$access->shouldNotReceive( 'can_view_submission' );
		$audit_logger->shouldReceive( 'log' )->once()->with( 9, 'deletion_retry', 12, 4 )->andReturn( true );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );

		$this->assertTrue( $coordinator->delete_submission( 12 ) );
	}

	public function test_pending_child_retry_denial_retains_all_data_without_retry_audit(): void {
		$events         = array();
		$state          = $this->make_submission_fixture( $events );
		$state->pending = true;
		[ $coordinator, , $file_handler, $audit_logger, $access ] = $this->make_coordinator( $events, $state );
		$access->shouldReceive( 'can_retry_pending_deletion' )->once()->with( 9, 12 )->andReturn( false );
		$access->shouldNotReceive( 'can_view_submission' );
		$audit_logger->shouldNotReceive( 'log' );
		$file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_pending_form_deletion_allows_a_delete_only_child_retry(): void {
		$events                       = array();
		$state                        = $this->make_submission_fixture( $events );
		$state->form_deletion_pending = true;
		[ $coordinator, , $file_handler, $audit_logger, $access ] = $this->make_coordinator( $events, $state );
		$access->shouldReceive( 'can_delete_submission' )->twice()->with( 9 )->andReturn( true );
		$access->shouldNotReceive( 'can_retry_pending_deletion' );
		$access->shouldNotReceive( 'can_view_submission' );
		$audit_logger->shouldReceive( 'log' )->once()->with( 9, 'deletion_retry', 12, 4 )->andReturn( true );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );

		$this->assertTrue( $coordinator->delete_submission( 12 ) );
		$this->assertTrue( $state->pending );
	}

	public function test_delete_transaction_start_failure_preserves_pending_row_and_file_references(): void {
		$events = array();
		$state  = $this->make_submission_fixture( $events );
		$state->fail_delete_transaction_start = true;
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$audit_logger->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertTrue( $state->submission_exists );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_delete_commit_failure_rolls_back_database_references_but_keeps_pending_for_retry(): void {
		$events = array();
		$state  = $this->make_submission_fixture( $events );
		$state->fail_delete_commit = true;
		[ $coordinator, , $file_handler, $audit_logger ] = $this->make_coordinator( $events, $state );
		$audit_logger->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );

		$this->assertFalse( $coordinator->delete_submission( 12 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertTrue( $state->submission_exists );
		$this->assertContains( 'rollback', $events );
	}

	public function test_retention_cleanup_rechecks_expiry_restriction_and_logs_without_user_actor(): void {
		$events             = array();
		$state              = $this->make_submission_fixture( $events );
		$state->expires_at  = '2026-12-13 12:00:00';
		$wpdb               = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->withArgs(
			static fn ( string $sql ): bool => str_contains( $sql, 'is_restricted' ) && str_contains( $sql, 'expires_at' )
		)->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldNotReceive( 'can_delete_submission' );
		$access->shouldNotReceive( 'can_view_submission' );
		$access->shouldNotReceive( 'can_retry_pending_deletion' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log_system' )->once()->with( 'delete', 4, 12, array( 'reason' => 'retention_expired' ) )->andReturn( true );
		$audit->shouldNotReceive( 'log' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertSame( 1, $coordinator->delete_expired( 1 ) );
		$this->assertNotContains( 'fake-admin', $events );
		$this->assertNotContains( 'ip-address', $events );
	}

	public function test_retention_cleanup_skips_submission_that_became_restricted(): void {
		$events            = array();
		$state             = $this->make_submission_fixture( $events );
		$state->restricted = true;
		$state->expires_at = '2026-12-13 12:00:00';
		$wpdb              = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit  = Mockery::mock( AuditLogger::class );
		$audit->shouldNotReceive( 'log_system' );
		$access = Mockery::mock( AccessControl::class );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_retention_cleanup_skips_candidate_when_parent_form_is_pending(): void {
		$events                       = array();
		$state                        = $this->make_submission_fixture( $events );
		$state->expires_at            = '2026-12-13 12:00:00';
		$state->form_deletion_pending = true;
		$wpdb                         = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldNotReceive( 'log_system' );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldNotReceive( 'can_delete_submission' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_retention_cleanup_revalidates_restriction_under_lock_and_rolls_back(): void {
		$events                          = array();
		$state                           = $this->make_submission_fixture( $events );
		$state->expires_at               = '2026-12-13 12:00:00';
		$state->restricted_when_locked   = true;
		$wpdb                            = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldNotReceive( 'can_delete_submission' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log_system' )->once()->andReturn( true );
		$audit->shouldNotReceive( 'log' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'rollback', $events );
	}

	public function test_retention_cleanup_revalidates_parent_pending_under_lock_and_rolls_back(): void {
		$events                       = array();
		$state                        = $this->make_submission_fixture( $events );
		$state->expires_at            = '2026-12-13 12:00:00';
		$state->form_pending_sequence = array( 0, 1 );
		$wpdb                         = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );
		$audit  = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log_system' )->once()->andReturn( true );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldNotReceive( 'can_delete_submission' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'rollback', $events );
	}

	public function test_retention_cleanup_rechecks_expiry_under_lock_and_rolls_back(): void {
		$events                     = array();
		$state                      = $this->make_submission_fixture( $events );
		$state->expires_at          = '2026-12-13 12:00:00';
		$state->expires_at_when_locked = '2026-12-15 12:00:00';
		$wpdb                       = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );
		$audit  = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log_system' )->once()->andReturn( true );
		$access = Mockery::mock( AccessControl::class );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'rollback', $events );
	}

	public function test_retention_cleanup_revalidates_parent_hold_under_lock(): void {
		$events                        = array();
		$state                         = $this->make_submission_fixture( $events );
		$state->expires_at             = '2026-12-13 12:00:00';
		$state->form_pending_sequence  = array( 0, 1 );
		$wpdb                           = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldReceive( 'delete_file' )->once()->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log_system' )->once()->andReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, Mockery::mock( AccessControl::class ) );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertTrue( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'rollback', $events );
	}

	public function test_retention_audit_failure_does_not_mark_or_remove_candidate(): void {
		$events            = array();
		$state             = $this->make_submission_fixture( $events );
		$state->expires_at = '2026-12-13 12:00:00';
		$wpdb              = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldNotReceive( 'can_delete_submission' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log_system' )->once()->with( 'delete', 4, 12, array( 'reason' => 'retention_expired' ) )->andReturn( false );
		$audit->shouldNotReceive( 'log' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_retention_candidate_query_failure_returns_zero_without_deletion(): void {
		$events = array();
		$state  = $this->make_submission_fixture( $events );
		$wpdb   = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( null );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldNotReceive( 'log_system' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, Mockery::mock( AccessControl::class ) );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_retention_cleanup_rechecks_and_skips_a_future_expiry_candidate(): void {
		$events           = array();
		$state            = $this->make_submission_fixture( $events );
		$state->expires_at = '2026-12-15 12:00:00';
		$wpdb              = $this->make_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_col' )->once()->andReturn( array( '12' ) );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldNotReceive( 'log_system' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, Mockery::mock( AccessControl::class ) );

		$this->assertSame( 0, $coordinator->delete_expired( 1 ) );
		$this->assertFalse( $state->pending );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_delete_marks_inactive_and_pending_before_manual_child_deletes_and_deletes_form_last(): void {
		$events = array();
		$state  = (object) array( 'pending' => false, 'active' => true, 'restricted_count' => 0, 'submission_ids' => array( 12 ) );
		$wpdb   = $this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', null, 4, 'Form deletion initiated.' )->andReturn( true );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', 12, 4, 'Submission removed as part of form deletion.' )->andReturn( true );
		$file_handler->shouldReceive( 'delete_file' )->once()->with( 'form-4/submission-12/file.enc' )->andReturnUsing(
			static function () use ( &$events ): bool { $events[] = 'physical-file'; return true; }
		);
		Functions\when( 'delete_transient' )->justReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertTrue( $coordinator->delete_form( 4 ) );
		$this->assertTrue( $state->pending );
		$this->assertFalse( $state->active );
		$this->assertLessThan( array_search( 'delete:wp_dsgvo_submissions', $events, true ), array_search( 'form-pending-inactive', $events, true ) );
		$this->assertLessThan( array_search( 'metadata-delete', $events, true ), array_search( 'physical-file', $events, true ) );
		$this->assertLessThan( array_search( 'delete:wp_dsgvo_submissions', $events, true ), array_search( 'metadata-delete', $events, true ) );
		$this->assertLessThan( array_search( 'delete:wp_dsgvo_forms', $events, true ), array_search( 'delete:wp_dsgvo_form_recipients', $events, true ) );
		$this->assertSame( array( 'wp_dsgvo_submission_files', 'wp_dsgvo_submissions', 'wp_dsgvo_fields', 'wp_dsgvo_form_recipients', 'wp_dsgvo_forms' ), $state->deleted_tables );
		// The mock verifies the FOR UPDATE statement is issued, not real-world concurrency.
		$this->assertContains( 'form-row-lock-for-update', $events );
	}

	public function test_form_delete_is_held_when_any_child_is_restricted(): void {
		$events = array();
		$state  = (object) array( 'pending' => false, 'active' => true, 'restricted_count' => 1 );
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldNotReceive( 'log' );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertNotContains( 'form-pending-inactive', $events );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_missing_at_initial_read_returns_false_without_audit(): void {
		$events = array();
		$state  = (object) array( 'pending' => false, 'active' => true, 'restricted_count' => 0, 'form_row_missing' => true );
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldNotReceive( 'log' );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertNotContains( 'form-pending-inactive', $events );
	}

	public function test_form_hold_query_error_fails_closed_before_audit_or_pending_state(): void {
		$events = array();
		$state  = (object) array( 'pending' => false, 'active' => true, 'restricted_count' => null );
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldNotReceive( 'log' );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_pending_transition_start_failure_does_not_mutate_form(): void {
		$events = array();
		$state  = (object) array(
			'pending'                  => false,
			'active'                   => true,
			'restricted_count'         => 0,
			'fail_form_pending_start'  => true,
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_row_lock_missing_rolls_back_pending_transition(): void {
		$events = array();
		$state  = (object) array(
			'pending'           => false,
			'active'            => true,
			'restricted_count'  => 0,
			'form_lock_missing' => true,
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertContains( 'rollback', $events );
	}

	public function test_form_pending_update_failure_rolls_back_parent_state(): void {
		$events = array();
		$state  = (object) array(
			'pending'                   => false,
			'active'                    => true,
			'restricted_count'          => 0,
			'fail_form_pending_update'  => true,
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'rollback', $events );
	}

	public function test_form_intent_audit_failure_stops_before_schema_or_pending_mutation(): void {
		$events = array();
		$state  = (object) array( 'pending' => false, 'active' => true, 'restricted_count' => 0 );
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', null, 4, 'Form deletion initiated.' )->andReturn( false );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertNotContains( 'form-pending-inactive', $events );
	}

	public function test_form_schema_status_query_failure_stops_before_pending_transition(): void {
		$events = array();
		$state  = (object) array( 'pending' => false, 'active' => true, 'restricted_count' => 0, 'status_engine' => null );
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertNotContains( 'form-pending-inactive', $events );
	}

	public function test_form_lock_transition_commit_failure_rolls_back_inactive_pending_state(): void {
		$events = array();
		$state  = (object) array(
			'pending'                  => false,
			'active'                   => true,
			'restricted_count'         => 0,
			'fail_form_pending_commit' => true,
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'rollback', $events );
	}

	public function test_form_child_id_query_failure_keeps_committed_parent_pending_for_retry(): void {
		$events = array();
		$state  = (object) array(
			'pending'                  => false,
			'active'                   => true,
			'restricted_count'         => 0,
			'submission_ids_read_fail' => true,
			'file_references'          => array( 'metadata-12' ),
			'encrypted_dek'            => 'fixture-form-dek',
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', null, 4, 'Form deletion initiated.' )->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		Functions\when( 'delete_transient' )->justReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertTrue( $state->pending );
		$this->assertFalse( $state->active );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( 'fixture-form-dek', $state->encrypted_dek );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_lock_revalidates_art18_hold_and_rolls_back_pending_transition(): void {
		$events = array();
		$state  = (object) array(
			'pending'                   => false,
			'active'                    => true,
			'restricted_count'          => 0,
			'restricted_count_sequence' => array( 0, 1 ),
			'submission_ids'            => array( 12 ),
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', null, 4, 'Form deletion initiated.' )->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		Functions\when( 'delete_transient' )->justReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertFalse( $state->pending );
		$this->assertTrue( $state->active );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertContains( 'rollback', $events );
	}

	public function test_form_delete_rechecks_restrictions_after_parent_pending_commit(): void {
		$events = array();
		$state  = (object) array(
			'pending'                   => false,
			'active'                    => true,
			'restricted_count'          => 0,
			'restricted_count_sequence' => array( 0, 0, 1 ),
			'submission_ids'            => array( 12 ),
			'file_references'           => array( 'metadata-12' ),
			'encrypted_dek'             => 'fixture-form-dek',
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', null, 4, 'Form deletion initiated.' )->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		Functions\when( 'delete_transient' )->justReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertTrue( $state->pending );
		$this->assertFalse( $state->active );
		$this->assertFalse( $state->child_pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( 'fixture-form-dek', $state->encrypted_dek );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_child_pending_update_failure_preserves_file_references(): void {
		$events = array();
		$state  = (object) array(
			'pending'                   => false,
			'active'                    => true,
			'restricted_count'          => 0,
			'submission_ids'            => array( 12 ),
			'child_pending'             => false,
			'fail_child_pending_update' => true,
			'file_references'           => array( 'metadata-12' ),
			'encrypted_dek'             => 'fixture-form-dek',
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->twice()->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		Functions\when( 'delete_transient' )->justReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertTrue( $state->pending );
		$this->assertFalse( $state->active );
		$this->assertFalse( $state->child_pending );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( 'fixture-form-dek', $state->encrypted_dek );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_file_io_failure_preserves_pending_rows_file_references_and_form_key(): void {
		$events = array();
		$state  = (object) array(
			'pending'         => false,
			'active'          => true,
			'restricted_count' => 0,
			'submission_ids'  => array( 12 ),
			'child_pending'   => false,
			'file_references' => array( 'metadata-12' ),
			'form_exists'     => true,
			'encrypted_dek'   => 'fixture-encrypted-form-dek',
		);
		$this->make_form_wpdb( $events, $state );
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldReceive( 'delete_file' )->once()->with( 'form-4/submission-12/file.enc' )->andReturn( false );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', null, 4, 'Form deletion initiated.' )->andReturn( true );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', 12, 4, 'Submission removed as part of form deletion.' )->andReturn( true );
		Functions\when( 'delete_transient' )->justReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertTrue( $state->pending );
		$this->assertFalse( $state->active );
		$this->assertTrue( $state->child_pending );
		$this->assertTrue( $state->form_exists );
		$this->assertSame( 'fixture-encrypted-form-dek', $state->encrypted_dek );
		$this->assertSame( array( 'metadata-12' ), $state->file_references );
		$this->assertSame( array(), $state->deleted_tables );
	}

	public function test_form_pending_is_preserved_when_a_child_audit_fails_before_child_mutation(): void {
		$events = array();
		$state  = (object) array(
			'pending'          => false,
			'active'           => true,
			'restricted_count' => 0,
			'submission_ids'   => array( 12, 13 ),
			'child_pending'    => false,
			'file_references'  => array( 'metadata-12', 'metadata-13' ),
			'form_exists'      => true,
			'encrypted_dek'    => 'fixture-encrypted-form-dek',
		);
		$wpdb = $this->make_form_wpdb( $events, $state );
		$wpdb->shouldReceive( 'get_results' )->never();
		$wpdb->shouldReceive( 'delete' )->never();
		$access = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'is_admin' )->once()->with( 9 )->andReturn( true );
		$file_handler = Mockery::mock( FileHandler::class );
		$file_handler->shouldNotReceive( 'delete_file' );
		$audit = Mockery::mock( AuditLogger::class );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', null, 4, 'Form deletion initiated.' )->andReturn( true );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', 12, 4, 'Submission removed as part of form deletion.' )->andReturn( true );
		$audit->shouldReceive( 'log' )->once()->with( 9, 'delete_intent', 13, 4, 'Submission removed as part of form deletion.' )->andReturn( false );
		Functions\when( 'delete_transient' )->justReturn( true );
		$coordinator = new DeletionCoordinator( $file_handler, $audit, $access );

		$this->assertFalse( $coordinator->delete_form( 4 ) );
		$this->assertTrue( $state->pending );
		$this->assertFalse( $state->active );
		$this->assertFalse( $state->child_pending );
		$this->assertSame( array( 'metadata-12', 'metadata-13' ), $state->file_references );
		$this->assertSame( 'fixture-encrypted-form-dek', $state->encrypted_dek );
		$this->assertSame( array(), $state->deleted_tables );
		$this->assertNotContains( 'metadata-delete', $events );
		$this->assertNotContains( 'physical-file', $events );
	}

	/**
	 * Minimal in-memory DB fixture; it models transaction commit/rollback and
	 * records operations without connecting to a WordPress or production DB.
	 */
	private function make_submission_fixture( array &$events ): object {
		$state                          = new \stdClass();
		$state->form_id                 = 4;
		$state->restricted              = false;
		$state->pending                 = false;
		$state->form_deletion_pending   = false;
		$state->missing_submission      = false;
		$state->status_engine           = 'InnoDB';
		$state->file_metadata_read_fail = false;
		$state->restricted_when_locked  = false;
		$state->form_pending_sequence   = null;
		$state->form_pending_reads      = 0;
		$state->expires_at_when_locked = null;
		$state->fail_pending_mark       = false;
		$state->expires_at              = '2027-01-01 00:00:00';
		$state->file_references          = array( 'metadata-12' );
		$state->deleted_tables           = array();
		$state->submission_exists        = true;
		$state->staged_deleted_tables    = array();
		$state->fail_delete_transaction_start = false;
		$state->fail_delete_commit       = false;
		$state->engine_checked           = null;
		return $state;
	}

	private function make_coordinator( array &$events, object $state ): array {
		$wpdb         = $this->make_wpdb( $events, $state );
		$file_handler = Mockery::mock( FileHandler::class );
		$audit        = Mockery::mock( AuditLogger::class );
		$access       = Mockery::mock( AccessControl::class );
		$access->shouldReceive( 'can_delete_submission' )->with( 9 )->byDefault()->andReturn( true );
		$access->shouldReceive( 'can_view_submission' )->with( 9, 12 )->byDefault()->andReturn( true );
		$access->shouldReceive( 'can_retry_pending_deletion' )->with( 9, 12 )->byDefault()->andReturn( true );
		return array( new DeletionCoordinator( $file_handler, $audit, $access ), $wpdb, $file_handler, $audit, $access );
	}

	private function make_wpdb( array &$events, object $state ): object {
		$wpdb             = Mockery::mock( 'wpdb' );
		$wpdb->prefix     = 'wp_';
		$wpdb->last_error = '';
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $sql, ...$args ): string {
				$parts = array_map( static fn ( $value ) => is_int( $value ) ? (string) $value : "'" . (string) $value . "'", $args );
				return vsprintf( str_replace( array( '%d', '%s' ), '%s', $sql ), $parts );
			}
		);
		$wpdb->shouldReceive( 'esc_like' )->byDefault()->andReturnUsing( static fn ( string $value ): string => addcslashes( $value, '_%\\' ) );
		$wpdb->shouldReceive( 'get_row' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( &$events, $state ) {
				if ( str_contains( $sql, 'SHOW TABLE STATUS' ) ) {
					$state->engine_checked = null === $state->status_engine ? null : strtoupper( $state->status_engine );
					return null === $state->status_engine ? null : array( 'Engine' => $state->status_engine );
				}
				if ( str_contains( $sql, 'FROM `wp_dsgvo_submissions`' ) ) {
					$events[] = str_contains( $sql, 'FOR UPDATE' ) ? 'locked-submission-read' : 'submission-read';
					if ( ! str_contains( $sql, 'FOR UPDATE' ) && $state->missing_submission ) {
						return null;
					}
					return array(
						'id'               => 12,
						'form_id'          => $state->form_id,
						'is_restricted'    => (int) ( str_contains( $sql, 'FOR UPDATE' ) && $state->restricted_when_locked ? true : $state->restricted ),
						'deletion_pending' => (int) $state->pending,
						'form_deletion_pending' => (int) $state->form_deletion_pending,
						'expires_at'       => str_contains( $sql, 'FOR UPDATE' ) && null !== $state->expires_at_when_locked ? $state->expires_at_when_locked : $state->expires_at,
					);
				}
				return null;
			}
		);
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( str_contains( $sql, 'FROM `wp_dsgvo_forms`' ) ) {
					if ( is_array( $state->form_pending_sequence ) ) {
						$index = $state->form_pending_reads++;
						$value = array_key_exists( $index, $state->form_pending_sequence ) ? $state->form_pending_sequence[ $index ] : end( $state->form_pending_sequence );
						return null === $value ? null : (string) $value;
					}
					return (string) (int) $state->form_deletion_pending;
				}
				if ( str_contains( $sql, 'SELECT deletion_pending' ) ) {
					return (string) (int) $state->pending;
				}
				return '0';
			}
		);
		$wpdb->shouldReceive( 'get_results' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( str_contains( $sql, 'dsgvo_submission_files' ) ) {
					if ( $state->file_metadata_read_fail ) {
						return null;
					}
					return array( array( 'id' => 88, 'file_path' => 'form-4/submission-12/file.enc' ) );
				}
				return array();
			}
		);
		$wpdb->shouldReceive( 'query' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( &$events, $state ) {
				if ( 'START TRANSACTION' === $sql ) {
					$events[] = 'transaction-start';
					$state->staged_deleted_tables = array();
					if ( $state->fail_delete_transaction_start && $state->pending ) {
						return false;
					}
					return 1;
				}
				if ( 'COMMIT' === $sql ) {
					$events[] = 'commit';
					if ( $state->fail_delete_commit ) {
						return false;
					}
					$state->deleted_tables = array_merge( $state->deleted_tables, $state->staged_deleted_tables );
					if ( in_array( 'wp_dsgvo_submission_files', $state->staged_deleted_tables, true ) ) {
						$state->file_references = array();
					}
					if ( in_array( 'wp_dsgvo_submissions', $state->staged_deleted_tables, true ) ) {
						$state->submission_exists = false;
					}
					return 1;
				}
				if ( 'ROLLBACK' === $sql ) {
					$events[] = 'rollback';
					$state->staged_deleted_tables = array();
					return 1;
				}
				if ( str_contains( $sql, 'UPDATE `wp_dsgvo_submissions` SET deletion_pending' ) ) {
					if ( $state->fail_pending_mark ) {
						return false;
					}
					$state->pending = true;
					$events[]      = 'pending-marker';
					return 1;
				}
				return 1;
			}
		);
		$wpdb->shouldReceive( 'delete' )->byDefault()->andReturnUsing(
			static function ( string $table ) use ( &$events, $state ) {
				if ( 'wp_dsgvo_submission_files' === $table ) {
					$events[] = 'metadata-delete';
				} elseif ( 'wp_dsgvo_submissions' === $table ) {
					$events[] = 'submission-delete';
				} else {
					$events[] = 'child-delete';
				}
				$state->staged_deleted_tables[] = $table;
				return 1;
			}
		);
		$GLOBALS['wpdb'] = $wpdb;
		return $wpdb;
	}

	private function make_form_wpdb( array &$events, object $state ): object {
		$state->deleted_tables        = array();
		$state->staged_deleted_tables = array();
		$state->submission_ids        = $state->submission_ids ?? array();
		$defaults = array(
			'active' => true,
			'pending' => false,
			'child_pending' => false,
			'form_exists' => true,
			'status_engine' => 'InnoDB',
			'restricted_count' => 0,
			'restricted_count_reads' => 0,
			'restricted_count_sequence' => null,
			'form_row_missing' => false,
			'form_lock_missing' => false,
			'form_state_verification_invalid' => false,
			'fail_form_pending_start' => false,
			'fail_form_pending_commit' => false,
			'fail_final_start' => false,
			'fail_final_commit' => false,
			'fail_form_pending_update' => false,
			'fail_child_pending_update' => false,
			'submission_ids_read_fail' => false,
			'locked_submission_ids_mismatch' => false,
			'file_metadata_read_fail' => false,
			'file_delete_result' => null,
			'submissions_delete_result' => null,
			'fields_delete_result' => 0,
			'recipients_delete_result' => 0,
			'form_delete_result' => 1,
			'transaction_starts' => 0,
			'transaction_snapshot' => null,
		);
		foreach ( $defaults as $property => $default ) {
			if ( ! property_exists( $state, $property ) ) {
				$state->{$property} = $default;
			}
		}
		$wpdb                         = Mockery::mock( 'wpdb' );
		$wpdb->prefix                 = 'wp_';
		$wpdb->last_error             = '';
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $sql, ...$args ): string {
				$values = array_map( static fn ( $value ) => is_int( $value ) ? (string) $value : "'" . (string) $value . "'", $args );
				return vsprintf( str_replace( array( '%d', '%s' ), '%s', $sql ), $values );
			}
		);
		$wpdb->shouldReceive( 'esc_like' )->byDefault()->andReturnUsing( static fn ( string $value ): string => addcslashes( $value, '_%\\' ) );
		$wpdb->shouldReceive( 'get_row' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( &$events, $state ) {
				if ( str_contains( $sql, 'SHOW TABLE STATUS' ) ) {
					return null === $state->status_engine ? null : array( 'Engine' => $state->status_engine );
				}
				if ( str_contains( $sql, 'FROM `wp_dsgvo_forms`' ) ) {
					if ( str_contains( $sql, 'FOR UPDATE' ) ) {
						$events[] = 'form-row-lock-for-update';
						if ( $state->form_lock_missing ) {
							return null;
						}
						return array( 'id' => 4 );
					}
					if ( str_contains( $sql, 'SELECT deletion_pending, is_active' ) ) {
						if ( $state->form_state_verification_invalid ) {
							return array( 'deletion_pending' => 0, 'is_active' => 1 );
						}
						return array( 'deletion_pending' => (int) $state->pending, 'is_active' => (int) $state->active );
					}
					if ( str_contains( $sql, 'SELECT id, is_active, deletion_pending' ) && $state->form_row_missing ) {
						return null;
					}
					return array( 'id' => 4, 'is_active' => (int) $state->active, 'deletion_pending' => (int) $state->pending );
				}
				return null;
			}
		);
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( str_contains( $sql, 'COUNT(*)' ) ) {
					if ( is_array( $state->restricted_count_sequence ) ) {
						$index = $state->restricted_count_reads++;
						return $state->restricted_count_sequence[ $index ] ?? end( $state->restricted_count_sequence );
					}
					return $state->restricted_count;
				}
				return '0';
			}
		);
		$wpdb->shouldReceive( 'get_col' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( &$events, $state ) {
				if ( str_contains( $sql, 'FOR UPDATE' ) ) {
					if ( $state->locked_submission_ids_mismatch ) {
						return array( 999 );
					}
					return $state->submission_ids;
				}
				if ( $state->submission_ids_read_fail ) {
					return null;
				}
				return $state->submission_ids;
			}
		);
		$wpdb->shouldReceive( 'get_results' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( $state ) {
				if ( $state->file_metadata_read_fail && str_contains( $sql, 'dsgvo_submission_files' ) ) {
					return null;
				}
				return empty( $state->submission_ids ) ? array() : array( array( 'id' => 88, 'file_path' => 'form-4/submission-12/file.enc' ) );
			}
		);
		$wpdb->shouldReceive( 'query' )->byDefault()->andReturnUsing(
			static function ( string $sql ) use ( &$events, $state ) {
				if ( 'START TRANSACTION' === $sql ) {
					++$state->transaction_starts;
					$state->staged_deleted_tables = array();
					$state->transaction_snapshot = array(
						'pending' => $state->pending,
						'active'  => $state->active,
					);
					if ( ( 1 === $state->transaction_starts && $state->fail_form_pending_start )
						|| ( $state->transaction_starts > 1 && $state->fail_final_start )
					) {
						return false;
					}
					return 1;
				}
				if ( 'COMMIT' === $sql ) {
					if ( ( 1 === $state->transaction_starts && $state->fail_form_pending_commit )
						|| ( $state->transaction_starts > 1 && $state->fail_final_commit )
					) {
						return false;
					}
					$state->deleted_tables = array_merge( $state->deleted_tables, $state->staged_deleted_tables );
					if ( in_array( 'wp_dsgvo_forms', $state->staged_deleted_tables, true ) ) {
						$state->form_exists = false;
					}
					$state->transaction_snapshot = null;
					return 1;
				}
				if ( 'ROLLBACK' === $sql ) {
					$events[] = 'rollback';
					$state->staged_deleted_tables = array();
					if ( null !== $state->transaction_snapshot ) {
						$state->pending = $state->transaction_snapshot['pending'];
						$state->active  = $state->transaction_snapshot['active'];
					}
					$state->transaction_snapshot = null;
					return 1;
				}
				if ( str_starts_with( $sql, 'DELETE FROM `wp_dsgvo_submission_files`' ) ) {
					$events[] = 'metadata-delete';
					$state->staged_deleted_tables[] = 'wp_dsgvo_submission_files';
					return 1;
				}
				if ( str_contains( $sql, 'UPDATE `wp_dsgvo_forms` SET deletion_pending' ) ) {
					if ( $state->fail_form_pending_update ) {
						return false;
					}
					$state->pending = true;
					$state->active  = false;
					$events[]       = 'form-pending-inactive';
					return 1;
				}
				if ( str_contains( $sql, 'UPDATE `wp_dsgvo_submissions` SET deletion_pending' ) ) {
					if ( $state->fail_child_pending_update ) {
						return false;
					}
					$state->child_pending = true;
					$events[]             = 'submission-pending';
					return 1;
				}
				return 0;
			}
		);
		$wpdb->shouldReceive( 'delete' )->byDefault()->andReturnUsing(
			static function ( string $table ) use ( &$events, $state ) {
				$events[] = 'delete:' . $table;
				$state->staged_deleted_tables[] = $table;
				return match ( $table ) {
					'wp_dsgvo_forms' => $state->form_delete_result,
					'wp_dsgvo_submissions' => null !== $state->submissions_delete_result ? $state->submissions_delete_result : count( $state->submission_ids ),
					'wp_dsgvo_fields' => $state->fields_delete_result,
					'wp_dsgvo_form_recipients' => $state->recipients_delete_result,
					default => 0,
				};
			}
		);
		$GLOBALS['wpdb'] = $wpdb;
		return $wpdb;
	}
}
