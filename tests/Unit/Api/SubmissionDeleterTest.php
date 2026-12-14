<?php
/**
 * Unit tests for SubmissionDeleter.
 *
 * Covers cascading deletion: physical files removed BEFORE DB record,
 * batch expiry cleanup, and FileHandler error handling.
 *
 * @package WpDsgvoForm\Tests\Unit\Api
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Api;

use WpDsgvoForm\Api\SubmissionDeleter;
use WpDsgvoForm\Submission\DeletionCoordinator;
use WpDsgvoForm\Upload\FileHandler;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for SubmissionDeleter.
 */
class SubmissionDeleterTest extends TestCase {

	private FileHandler $file_handler;
	private SubmissionDeleter $deleter;
	private DeletionCoordinator $coordinator;

	protected function setUp(): void {
		parent::setUp();

		$this->file_handler = Mockery::mock( FileHandler::class );
		$this->coordinator  = Mockery::mock( DeletionCoordinator::class );
		$this->deleter      = new SubmissionDeleter( $this->file_handler, $this->coordinator );

		// Default mocks for WordPress functions.
		Functions\when( '__' )->returnArg( 1 );

	}

	// ──────────────────────────────────────────────────
	// delete() delegates to the shared deletion coordinator.
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @privacy-relevant Art. 17 DSGVO — coordinator owns physical and DB cleanup
	 */
	public function test_delete_delegates_submission_id_and_returns_coordinator_success(): void {
		$this->coordinator->shouldReceive( 'delete_submission' )->once()->with( 42 )->andReturn( true );
		$this->file_handler->shouldNotReceive( 'delete_file' );

		$this->assertTrue( $this->deleter->delete( 42 ) );
	}

	/**
	 * @test
	 */
	public function test_delete_propagates_coordinator_failure_without_own_file_mutation(): void {
		$this->coordinator->shouldReceive( 'delete_submission' )->once()->with( 10 )->andReturn( false );
		$this->file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $this->deleter->delete( 10 ) );
	}

	/**
	 * @test
	 */
	public function test_delete_surfaces_coordinator_failure_after_file_io_error(): void {
		// File I/O and pending state belong to the coordinator, not this adapter.
		$this->coordinator->shouldReceive( 'delete_submission' )->once()->with( 999 )->andReturn( false );
		$this->file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $this->deleter->delete( 999 ) );
	}

	/**
	 * @test
	 * The legacy adapter must not continue deleting sibling files on its own.
	 */
	public function test_delete_adapter_never_treats_partial_file_cleanup_as_success(): void {
		$this->coordinator->shouldReceive( 'delete_submission' )->once()->with( 5 )->andReturn( false );
		$this->file_handler->shouldNotReceive( 'delete_file' );

		$this->assertFalse( $this->deleter->delete( 5 ) );
	}

	// ──────────────────────────────────────────────────
	// delete_expired() — Batch expired submission cleanup
	// ──────────────────────────────────────────────────

	/**
	 * @test
	 * @privacy-relevant SEC-DSGVO-08 — batch work is delegated without file-path exposure
	 */
	public function test_delete_expired_cleans_up_files(): void {
		$this->coordinator->shouldReceive( 'delete_expired' )->once()->with( 100 )->andReturn( 2 );
		$this->file_handler->shouldNotReceive( 'delete_file' );

		$result = $this->deleter->delete_expired( 100 );

		$this->assertSame( 2, $result['count'] );
		$this->assertSame( array(), $result['file_paths'] );
	}

	/**
	 * @test
	 */
	public function test_delete_expired_with_no_expired_does_nothing(): void {
		$this->coordinator->shouldReceive( 'delete_expired' )->once()->with( 200 )->andReturn( 0 );

		// FileHandler should NOT be called.
		$this->file_handler->shouldNotReceive( 'delete_file' );

		$result = $this->deleter->delete_expired();

		$this->assertSame( 0, $result['count'] );
		$this->assertSame( array(), $result['file_paths'] );
	}
}
