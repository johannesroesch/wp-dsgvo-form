<?php
/**
 * Privacy-erasure regression tests for restricted rows and deletion failures.
 *
 * @package WpDsgvoForm\Tests\Unit\Privacy
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Privacy;

use Brain\Monkey\Functions;
use Mockery;
use WpDsgvoForm\Api\SubmissionDeleter;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Privacy\PrivacyHandler;
use WpDsgvoForm\Tests\TestCase;

class PrivacyErasureDeletionTest extends TestCase {

	private object $wpdb;
	private EncryptionService $encryption;
	private SubmissionDeleter $deleter;
	private AuditLogger $audit;
	private PrivacyHandler $handler;

	protected function setUp(): void {
		parent::setUp();
		$this->wpdb             = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix     = 'wp_';
		$this->wpdb->last_error = '';
		$this->wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $sql, ...$args ): string {
				$values = array_map( static fn ( $value ) => is_int( $value ) ? (string) $value : "'" . (string) $value . "'", $args );
				return vsprintf( str_replace( array( '%d', '%s' ), '%s', $sql ), $values );
			}
		);
		$GLOBALS['wpdb'] = $this->wpdb;

		$this->encryption = Mockery::mock( EncryptionService::class );
		$this->deleter    = Mockery::mock( SubmissionDeleter::class );
		$this->audit      = Mockery::mock( AuditLogger::class );
		$this->handler    = new PrivacyHandler( $this->encryption, $this->deleter, $this->audit );

		Functions\when( '__' )->returnArg( 1 );
		Functions\when( 'get_current_user_id' )->justReturn( 19 );
		$this->encryption->shouldReceive( 'calculate_email_lookup_hash' )->with( 'person@example.test' )->andReturn( 'lookup-hash' );
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	public function test_erasure_retains_restricted_data_and_reports_a_failed_deletion_without_success(): void {
		$this->set_lookup_rows(
			array(
				array( 'id' => 31, 'form_id' => 5, 'is_restricted' => 1 ),
				array( 'id' => 32, 'form_id' => 6, 'is_restricted' => 0 ),
			)
		);
		$this->set_access_states(
			array(
				31 => array( 'form_id' => 5, 'is_restricted' => 1, 'deletion_pending' => 0 ),
				32 => array( 'form_id' => 6, 'is_restricted' => 0, 'deletion_pending' => 0 ),
			)
		);
		$this->audit->shouldReceive( 'require_log' )->twice()->andReturnNull();
		$this->deleter->shouldReceive( 'delete' )->once()->with( 32 )->andReturn( false );

		$result = $this->handler->erase_personal_data( 'person@example.test' );

		$this->assertSame( 0, $result['items_removed'] );
		$this->assertTrue( $result['items_retained'] );
		$this->assertTrue( $result['done'] );
		$this->assertCount( 2, $result['messages'] );
		$this->assertStringContainsString( '#31', $result['messages'][0] );
		$this->assertStringContainsString( 'nicht gelöscht', $result['messages'][1] );
	}

	public function test_erasure_marks_audit_failure_retained_and_does_not_call_deleter(): void {
		$this->set_lookup_rows( array( array( 'id' => 44, 'form_id' => 8, 'is_restricted' => 0 ) ) );
		$this->set_access_states( array( 44 => array( 'form_id' => 8, 'is_restricted' => 0, 'deletion_pending' => 0 ) ) );
		$this->audit->shouldReceive( 'require_log' )->once()->andThrow( new AuditException( 'audit unavailable' ) );
		$this->deleter->shouldNotReceive( 'delete' );

		$result = $this->handler->erase_personal_data( 'person@example.test' );

		$this->assertSame( 0, $result['items_removed'] );
		$this->assertTrue( $result['items_retained'] );
		$this->assertTrue( $result['done'] );
		$this->assertNotEmpty( $result['messages'] );
	}

	public function test_erasure_reports_removal_and_retention_when_only_a_restricted_row_remains(): void {
		$this->set_lookup_rows( array( array( 'id' => 51, 'form_id' => 10, 'is_restricted' => 1 ) ) );
		$this->set_access_states( array( 51 => array( 'form_id' => 10, 'is_restricted' => 1, 'deletion_pending' => 0 ) ) );
		$this->audit->shouldReceive( 'require_log' )->once()->with( 19, 'privacy_erase', 51, 10 );
		$this->deleter->shouldNotReceive( 'delete' );

		$result = $this->handler->erase_personal_data( 'person@example.test' );

		$this->assertSame( 0, $result['items_removed'] );
		$this->assertTrue( $result['items_retained'] );
		$this->assertTrue( $result['done'] );
		$this->assertNotEmpty( $result['messages'] );
	}

	public function test_erasure_reports_success_for_an_unrestricted_submission(): void {
		$this->set_lookup_rows( array( array( 'id' => 61, 'form_id' => 12, 'is_restricted' => 0 ) ) );
		$this->set_access_states( array( 61 => array( 'form_id' => 12, 'is_restricted' => 0, 'deletion_pending' => 0 ) ) );
		$this->audit->shouldReceive( 'require_log' )->once()->with( 19, 'privacy_erase', 61, 12 );
		$this->deleter->shouldReceive( 'delete' )->once()->with( 61 )->andReturn( true );

		$result = $this->handler->erase_personal_data( 'person@example.test' );

		$this->assertSame( 1, $result['items_removed'] );
		$this->assertFalse( $result['items_retained'] );
		$this->assertSame( array(), $result['messages'] );
		$this->assertFalse( $result['done'] );
	}

	private function set_lookup_rows( array $rows ): void {
		$this->wpdb->shouldReceive( 'get_results' )->once()->withArgs(
			static fn ( string $sql ): bool => str_contains( $sql, 'email_lookup_hash' ) && str_contains( $sql, 'LIMIT' )
		)->andReturn( $rows );
	}

	private function set_access_states( array $states ): void {
		$this->wpdb->shouldReceive( 'get_row' )->times( count( $states ) )->andReturnUsing(
			static function ( string $sql ) use ( $states ) {
				if ( ! preg_match( '/WHERE s\.id = (\d+)/', $sql, $matches ) ) {
					return null;
				}
			$state = $states[ (int) $matches[1] ] ?? null;
			if ( null === $state ) {
				return null;
			}
			return array(
				'form_id'                    => $state['form_id'],
				'is_restricted'              => $state['is_restricted'],
				'submission_deletion_pending' => $state['deletion_pending'],
				'form_deletion_pending'      => 0,
			);
			}
		);
	}
}
