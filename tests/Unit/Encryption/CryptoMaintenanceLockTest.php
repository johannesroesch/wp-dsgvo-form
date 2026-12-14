<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use WpDsgvoForm\Encryption\CryptoMaintenanceLock;
use WpDsgvoForm\Tests\TestCase;
use Mockery;

/** @covers \WpDsgvoForm\Encryption\CryptoMaintenanceLock */
class CryptoMaintenanceLockTest extends TestCase {

	private mixed $previous_wpdb = null;
	private bool $had_previous_wpdb = false;
	private array $queries = array();
	private string $lock_result = '1';
	private string $release_result = '1';

	protected function setUp(): void {
		parent::setUp();
		$this->had_previous_wpdb = array_key_exists( 'wpdb', $GLOBALS );
		$this->previous_wpdb = $GLOBALS['wpdb'] ?? null;

		$wpdb = Mockery::mock( 'wpdb' )->shouldIgnoreMissing();
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $query, ...$args ): string {
				$index = 0;
				return preg_replace_callback(
					'/%s/',
					static function () use ( &$index, $args ): string {
						return "'" . addslashes( (string) ( $args[ $index++ ] ?? '' ) ) . "'";
					},
					$query
				) ?? $query;
			}
		);
		$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
			function ( string $query ): string {
				$this->queries[] = $query;
				if ( str_contains( $query, 'GET_LOCK' ) ) {
					return $this->lock_result;
				}
				return $this->release_result;
			}
		);
		$GLOBALS['wpdb'] = $wpdb;
	}

	protected function tearDown(): void {
		if ( $this->had_previous_wpdb ) {
			$GLOBALS['wpdb'] = $this->previous_wpdb;
		} else {
			unset( $GLOBALS['wpdb'] );
		}
		parent::tearDown();
	}

	public function test_acquire_is_nonblocking_and_release_uses_the_same_installation_lock(): void {
		$lock = new CryptoMaintenanceLock();
		$lock->acquire();
		$lock->release();

		$this->assertCount( 2, $this->queries );
		$this->assertStringContainsString( 'GET_LOCK(', $this->queries[0] );
		$this->assertStringContainsString( ', 0)', $this->queries[0] );
		$this->assertStringContainsString( 'RELEASE_LOCK(', $this->queries[1] );
		$this->assertSame( $this->lock_name_from_prefix(), $this->extract_lock_name( $this->queries[0] ) );
		$this->assertSame( $this->extract_lock_name( $this->queries[0] ), $this->extract_lock_name( $this->queries[1] ) );
	}

	public function test_busy_database_lock_is_rejected_without_release_attempt(): void {
		$this->lock_result = '0';
		$lock = new CryptoMaintenanceLock();

		try {
			$lock->acquire();
			$this->fail( 'A busy shared maintenance lock must be rejected.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'already running', $exception->getMessage() );
		}

		$this->assertCount( 1, $this->queries );
		$this->assertStringContainsString( 'GET_LOCK(', $this->queries[0] );
		$this->assertStringContainsString( ', 0)', $this->queries[0] );
	}

	public function test_reentrant_acquire_is_rejected_without_a_second_database_lock(): void {
		$first  = new CryptoMaintenanceLock();
		$second = new CryptoMaintenanceLock();
		$first->acquire();

		try {
			$second->acquire();
			$this->fail( 'A second maintenance lock in the same process must be rejected.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'already held by this process', $exception->getMessage() );
		} finally {
			$first->release();
		}

		$this->assertCount( 2, $this->queries, 'Re-entry must not issue a second GET_LOCK; the existing lock is released once.' );
		$this->assertStringContainsString( 'GET_LOCK(', $this->queries[0] );
		$this->assertStringContainsString( 'RELEASE_LOCK(', $this->queries[1] );
	}

	public function test_unacquired_release_is_a_noop(): void {
		( new CryptoMaintenanceLock() )->release();
		$this->assertSame( array(), $this->queries );
	}

	public function test_release_failure_clears_process_reentrancy_guard_for_a_later_acquire(): void {
		$first = new CryptoMaintenanceLock();
		$first->acquire();
		$this->release_result = '0';
		try {
			$first->release();
			$this->fail( 'A failed advisory-lock release must be surfaced.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'Could not confirm release', $exception->getMessage() );
		}

		$this->release_result = '1';
		$second = new CryptoMaintenanceLock();
		$second->acquire();
		$second->release();

		$this->assertCount( 4, $this->queries );
		$this->assertStringContainsString( 'GET_LOCK(', $this->queries[2], 'The process reentrancy guard must be cleared even when RELEASE_LOCK fails.' );
		$this->assertStringContainsString( 'RELEASE_LOCK(', $this->queries[3] );
	}

	private function lock_name_from_prefix(): string {
		return 'wpdsgvo_hdrmig_' . substr( hash( 'sha256', 'wp_' ), 0, 48 );
	}

	private function extract_lock_name( string $query ): string {
		if ( 1 !== preg_match( "/(?:GET|RELEASE)_LOCK\\('([^']+)'/", $query, $matches ) ) {
			$this->fail( 'Expected a quoted maintenance lock name in the query.' );
		}
		return $matches[1];
	}
}
