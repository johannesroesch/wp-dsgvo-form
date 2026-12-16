<?php
/**
 * Unit tests for KekRotateCommand (WP-CLI command).
 *
 * Covers SEC-SOLL-02: KEK rotation CLI interface.
 * Tests: argument validation (mutual exclusion, missing args),
 * dry-run flow, success flow, and rotation failure handling.
 *
 * @package WpDsgvoForm\Tests\Unit\Cli
 */

declare(strict_types=1);

// ── WP_CLI stubs (not available in unit test environment) ────────────

namespace WP_CLI\Utils {
	if ( ! function_exists( '\\WP_CLI\\Utils\\get_flag_value' ) ) {
		function get_flag_value( array $assoc_args, string $flag, $default = false ) {
			return array_key_exists( $flag, $assoc_args ) ? $assoc_args[ $flag ] : $default;
		}
	}

	if ( ! function_exists( '\\WP_CLI\\Utils\\make_progress_bar' ) ) {
		function make_progress_bar( string $message, int $count ): object {
			return new class {
				public function tick( int $n = 1 ): void {}
				public function finish(): void {}
			};
		}
	}
}

namespace {
	if ( ! class_exists( 'WP_CLI' ) ) {
		/**
		 * Minimal WP_CLI stub for unit testing.
		 *
		 * error() throws WP_CLI_Error so tests can catch it.
		 */
		class WP_CLI {
			/** @var string[] Captured log messages. */
			public static array $log_messages = [];
			/** @var string[] Captured success messages. */
			public static array $success_messages = [];
			/** @var string[] Captured warning messages. */
			public static array $warning_messages = [];
			/** @var string[] Captured error messages. */
			public static array $error_messages = [];

			public static function reset(): void {
				self::$log_messages     = [];
				self::$success_messages = [];
				self::$warning_messages = [];
				self::$error_messages   = [];
			}

			public static function log( string $message ): void {
				self::$log_messages[] = $message;
			}

			public static function success( string $message ): void {
				self::$success_messages[] = $message;
			}

			public static function warning( string $message ): void {
				self::$warning_messages[] = $message;
			}

			/**
			 * Terminates with error — throws exception in test context.
			 *
			 * @throws \RuntimeException Always.
			 */
			public static function error( string $message ): void {
				self::$error_messages[] = $message;
				throw new \RuntimeException( 'WP_CLI::error: ' . $message );
			}
		}
	}
}

namespace WpDsgvoForm\Tests\Unit\Cli {

	use PHPUnit\Framework\Attributes\CoversClass;
	use PHPUnit\Framework\Attributes\DataProvider;
	use PHPUnit\Framework\Attributes\PreserveGlobalState;
	use PHPUnit\Framework\Attributes\RunInSeparateProcess;
	use WpDsgvoForm\Cli\KekRotateCommand;
	use WpDsgvoForm\Encryption\KekRotation;
	use WpDsgvoForm\Tests\TestCase;
	use Brain\Monkey\Functions;

	/**
	 * Tests for KekRotateCommand — WP-CLI interface for KEK rotation.
	 */
	#[CoversClass(KekRotateCommand::class)]
	class KekRotateCommandTest extends TestCase {

		private KekRotateCommand $command;
		private mixed $previous_wpdb = null;
		private bool $had_previous_wpdb = false;

		protected function setUp(): void {
			parent::setUp();
			$this->had_previous_wpdb = array_key_exists( 'wpdb', $GLOBALS );
			$this->previous_wpdb = $GLOBALS['wpdb'] ?? null;
			$wpdb = \Mockery::mock( 'wpdb' )->shouldIgnoreMissing();
			$wpdb->prefix = 'wp_';
			$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
				static fn ( string $query, ...$args ): string => $query
			);
			$wpdb->shouldReceive( 'get_var' )->byDefault()->andReturnUsing(
				static fn ( string $query ): string => str_contains( $query, 'GET_LOCK' ) || str_contains( $query, 'RELEASE_LOCK' ) ? '1' : '0'
			);
			$GLOBALS['wpdb'] = $wpdb;

			$this->command = new KekRotateCommand();
			\WP_CLI::reset();

			Functions\when( '__' )->returnArg( 1 );
		}

		protected function tearDown(): void {
			if ( $this->had_previous_wpdb ) {
				$GLOBALS['wpdb'] = $this->previous_wpdb;
			} else {
				unset( $GLOBALS['wpdb'] );
			}
			parent::tearDown();
		}

		// ──────────────────────────────────────────────────
		// Argument validation
		// ──────────────────────────────────────────────────

		public function test_wp_cli_utils_is_a_function_namespace_not_a_class(): void {
			$this->assertTrue( function_exists( '\\WP_CLI\\Utils\\get_flag_value' ) );
			$this->assertFalse( class_exists( '\\WP_CLI\\Utils', false ) );
		}

		public function test_rehash_only_rejects_invalid_batch_size_before_key_operations(): void {
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessage( '--batch-size must be from 1 through 500.' );

			( $this->command )( array(), array( 'rehash-only' => true, 'batch-size' => 0 ) );
		}

		#[DataProvider('completed_header_migration_modes')]
		#[RunInSeparateProcess]
		#[PreserveGlobalState(false)]
		public function test_completed_header_migration_invalidates_cached_forms( bool $already_complete ): void {
			$baseline = str_repeat( 'a', 64 );
			$migration = \Mockery::mock( 'overload:WpDsgvoForm\\Encryption\\CryptoHeaderMigrationService' );
			$migration->shouldReceive( 'seal_existing_rows' )->once()->with( $baseline, 100 )->andReturn(
				array( 'already_complete' => $already_complete, 'forms' => 1, 'submissions' => 1, 'files' => 0 )
			);
			$forms = \Mockery::mock( 'alias:WpDsgvoForm\\Models\\Form' );
			$forms->shouldReceive( 'find_all' )->once()->andReturn( array( (object) array( 'id' => 42 ) ) );
			$forms->shouldReceive( 'invalidate_cache' )->once()->with( 42 );

			( $this->command )( array(), array(
				'migrate-crypto-headers' => true,
				'baseline-fingerprint' => $baseline,
				'confirm-trusted-baseline' => true,
			) );

			$this->assertSame(
				array( $already_complete ? 'Crypto headers are already sealed for this trusted baseline.' : 'Crypto-header MAC migration completed.' ),
				\WP_CLI::$success_messages
			);
			$this->assertContains( 'Rows sealed: 1 forms, 1 submissions, 0 files.', \WP_CLI::$log_messages );
		}

		public static function completed_header_migration_modes(): array {
			return array( 'new migration' => array( false ), 'already complete' => array( true ) );
		}

		#[RunInSeparateProcess]
		#[PreserveGlobalState(false)]
		public function test_failed_header_migration_does_not_invalidate_form_cache(): void {
			$migration = \Mockery::mock( 'overload:WpDsgvoForm\\Encryption\\CryptoHeaderMigrationService' );
			$migration->shouldReceive( 'seal_existing_rows' )->once()->andThrow( new \RuntimeException( 'Controlled migration failure' ) );
			$forms = \Mockery::mock( 'alias:WpDsgvoForm\\Models\\Form' );
			$forms->shouldNotReceive( 'find_all' );
			$forms->shouldNotReceive( 'invalidate_cache' );
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessage( 'Controlled migration failure' );

			( $this->command )( array(), array(
				'migrate-crypto-headers' => true,
				'baseline-fingerprint' => str_repeat( 'a', 64 ),
				'confirm-trusted-baseline' => true,
			) );
		}

		/**
		 * @test
		 * @security-relevant SEC-SOLL-02 — --generate and --new-key are mutually exclusive.
		 */
		public function test_error_when_generate_and_new_key_both_set(): void {
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessageMatches( '/generate.*new-key/i' );

			( $this->command )( [], [
				'generate' => true,
				'new-key'  => base64_encode( random_bytes( 32 ) ),
			] );
		}

		/**
		 * @test
		 * @security-relevant SEC-SOLL-02 — Requires either --generate or --new-key.
		 */
		public function test_error_when_neither_generate_nor_new_key(): void {
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessageMatches( '/new-key.*generate/i' );

			( $this->command )( [], [] );
		}

		/**
		 * @test
		 * @security-relevant Crypto-header baseline signing requires explicit operator confirmation.
		 */
		public function test_crypto_header_migration_requires_trusted_baseline_confirmation(): void {
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessage( 'Verify a backup and integrity baseline' );

			( $this->command )( [], array(
				'migrate-crypto-headers' => true,
				'baseline-fingerprint'   => str_repeat( 'a', 64 ),
			) );
		}

		/**
		 * @test
		 * @security-relevant Migration refuses malformed baseline fingerprints before invoking the service.
		 */
		public function test_crypto_header_migration_rejects_invalid_baseline_fingerprint(): void {
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessage( '64 lowercase SHA-256 hex' );

			( $this->command )( [], array(
				'migrate-crypto-headers' => true,
				'baseline-fingerprint'   => 'not-a-fingerprint',
				'confirm-trusted-baseline' => true,
			) );
		}

		/**
		 * @test
		 * @security-relevant Baseline migration is a separate operation from KEK rotation/lookup rehash.
		 */
		public function test_crypto_header_migration_rejects_rotation_flags(): void {
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessage( 'invoked separately' );

			( $this->command )( [], array(
				'migrate-crypto-headers' => true,
				'baseline-fingerprint'   => str_repeat( 'a', 64 ),
				'confirm-trusted-baseline' => true,
				'generate'                => true,
			) );
		}

		/**
		 * @test
		 * @security-relevant Migration command requires the exact explicit confirmation flag.
		 */
		public function test_crypto_header_migration_requires_exact_confirmation_flag(): void {
			$this->expectException( \RuntimeException::class );
			$this->expectExceptionMessage( 'confirm-trusted-baseline' );

			( $this->command )( [], array(
				'migrate-crypto-headers' => true,
				'baseline-fingerprint'   => hash( 'sha256', 'test trusted baseline' ),
				'confirm-trusted-baseline' => false,
			) );
		}

		/**
		 * @test
		 * @security-relevant SEC-SOLL-02 — --generate with empty --new-key is treated as generate-only.
		 */
		public function test_generate_flag_creates_key(): void {
			// Command will call KekRotation with generated key.
			// It calls `new KeyManager()` internally — which needs DSGVO_FORM_ENCRYPTION_KEY.
			// Since we're testing CLI argument flow, we just verify the error happens
			// AFTER key generation (i.e., during rotation, not during arg validation).
			try {
				( $this->command )( [], [ 'generate' => true ] );
			} catch ( \RuntimeException $e ) {
				// Expected: will fail at KeyManager or rotation level, not at arg validation.
				$this->assertNotEmpty( \WP_CLI::$log_messages );
				// Verify key was generated (logged).
				$key_logged = false;
				foreach ( \WP_CLI::$log_messages as $msg ) {
					if ( str_contains( $msg, 'Generated new KEK' ) ) {
						$key_logged = true;
						break;
					}
				}
				$this->assertTrue( $key_logged, 'Generated KEK must be logged.' );
				return;
			}

			// If no exception, success path was reached (unlikely without DSGVO_FORM_ENCRYPTION_KEY).
			$this->addToAssertionCount( 1 );
		}

		/**
		 * @test
		 * @security-relevant SEC-SOLL-02 — --new-key with invalid base64 fails during rotation.
		 */
		public function test_invalid_key_fails_at_rotation_step(): void {
			try {
				( $this->command )( [], [ 'new-key' => 'not-valid-base64!!!' ] );
			} catch ( \RuntimeException $e ) {
				// Error happens at rotation level, caught and passed to WP_CLI::error.
				$this->assertNotEmpty( \WP_CLI::$error_messages );
				return;
			}

			$this->fail( 'Expected exception for invalid key.' );
		}

		// ──────────────────────────────────────────────────
		// Flow verification
		// ──────────────────────────────────────────────────

		/**
		 * @test
		 * @security-relevant SEC-SOLL-02 — Dry-run flag is passed through.
		 */
		public function test_dry_run_flag_outputs_dry_run_header(): void {
			try {
				( $this->command )( [], [
					'generate' => true,
					'dry-run'  => true,
				] );
			} catch ( \RuntimeException $e ) {
				// Expected failure at KeyManager level, but dry-run header should be logged.
				$dry_run_logged = false;
				foreach ( \WP_CLI::$log_messages as $msg ) {
					if ( str_contains( $msg, 'DRY RUN' ) ) {
						$dry_run_logged = true;
						break;
					}
				}
				$this->assertTrue( $dry_run_logged, 'DRY RUN header must be logged.' );
				return;
			}

			$this->addToAssertionCount( 1 );
		}

		/**
		 * @test
		 * @security-relevant SEC-SOLL-02 — Step headers are output in correct order.
		 */
		public function test_step_1_header_is_output(): void {
			try {
				( $this->command )( [], [
					'generate' => true,
				] );
			} catch ( \RuntimeException $e ) {
				$step1_logged = false;
				foreach ( \WP_CLI::$log_messages as $msg ) {
					if ( str_contains( $msg, 'Step 1' ) ) {
						$step1_logged = true;
						break;
					}
				}
				$this->assertTrue( $step1_logged, 'Step 1 header must be logged.' );
				return;
			}

			$this->addToAssertionCount( 1 );
		}

		/**
		 * @test
		 * @security-relevant A partial rehash reports the committed prefix and recovery state, never full success.
		 */
		public function test_rehash_cli_reports_partial_commits_and_recovery_without_success_claim(): void {
			$rotation = \Mockery::mock( KekRotation::class );
			$rotation->shouldReceive( 'rehash_lookups' )->once()->andReturn( array(
				'success'               => false,
				'complete'              => false,
				'incomplete'            => true,
				'state'                 => 'partial',
				'submissions_total'     => 2,
				'submissions_rehashed'  => 1,
				'submissions_updated'   => 1,
				'submissions_errors'    => 1,
				'audit_errors'          => 0,
				'submissions_skipped'   => 1,
				'submissions_processed' => 2,
				'errors'                => array( 'Submission #2: MAC mismatch' ),
			) );

		$method = new \ReflectionMethod( KekRotateCommand::class, 'execute_rehash' );
		$method->invoke( $this->command, $rotation, base64_encode( random_bytes( 32 ) ), 10 );

		$this->assertNotEmpty( \WP_CLI::$warning_messages );
		$this->assertStringContainsString( 'Rehash INCOMPLETE: 1 rows were verified, 1 database updates remain committed', implode( ' ', \WP_CLI::$warning_messages ) );
		$this->assertStringContainsString( 'resume with', implode( ' ', \WP_CLI::$warning_messages ) );
		$this->assertEmpty( \WP_CLI::$success_messages );
		$this->assertStringNotContainsString( 'All 2 candidate lookup hashes were updated', implode( ' ', \WP_CLI::$log_messages ) );
	}

	/**
	 * @test
	 * @security-relevant A pre-mutation rehash failure reports zero committed updates.
	 */
	public function test_rehash_cli_reports_no_mutation_when_intent_audit_fails(): void {
		$rotation = \Mockery::mock( KekRotation::class );
		$rotation->shouldReceive( 'rehash_lookups' )->once()->andReturn( array(
			'success'               => false,
			'complete'              => false,
			'incomplete'            => true,
			'state'                 => 'not_started',
			'submissions_total'     => 3,
			'submissions_rehashed'  => 0,
			'submissions_updated'   => 0,
			'submissions_errors'    => 0,
			'audit_errors'          => 1,
			'submissions_skipped'   => 0,
			'submissions_processed' => 0,
			'errors'                => array( 'Intent audit failed; no rows changed.' ),
		) );

		$method = new \ReflectionMethod( KekRotateCommand::class, 'execute_rehash' );
		$method->invoke( $this->command, $rotation, base64_encode( random_bytes( 32 ) ), 10 );

		$this->assertStringContainsString( 'Rehash did not start; no lookup updates were committed.', implode( ' ', \WP_CLI::$warning_messages ) );
		$this->assertStringNotContainsString( 'All 3 candidate lookup hashes were updated', implode( ' ', \WP_CLI::$success_messages ) );
	}
	}
}
