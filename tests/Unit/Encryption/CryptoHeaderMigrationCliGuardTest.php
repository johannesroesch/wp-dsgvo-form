<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Encryption\CryptoAuthenticator;
use WpDsgvoForm\Encryption\CryptoHeaderMigrationService;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Tests\TestCase;
use Mockery;

#[CoversClass(CryptoHeaderMigrationService::class)]
class CryptoHeaderMigrationCliGuardTest extends TestCase {

	#[RunInSeparateProcess]
	#[PreserveGlobalState(false)]
	public function test_migration_api_rejects_non_cli_invocation_before_database_access(): void {
		if ( ! defined( 'WP_CLI' ) ) {
			define( 'WP_CLI', false );
		}
		$this->assertFalse( WP_CLI );

		$key_manager = Mockery::mock( KeyManager::class );
		$migration = new CryptoHeaderMigrationService(
			$key_manager,
			new CryptoAuthenticator( $key_manager ),
			Mockery::mock( AuditLogger::class )
		);

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'available only through an explicitly invoked WP-CLI maintenance command' );
		$migration->seal_existing_rows( hash( 'sha256', 'non-cli baseline fixture' ), 10 );
	}
}
