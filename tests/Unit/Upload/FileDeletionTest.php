<?php
/**
 * Filesystem safety tests for deletion paths. Fixtures are confined to a fresh
 * temporary directory created for each test.
 *
 * @package WpDsgvoForm\Tests\Unit\Upload
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Upload;

use Brain\Monkey\Functions;
use Mockery;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Tests\TestCase;
use WpDsgvoForm\Upload\FileHandler;

class FileDeletionTest extends TestCase {

	private string $temp_root;
	private string $upload_base;
	private FileHandler $handler;

	protected function setUp(): void {
		parent::setUp();
		$this->temp_root  = sys_get_temp_dir() . '/wpdsgvo-file-delete-' . bin2hex( random_bytes( 8 ) );
		$this->upload_base = $this->temp_root . '/dsgvo-form-files';
		mkdir( $this->upload_base, 0700, true );

		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => $this->temp_root ) );
		Functions\when( 'wp_delete_file' )->alias(
			static function ( string $path ): void {
				if ( is_link( $path ) || is_file( $path ) ) {
					unlink( $path );
				}
			}
		);

		$encryption  = new EncryptionService( Mockery::mock( KeyManager::class ) );
		$this->handler = new FileHandler( $encryption );
	}

	protected function tearDown(): void {
		$this->remove_tree( $this->temp_root );
		parent::tearDown();
	}

	public function test_delete_removes_file_inside_approved_temporary_storage(): void {
		$directory = $this->upload_base . '/form-1';
		mkdir( $directory );
		$file = $directory . '/encrypted.enc';
		file_put_contents( $file, 'test-only ciphertext' );
		// Keep the directory non-empty so the handler does not need WP_Filesystem.
		file_put_contents( $directory . '/keep.txt', 'fixture' );

		$this->assertTrue( $this->handler->delete_file( 'form-1/encrypted.enc' ) );
		$this->assertFileDoesNotExist( $file );
	}

	public function test_delete_treats_missing_file_as_successful_retry(): void {
		$this->assertTrue( $this->handler->delete_file( 'form-1/already-removed.enc' ) );
	}

	/** @dataProvider unsafe_paths */
	public function test_delete_rejects_traversal_and_external_paths( string $path ): void {
		$this->expectException( \RuntimeException::class );
		$this->handler->delete_file( $path );
	}

	public static function unsafe_paths(): array {
		return array(
			'traversal segment' => array( '../outside.enc' ),
			'absolute path'     => array( '/outside/file.enc' ),
			'windows path'      => array( 'C:\\outside\\file.enc' ),
		);
	}

	public function test_delete_rejects_symlink_and_does_not_remove_its_target(): void {
		$outside_dir = $this->temp_root . '/outside';
		mkdir( $outside_dir );
		$outside_file = $outside_dir . '/sensitive-fixture.enc';
		file_put_contents( $outside_file, 'must remain untouched' );
		$link = $this->upload_base . '/linked-dir';
		$this->assertTrue( symlink( $outside_dir, $link ) );

		try {
			$this->handler->delete_file( 'linked-dir/sensitive-fixture.enc' );
			$this->fail( 'A path crossing a symbolic link must be rejected.' );
		} catch ( \RuntimeException $exception ) {
			$this->assertStringContainsString( 'symbolic link', $exception->getMessage() );
		}

		$this->assertFileExists( $outside_file );
		$this->assertSame( 'must remain untouched', file_get_contents( $outside_file ) );
	}

	private function remove_tree( string $path ): void {
		if ( is_link( $path ) || is_file( $path ) ) {
			unlink( $path );
			return;
		}
		if ( ! is_dir( $path ) ) {
			return;
		}
		foreach ( scandir( $path ) ?: array() as $entry ) {
			if ( '.' !== $entry && '..' !== $entry ) {
				$this->remove_tree( $path . '/' . $entry );
			}
		}
		rmdir( $path );
	}
}
