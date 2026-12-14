<?php
declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Encryption;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use WpDsgvoForm\Encryption\CryptoContext;
use WpDsgvoForm\Tests\TestCase;

#[CoversClass(CryptoContext::class)]
class CryptoContextTest extends TestCase {

	public static function valid_contexts(): array {
		return array(
			'form wrapper legacy' => array( 'form_dek_wrapper', array( 17, 0 ), '' ),
			'form wrapper v1' => array( 'form_dek_wrapper', array( 17, 1 ), "wpdsgvo\0form-dek-wrapper\0v1\0" . '17' ),
			'submission legacy' => array( 'submission', array( 17, 23, 0 ), '' ),
			'submission v1' => array( 'submission', array( 17, 23, 1 ), "wpdsgvo\0submission\0v1\0" . '17' . "\0" . '23' ),
			'file content legacy' => array( 'file_content', array( 17, 23, 31, 41, 0 ), '' ),
			'file content v1' => array( 'file_content', array( 17, 23, 31, 41, 1 ), "wpdsgvo\0file-content\0v1\0" . '17' . "\0" . '23' . "\0" . '31' . "\0" . '41' ),
			'file key wrapper legacy' => array( 'file_dek_wrapper', array( 17, 23, 31, 41, 0 ), '' ),
			'file key wrapper v1' => array( 'file_dek_wrapper', array( 17, 23, 31, 41, 1 ), "wpdsgvo\0file-dek-wrapper\0v1\0" . '17' . "\0" . '23' . "\0" . '31' . "\0" . '41' ),
		);
	}

	#[DataProvider( 'valid_contexts' )]
	public function test_contexts_are_versioned_and_domain_separated( string $method, array $arguments, string $expected ): void {
		$this->assertSame( $expected, CryptoContext::$method( ...$arguments ) );
	}

	public static function unsupported_versions(): array {
		return array(
			'form wrapper' => array( 'form_dek_wrapper', array( 1, 2 ) ),
			'submission' => array( 'submission', array( 1, 2, 2 ) ),
			'file content' => array( 'file_content', array( 1, 2, 3, 4, 2 ) ),
			'file wrapper' => array( 'file_dek_wrapper', array( 1, 2, 3, 4, 2 ) ),
		);
	}

	#[DataProvider( 'unsupported_versions' )]
	public function test_unknown_versions_are_rejected( string $method, array $arguments ): void {
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Unsupported crypto version.' );
		CryptoContext::$method( ...$arguments );
	}

	public static function invalid_identifiers(): array {
		return array(
			'form ID' => array( 'form_dek_wrapper', array( 0, 1 ), 'Form' ),
			'submission form ID' => array( 'submission', array( 0, 2, 1 ), 'Form' ),
			'submission ID' => array( 'submission', array( 1, 0, 1 ), 'Submission' ),
			'file form ID' => array( 'file_content', array( 0, 2, 3, 4, 1 ), 'Form' ),
			'file submission ID' => array( 'file_content', array( 1, 0, 3, 4, 1 ), 'Submission' ),
			'file-row ID' => array( 'file_content', array( 1, 2, 0, 4, 1 ), 'File' ),
			'field ID' => array( 'file_dek_wrapper', array( 1, 2, 3, 0, 1 ), 'Field' ),
		);
	}

	#[DataProvider( 'invalid_identifiers' )]
	public function test_nonpositive_row_identifiers_are_rejected( string $method, array $arguments, string $identifier ): void {
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( $identifier . ' ID must be positive' );
		CryptoContext::$method( ...$arguments );
	}
}
