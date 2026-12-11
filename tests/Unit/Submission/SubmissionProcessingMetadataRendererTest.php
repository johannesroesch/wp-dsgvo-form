<?php
/**
 * Tests for shared submission processing metadata rendering.
 *
 * @package WpDsgvoForm\Tests\Unit\Submission
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Submission;

use Brain\Monkey\Functions;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Submission\SubmissionProcessingMetadataRenderer;
use WpDsgvoForm\Tests\TestCase;

/**
 * The shared renderer preserves both contexts while rendering one safe metadata row.
 */
class SubmissionProcessingMetadataRendererTest extends TestCase {

	/**
	 * @test
	 * @dataProvider renderer_contexts
	 *
	 * @param string $context          Renderer context.
	 * @param bool   $has_recipient_style Whether recipient row styling is present.
	 */
	public function test_processed_metadata_has_scoped_header_and_safe_localized_values( string $context, bool $has_recipient_style ): void {
		$submission               = $this->make_submission( 17, '2026-12-11 09:30:00' );
		$localized_timestamp      = null;
		Functions\when( 'esc_html' )->alias( static fn ( $text ): string => htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' ) );
		Functions\when( 'esc_html_e' )->alias(
			static function ( string $text ): void {
				echo htmlspecialchars( $text, ENT_QUOTES, 'UTF-8' );
			}
		);
		Functions\when( '__' )->returnArg();
		Functions\expect( 'get_userdata' )
			->once()
			->with( 17 )
			->andReturn( (object) array( 'display_name' => 'Ava <img src=x onerror=alert(1)>' ) );
		Functions\when( 'get_option' )->alias( static fn ( string $key ): string => 'date_format' === $key ? 'd.m.Y' : 'H:i' );
		Functions\expect( 'get_date_from_gmt' )
			->once()
			->with( '2026-12-11 09:30:00', 'd.m.Y H:i' )
			->andReturnUsing(
				static function ( string $utc, string $format ) use ( &$localized_timestamp ): string {
					$localized_timestamp = array( $utc, $format );
					return '11.12.2026 10:30';
				}
			);

		$output = $this->render_row( $context, $submission );

		$this->assertMatchesRegularExpression( '/<th\b[^>]*\bscope="row"[^>]*>\s*Bearbeitet\s*<\/th>/', $output );
		$this->assertStringContainsString( 'Ava &lt;img src=x onerror=alert(1)&gt;', $output );
		$this->assertStringNotContainsString( '<img src=x', $output );
		$this->assertStringContainsString( '11.12.2026 10:30', $output );
		$this->assertIsArray( $localized_timestamp );
		$this->assertSame( '2026-12-11 09:30:00', $localized_timestamp[0] );
		$this->assertSame( 'd.m.Y H:i', $localized_timestamp[1] );

		if ( $has_recipient_style ) {
			$this->assertStringContainsString( 'border-bottom:1px solid #eee', $output );
		} else {
			$this->assertStringNotContainsString( 'border-bottom:1px solid #eee', $output );
		}
	}

	/**
	 * @return array<string, array{string, bool}>
	 */
	public static function renderer_contexts(): array {
		return array(
			'admin metadata row'     => array( 'admin', false ),
			'recipient metadata row' => array( 'recipient', true ),
		);
	}

	/**
	 * @test
	 * @dataProvider fallback_actor_contexts
	 *
	 * @param string $context         Renderer context.
	 * @param bool   $user_exists     Whether get_userdata returns a user object.
	 * @param string $display_name    User display name.
	 */
	public function test_missing_or_empty_user_name_uses_existing_id_fallback( string $context, bool $user_exists, string $display_name ): void {
		$submission = $this->make_submission( 17, '2026-12-11 09:30:00' );
		$user       = $user_exists ? (object) array( 'display_name' => $display_name ) : null;
		Functions\when( 'esc_html' )->returnArg();
		Functions\when( 'esc_html_e' )->alias( static function ( string $text ): void { echo $text; } );
		Functions\when( '__' )->returnArg();
		Functions\expect( 'get_userdata' )->once()->with( 17 )->andReturn( $user );
		Functions\when( 'get_option' )->alias( static fn ( string $key ): string => 'date_format' === $key ? 'd.m.Y' : 'H:i' );
		Functions\expect( 'get_date_from_gmt' )
			->once()
			->with( '2026-12-11 09:30:00', 'd.m.Y H:i' )
			->andReturn( '11.12.2026 10:30' );

		$output = $this->render_row( $context, $submission );

		$this->assertStringContainsString( 'Benutzer #17', $output );
		$this->assertStringContainsString( '11.12.2026 10:30', $output );
	}

	/**
	 * @return array<string, array{string, bool, string}>
	 */
	public static function fallback_actor_contexts(): array {
		return array(
			'admin deleted user'       => array( 'admin', false, '' ),
			'admin empty display name' => array( 'admin', true, '' ),
			'recipient deleted user'   => array( 'recipient', false, '' ),
			'recipient empty name'     => array( 'recipient', true, '' ),
		);
	}

	/**
	 * @test
	 * @dataProvider empty_marker_contexts
	 *
	 * @param string     $context      Renderer context.
	 * @param int|null   $processed_by Marker actor.
	 * @param string|null $processed_at Marker time.
	 */
	public function test_empty_or_partial_marker_renders_no_row( string $context, ?int $processed_by, ?string $processed_at ): void {
		$submission = $this->make_submission( $processed_by, $processed_at );
		Functions\expect( 'get_userdata' )->never();
		Functions\expect( 'get_date_from_gmt' )->never();

		$this->assertSame( '', $this->render_row( $context, $submission ) );
	}

	/**
	 * @return array<string, array{string, int|null, string|null}>
	 */
	public static function empty_marker_contexts(): array {
		return array(
			'admin empty'                 => array( 'admin', null, null ),
			'admin actor only'            => array( 'admin', 17, null ),
			'admin invalid actor'         => array( 'admin', 0, '2026-12-11 09:30:00' ),
			'admin timestamp only'        => array( 'admin', null, '2026-12-11 09:30:00' ),
			'recipient empty'             => array( 'recipient', null, null ),
			'recipient actor only'        => array( 'recipient', 17, null ),
			'recipient empty timestamp'   => array( 'recipient', 17, '' ),
			'recipient timestamp only'    => array( 'recipient', null, '2026-12-11 09:30:00' ),
		);
	}

	private function make_submission( ?int $processed_by, ?string $processed_at ): Submission {
		$submission                 = new Submission();
		$submission->processed_by   = $processed_by;
		$submission->processed_at   = $processed_at;
		return $submission;
	}

	private function render_row( string $context, Submission $submission ): string {
		$renderer = new SubmissionProcessingMetadataRenderer();
		ob_start();
		try {
			if ( 'admin' === $context ) {
				$renderer->render_admin_row( $submission );
			} elseif ( 'recipient' === $context ) {
				$renderer->render_recipient_row( $submission );
			} else {
				throw new \InvalidArgumentException( 'Unknown metadata renderer context.' );
			}

			return (string) ob_get_clean();
		} catch ( \Throwable $error ) {
			ob_end_clean();
			throw $error;
		}
	}
}
