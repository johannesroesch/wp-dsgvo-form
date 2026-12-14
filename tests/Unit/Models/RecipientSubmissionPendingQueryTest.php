<?php
/**
 * Recipient-list query guards for child and parent pending deletions.
 *
 * @package WpDsgvoForm\Tests\Unit\Models
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Models;

use Mockery;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Tests\TestCase;

class RecipientSubmissionPendingQueryTest extends TestCase {

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	public function test_single_form_unread_list_filters_pending_child_and_parent(): void {
		$wpdb = $this->make_wpdb();
		$wpdb->shouldReceive( 'get_results' )->once()->withArgs(
			fn ( string $sql ): bool => $this->has_pending_and_unread_guards( $sql )
		)->andReturn( array() );

		$this->assertSame( array(), Submission::find_by_form_id( 17, 1, 20, false ) );
	}

	public function test_single_form_unread_count_filters_pending_child_and_parent(): void {
		$wpdb = $this->make_wpdb();
		$wpdb->shouldReceive( 'get_var' )->once()->withArgs(
			fn ( string $sql ): bool => $this->has_pending_and_unread_guards( $sql ) && str_contains( $sql, 'COUNT(*)' )
		)->andReturn( '0' );

		$this->assertSame( 0, Submission::count_by_form_id( 17, false ) );
	}

	public function test_recipient_multi_form_unread_list_filters_pending_child_and_parent(): void {
		$wpdb = $this->make_wpdb();
		$wpdb->shouldReceive( 'get_results' )->once()->withArgs(
			fn ( string $sql ): bool => $this->has_pending_and_unread_guards( $sql )
				&& str_contains( $sql, 'form_id IN' )
				&& str_contains( $sql, 'LIMIT' )
				&& str_contains( $sql, 'OFFSET' )
		)->andReturn( array() );

		$this->assertSame( array(), Submission::find_by_form_ids( array( 17, 23 ), 1, 20, false ) );
	}

	public function test_recipient_multi_form_unread_count_filters_pending_child_and_parent(): void {
		$wpdb = $this->make_wpdb();
		$wpdb->shouldReceive( 'get_var' )->once()->withArgs(
			fn ( string $sql ): bool => $this->has_pending_and_unread_guards( $sql )
				&& str_contains( $sql, 'form_id IN' )
				&& str_contains( $sql, 'COUNT(*)' )
		)->andReturn( '0' );

		$this->assertSame( 0, Submission::count_by_form_ids( array( 17, 23 ), false ) );
	}

	private function has_pending_and_unread_guards( string $sql ): bool {
		$has_forms_join = str_contains( $sql, 'JOIN `wp_dsgvo_forms`' );
		$has_child_flag = (bool) preg_match( '/s\.deletion_pending\s*=\s*[\'\"]?0[\'\"]?/', $sql );
		$has_form_flag  = (bool) preg_match( '/f\.deletion_pending\s*=\s*[\'\"]?0[\'\"]?/', $sql );
		$has_unread     = (bool) preg_match( '/is_read\s*=\s*[\'\"]?0[\'\"]?/', $sql );

		return $has_forms_join && $has_child_flag && $has_form_flag && $has_unread;
	}

	private function make_wpdb(): object {
		$wpdb         = Mockery::mock( 'wpdb' );
		$wpdb->prefix = 'wp_';
		$wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static function ( string $sql, ...$args ): string {
				$values = array_map( static fn ( $value ) => is_int( $value ) ? (string) $value : "'" . (string) $value . "'", $args );
				return vsprintf( str_replace( array( '%d', '%s' ), '%s', $sql ), $values );
			}
		);
		$GLOBALS['wpdb'] = $wpdb;
		return $wpdb;
	}
}
