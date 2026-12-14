<?php
/**
 * Serializes crypto-header maintenance operations for one WordPress install.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

/**
 * Non-blocking MySQL advisory lock shared by rotation, rehash, and migration.
 */
final class CryptoMaintenanceLock {

	private static bool $held_in_process = false;
	private bool $acquired               = false;
	private string $name;

	public function __construct() {
		global $wpdb;
		$this->name = 'wpdsgvo_hdrmig_' . substr( hash( 'sha256', $wpdb->prefix ), 0, 48 );
	}

	/**
	 * Acquires the installation-wide lock without waiting, avoiding CLI/request deadlocks.
	 *
	 * @throws \RuntimeException If another operation holds the lock or re-entry is attempted.
	 */
	public function acquire(): void {
		if ( $this->acquired || self::$held_in_process ) {
			throw new \RuntimeException( 'Crypto maintenance lock is already held by this process.' );
		}

		global $wpdb;
		$result = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $this->name ) );
		if ( '1' !== (string) $result ) {
			throw new \RuntimeException( 'Another crypto maintenance operation is already running, or the database lock is unavailable.' );
		}

		$this->acquired        = true;
		self::$held_in_process = true;
	}

	/**
	 * Releases the advisory lock; callers must invoke this from finally blocks.
	 *
	 * @throws \RuntimeException If the database does not confirm lock release.
	 */
	public function release(): void {
		if ( ! $this->acquired ) {
			return;
		}

		global $wpdb;
		try {
			$result = $wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $this->name ) );
			if ( '1' !== (string) $result ) {
				throw new \RuntimeException( 'Could not confirm release of the crypto maintenance lock.' );
			}
		} finally {
			$this->acquired        = false;
			self::$held_in_process = false;
		}
	}
}
