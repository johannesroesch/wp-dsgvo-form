<?php
/**
 * Raised when an unsealed legacy crypto row requires the authenticated migration.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

/**
 * Signals that legacy-version data has no valid authenticated migration guard.
 */
final class CryptoHeaderMigrationRequired extends \RuntimeException {

	public const ERROR_CODE = 'crypto_header_migration';
}
