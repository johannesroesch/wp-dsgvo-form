<?php
/**
 * WP-CLI command for KEK (Key Encryption Key) rotation.
 *
 * Provides a command-line interface for the KEK rotation mechanism
 * as described in SEC-ENC-15 (incident response procedure).
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Cli;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Encryption\CryptoAuthenticator;
use WpDsgvoForm\Encryption\CryptoHeaderMigrationService;
use WpDsgvoForm\Encryption\KekRotation;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Models\Form;

/**
 * Manages DSGVO form encryption keys.
 *
 * ## EXAMPLES
 *
 *     # Preview rotation with auto-generated key
 *     wp dsgvo-form rotate-kek --generate --dry-run
 *
 *     # Rotate with a specific new key
 *     wp dsgvo-form rotate-kek --new-key=<base64>
 *
 *     # Rotate and rehash email lookup hashes
 *     wp dsgvo-form rotate-kek --new-key=<base64> --rehash-lookups
 *
 * @security-critical SEC-SOLL-02 — KEK rotation via CLI
 */
class KekRotateCommand {

	/**
	 * Rotate the KEK and re-encrypt all form DEKs.
	 *
	 * Re-wraps all form Data Encryption Keys (DEKs) from the old KEK
	 * (read from DSGVO_FORM_ENCRYPTION_KEY constant) to a new KEK.
	 * Submissions and files remain unchanged — only the DEK wrapping changes.
	 *
	 * IMPORTANT: After rotation, update wp-config.php with the new key.
	 * Until updated, the plugin will use the old key and decryption will fail.
	 *
	 * ## OPTIONS
	 *
	 * [--new-key=<base64>]
	 * : The new base64-encoded 256-bit encryption key.
	 *
	 * [--generate]
	 * : Auto-generate a cryptographically secure random key.
	 *
	 * [--dry-run]
	 * : Validate all DEKs can be rotated without writing changes.
	 *
	 * [--rehash-lookups]
	 * : Also re-compute email_lookup_hash values (required for data subject search).
	 *   The HMAC key is derived from the KEK, so changing the KEK invalidates
	 *   existing lookup hashes. This decrypts all submissions to extract emails.
	 *
	 * [--rehash-only]
	 * : Resume lookup rehash after KEK rotation without attempting another rotation.
	 *   Uses the currently configured KEK unless --new-key is supplied.
	 *
	 * [--batch-size=<number>]
	 * : Submissions per batch for rehash (default: 100).
	 *
	 * [--migrate-crypto-headers]
	 * : Explicitly MAC-seal existing headers after an externally verified backup/baseline.
	 *
	 * [--baseline-fingerprint=<sha256>]
	 * : SHA-256 fingerprint of the trusted external backup/integrity-baseline reference.
	 *
	 * [--confirm-trusted-baseline]
	 * : Required explicit confirmation that the external integrity baseline was verified.
	 *
	 * ## EXAMPLES
	 *
	 *     # Dry-run with auto-generated key
	 *     wp dsgvo-form rotate-kek --generate --dry-run
	 *
	 *     # Full rotation with lookup rehash
	 *     wp dsgvo-form rotate-kek --generate --rehash-lookups
	 *
	 *     # Rotation with specific key
	 *     wp dsgvo-form rotate-kek --new-key=<base64-key> --rehash-lookups
	 *
	 * @param string[] $args       Positional arguments (unused).
	 * @param string[] $assoc_args Named arguments.
	 */
	public function __invoke( array $args, array $assoc_args ): void {
		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'migrate-crypto-headers', false ) ) {
			if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'dry-run', false )
				|| isset( $assoc_args['new-key'] )
				|| \WP_CLI\Utils\get_flag_value( $assoc_args, 'generate', false )
				|| \WP_CLI\Utils\get_flag_value( $assoc_args, 'rehash-lookups', false )
			) {
				\WP_CLI::error( 'Crypto-header migration must be invoked separately from KEK rotation and rehash flags.' );
			}
			$this->migrate_crypto_headers( $assoc_args );
			return;
		}
		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'rehash-only', false ) ) {
			$this->rehash_only( $assoc_args );
			return;
		}
		$dry_run    = \WP_CLI\Utils\get_flag_value( $assoc_args, 'dry-run', false );
		$generate   = \WP_CLI\Utils\get_flag_value( $assoc_args, 'generate', false );
		$rehash     = \WP_CLI\Utils\get_flag_value( $assoc_args, 'rehash-lookups', false );
		$new_key    = $assoc_args['new-key'] ?? '';
		$batch_size = (int) ( $assoc_args['batch-size'] ?? 100 );

		// SEC-SOLL-06: Cap batch size to prevent excessive memory usage.
		if ( $batch_size < 1 || $batch_size > 500 ) {
			$batch_size = min( max( $batch_size, 1 ), 500 );
			\WP_CLI::warning( sprintf( '--batch-size capped to %d (valid range: 1–500).', $batch_size ) );
		}

		if ( $generate && '' !== $new_key ) {
			\WP_CLI::error( 'Cannot use --generate and --new-key together.' );
		}

		if ( ! $generate && '' === $new_key ) {
			\WP_CLI::error( 'Provide --new-key=<base64> or use --generate.' );
		}

		if ( $generate ) {
			$new_key = KekRotation::generate_kek();
			\WP_CLI::log( sprintf( 'Generated new KEK: %s', $new_key ) );
		}

		$key_manager  = new KeyManager();
		$audit_logger = new AuditLogger();
		$rotation     = new KekRotation( $key_manager, $audit_logger );

		if ( $dry_run ) {
			\WP_CLI::log( '--- DRY RUN (no changes will be made) ---' );
		}

		// Step 1: Rotate form DEKs.
		\WP_CLI::log( '' );
		\WP_CLI::log( '=== Step 1: Re-wrapping form DEKs ===' );

		try {
			$result = $rotation->rotate( $new_key, $dry_run );
		} catch ( \RuntimeException $e ) {
			\WP_CLI::error( $e->getMessage() );
			return; // Unreachable, but satisfies static analysis.
		}

		\WP_CLI::log( sprintf( 'Forms total:   %d', $result['forms_total'] ) );
		\WP_CLI::log(
			sprintf(
				$result['success'] ? 'Forms rotated: %d' : 'Forms updated before failure: %d',
				$result['forms_rotated']
			)
		);

		foreach ( $result['errors'] as $error ) {
			\WP_CLI::warning( $error );
		}

		if ( ! $result['success'] ) {
			if ( 'dry_run' === $result['state'] ) {
				\WP_CLI::error( 'KEK rotation dry-run failed; no changes were made.' );
			}
			if ( 'rolled_back' === $result['state'] ) {
				\WP_CLI::error( 'KEK rotation failed; the transaction was rolled back and no changes were committed.' );
			}
			if ( 'not_started' === $result['state'] ) {
				\WP_CLI::error( 'KEK rotation did not start; no changes were made.' );
			}
			\WP_CLI::error( 'KEK rotation outcome is UNCERTAIN. Do not change wp-config.php until the database state is independently verified; retain both KEKs.' );
			return;
		}

		if ( $dry_run ) {
			$this->output_dry_run_summary( $rotation );
			return;
		}

		// Step 2: Rehash lookup hashes (optional).
		$rehash_complete = true;
		if ( $rehash ) {
			$rehash_complete = $this->execute_rehash( $rotation, $new_key, $batch_size );
		} elseif ( $rotation->has_lookup_hashes() ) {
			\WP_CLI::warning(
				'Email lookup hashes exist but --rehash-lookups was not specified. '
				. 'Data subject search (Art. 15/17) will not work until hashes are recomputed. '
				. 'Re-run with --rehash-lookups after updating wp-config.php, or run now with the same new key.'
			);
		}

		// Step 3: Output instructions.
		\WP_CLI::log( '' );
		if ( $rehash_complete ) {
			\WP_CLI::success( 'KEK rotation committed.' );
		} else {
			\WP_CLI::warning( 'KEK rotation committed; lookup rehash is incomplete and requires recovery.' );
		}
		\WP_CLI::log( '' );
		\WP_CLI::log( 'IMPORTANT: Update wp-config.php with the new key:' );
		\WP_CLI::log(
			sprintf(
				"define( 'DSGVO_FORM_ENCRYPTION_KEY', '%s' );",
				$result['new_kek_base64']
			)
		);
		\WP_CLI::log( '' );
		\WP_CLI::warning(
			'Until wp-config.php is updated, the plugin will use the OLD key and decryption will FAIL.'
		);
	}

	/**
	 * Resumes a partial lookup rehash without re-running KEK rotation.
	 *
	 * @param array<string, mixed> $assoc_args WP-CLI named arguments.
	 */
	private function rehash_only( array $assoc_args ): void {
		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'dry-run', false )
			|| \WP_CLI\Utils\get_flag_value( $assoc_args, 'generate', false )
			|| \WP_CLI\Utils\get_flag_value( $assoc_args, 'rehash-lookups', false )
			|| \WP_CLI\Utils\get_flag_value( $assoc_args, 'migrate-crypto-headers', false )
		) {
			\WP_CLI::error( '--rehash-only cannot be combined with rotation, migration, dry-run, or key generation flags.' );
		}

		$batch_size = (int) ( $assoc_args['batch-size'] ?? 100 );
		if ( $batch_size < 1 || $batch_size > 500 ) {
			\WP_CLI::error( '--batch-size must be from 1 through 500.' );
		}

		$key_manager = new KeyManager();
		$new_key     = (string) ( $assoc_args['new-key'] ?? '' );
		if ( '' === $new_key ) {
			$current_kek = $key_manager->get_kek();
			try {
				$new_key = base64_encode( $current_kek ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Encodes the configured raw KEK for the CLI's existing base64-key interface.
			} finally {
				if ( function_exists( 'sodium_memzero' ) ) {
					sodium_memzero( $current_kek );
				}
			}
		}

		if ( ! $this->execute_rehash( new KekRotation( $key_manager, new AuditLogger() ), $new_key, $batch_size ) ) {
			\WP_CLI::error( 'Lookup rehash remains incomplete. Successful row updates remain committed; see recovery instructions above.' );
		}
	}

	/**
	 * Runs the explicit, idempotent metadata-only crypto-header migration.
	 *
	 * This command never re-encrypts payloads and is not run automatically.
	 *
	 * @param array<string, mixed> $assoc_args WP-CLI named arguments.
	 */
	private function migrate_crypto_headers( array $assoc_args ): void {
		$baseline   = (string) ( $assoc_args['baseline-fingerprint'] ?? '' );
		$confirmed  = \WP_CLI\Utils\get_flag_value( $assoc_args, 'confirm-trusted-baseline', false );
		$batch_size = (int) ( $assoc_args['batch-size'] ?? 100 );

		if ( ! $confirmed ) {
			\WP_CLI::error( 'Verify a backup and integrity baseline, then pass --confirm-trusted-baseline.' );
		}
		if ( 1 !== preg_match( '/^[a-f0-9]{64}$/D', $baseline ) ) {
			\WP_CLI::error( 'Pass --baseline-fingerprint=<64 lowercase SHA-256 hex characters>.' );
		}
		if ( $batch_size < 1 || $batch_size > 500 ) {
			\WP_CLI::error( '--batch-size must be from 1 through 500.' );
		}

		$key_manager   = new KeyManager();
		$authenticator = new CryptoAuthenticator( $key_manager );
		$audit_logger  = new AuditLogger();
		$migration     = new CryptoHeaderMigrationService( $key_manager, $authenticator, $audit_logger );

		try {
			$result = $migration->seal_existing_rows( $baseline, $batch_size );
		} catch ( \RuntimeException $error ) {
			\WP_CLI::error( $error->getMessage() );
			return;
		}

		// The service has committed: discard cached pre-migration form headers.
		foreach ( Form::find_all() as $form ) {
			Form::invalidate_cache( $form->id );
		}

		if ( $result['already_complete'] ) {
			\WP_CLI::success( 'Crypto headers are already sealed for this trusted baseline.' );
		} else {
			\WP_CLI::success( 'Crypto-header MAC migration completed.' );
		}
		\WP_CLI::log( sprintf( 'Rows sealed: %d forms, %d submissions, %d files.', $result['forms'], $result['submissions'], $result['files'] ) );
		\WP_CLI::warning( 'Payload ciphertexts were not changed. This records a trusted baseline and does not prove historical integrity before that baseline.' );
	}

	/**
	 * Outputs dry-run summary with lookup hash warning.
	 */
	private function output_dry_run_summary( KekRotation $rotation ): void {
		\WP_CLI::success( 'Dry run passed. All DEKs can be rotated.' );

		if ( $rotation->has_lookup_hashes() ) {
			\WP_CLI::warning(
				'Email lookup hashes exist. After rotation, add --rehash-lookups to re-compute them.'
			);
		}
	}

	/**
	 * Executes the HMAC lookup hash rehash step.
	 */
	private function execute_rehash( KekRotation $rotation, string $new_key, int $batch_size ): bool {
		\WP_CLI::log( '' );
		\WP_CLI::log( '=== Step 2: Re-computing email lookup hashes ===' );

		$progress  = null;
		$last_tick = 0;

		try {
			$rehash_result = $rotation->rehash_lookups(
				$new_key,
				$batch_size,
				static function ( int $processed, int $total ) use ( &$progress, &$last_tick ): void {
					if ( null === $progress ) {
						$progress = \WP_CLI\Utils\make_progress_bar( 'Rehashing lookups', $total );
					}
					// UX-BUG-01: tick() expects delta, not absolute value.
					$progress->tick( $processed - $last_tick );
					$last_tick = $processed;
				}
			);

			if ( null !== $progress ) {
				$progress->finish();
			}
		} catch ( \Throwable $error ) {
			\WP_CLI::warning( 'Lookup rehash stopped unexpectedly; previously committed row updates may remain.' );
			\WP_CLI::warning( 'Recovery: keep the KEK used by the committed rotation configured, fix the reported cause, then resume with `wp dsgvo-form rotate-kek --rehash-only`. Do not rotate again. No key or personal data is printed.' );
			return false;
		}

		\WP_CLI::log( sprintf( 'Submissions total:    %d', $rehash_result['submissions_total'] ) );
		\WP_CLI::log( sprintf( 'Submissions verified: %d', $rehash_result['submissions_rehashed'] ) );
		\WP_CLI::log( sprintf( 'Database updates:     %d', $rehash_result['submissions_updated'] ) );
		\WP_CLI::log( sprintf( 'Submissions skipped:  %d', $rehash_result['submissions_skipped'] ) );
		\WP_CLI::log( sprintf( 'Row errors:           %d', $rehash_result['submissions_errors'] ) );
		\WP_CLI::log( sprintf( 'Audit errors:         %d', $rehash_result['audit_errors'] ) );

		foreach ( $rehash_result['errors'] as $error ) {
			\WP_CLI::warning( $error );
		}

		if ( $rehash_result['success'] ) {
			\WP_CLI::success( sprintf( 'All %d candidate lookup hashes were rehashed or verified and audited.', $rehash_result['submissions_total'] ) );
		} elseif ( 'not_started' === $rehash_result['state'] && 0 === $rehash_result['submissions_updated'] ) {
			\WP_CLI::warning( 'Rehash did not start; no lookup updates were committed. See errors above.' );
			\WP_CLI::warning( 'Recovery: configure the KEK used by the committed rotation, resolve the reported cause, then resume with `wp dsgvo-form rotate-kek --rehash-only`. Do not rotate again.' );
		} else {
			\WP_CLI::warning(
				sprintf(
					'Rehash INCOMPLETE: %d rows were verified, %d database updates remain committed, %d rows skipped, %d row errors, %d audit errors. No rollback was attempted.',
					$rehash_result['submissions_rehashed'],
					$rehash_result['submissions_updated'],
					$rehash_result['submissions_skipped'],
					$rehash_result['submissions_errors'],
					$rehash_result['audit_errors']
				)
			);
			\WP_CLI::warning( 'Recovery: configure the KEK already used by the committed rotation, fix reported rows, then resume with `wp dsgvo-form rotate-kek --rehash-only`. Do not rotate again. No key or personal data is printed.' );
		}

		return (bool) $rehash_result['success'];
	}
}
