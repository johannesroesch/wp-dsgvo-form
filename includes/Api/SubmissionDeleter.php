<?php
/**
 * Cascading deletion of submissions and associated files.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Api;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Submission\DeletionCoordinator;
use WpDsgvoForm\Upload\FileHandler;

/**
 * Orchestrates cascading deletion of submissions and their files.
 *
 * DPO requirement: Physical files MUST be deleted BEFORE the DB record
 * is removed (file paths live in the DB, so we query them first).
 * DB file records are cleaned up via FK CASCADE on submission deletion.
 *
 * Used by:
 * - Admin UI (single/bulk deletion)
 * - Cron cleanup (expired submissions)
 * - DSGVO Art. 17 erasure requests
 *
 * @privacy-relevant Art. 17 DSGVO — Recht auf Loeschung
 * @security-critical SEC-FILE-09 — Files must be deleted with submissions
 */
class SubmissionDeleter {

	private DeletionCoordinator $coordinator;

	public function __construct( FileHandler $file_handler, ?DeletionCoordinator $coordinator = null ) {
		$this->coordinator = $coordinator ?? new DeletionCoordinator( $file_handler, new AuditLogger() );
	}

	/**
	 * Deletes a single submission with cascading file cleanup.
	 *
	 * Order: query file paths → delete physical files → delete DB record.
	 *
	 * @param int $submission_id The submission to delete.
	 * @return bool True if the DB record was deleted.
	 */
	public function delete( int $submission_id ): bool {
		return $this->coordinator->delete_submission( $submission_id );
	}

	/**
	 * Deletes expired submissions with cascading file cleanup.
	 *
	 * Delegates expiry cleanup to the shared coordinator.
	 *
	 * @param int $batch_size Max submissions per batch (default 200).
	 * @return array{count: int, file_paths: string[]} Deleted count and cleaned file paths.
	 *
	 * @privacy-relevant SEC-DSGVO-08 — Automatische Loeschung nach Aufbewahrungsfrist
	 */
	public function delete_expired( int $batch_size = 200 ): array {
		$count = $this->coordinator->delete_expired( $batch_size );
		return array(
			'count'      => $count,
			'file_paths' => array(),
		);
	}
}
