<?php
/**
 * Irreversible submission processing marker service.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Submission;

use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Auth\AccessControl;

defined( 'ABSPATH' ) || exit;

/**
 * Atomically marks an accessible, unrestricted submission as processed.
 */
class SubmissionProcessingService {

	public const RESULT_PROCESSED         = 'processed';
	public const RESULT_ALREADY_PROCESSED = 'already_processed';

	private AuditLogger $audit_logger;
	private AccessControl $access_control;

	/**
	 * @param AuditLogger       $audit_logger   Audit logger.
	 * @param AccessControl|null $access_control Optional access control service.
	 */
	public function __construct( AuditLogger $audit_logger, ?AccessControl $access_control = null ) {
		$this->audit_logger   = $audit_logger;
		$this->access_control = $access_control ?? new AccessControl();
	}

	/**
	 * Marks a submission processed exactly once and audits the first setter.
	 *
	 * @param int $submission_id Submission ID.
	 * @param int $user_id       Current WordPress user ID.
	 * @return string One of the RESULT_* constants.
	 * @throws SubmissionProcessingException If access, schema, transaction, or persistence checks fail.
	 */
	public function mark_processed( int $submission_id, int $user_id ): string {
		if (
			$submission_id < 1
			|| $user_id < 1
			|| ! user_can( $user_id, 'dsgvo_form_view_submissions' )
			|| ! $this->access_control->can_view_submission( $user_id, $submission_id )
		) {
			throw new SubmissionProcessingException( 'Submission processing is not permitted.' );
		}

		global $wpdb;
		$submission_table = $wpdb->prefix . 'dsgvo_submissions';
		$audit_table      = $wpdb->prefix . 'dsgvo_audit_log';

		$this->require_innodb( $submission_table );
		$this->require_innodb( $audit_table );

		if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
			throw new SubmissionProcessingException( 'Could not start submission processing transaction.' );
		}

		try {
			$result = $this->process_locked_submission( $submission_table, $submission_id, $user_id );
			if ( false === $wpdb->query( 'COMMIT' ) ) {
				throw new SubmissionProcessingException( 'Could not commit submission processing transaction.' );
			}

			return $result;
		} catch ( \Throwable $error ) {
			$wpdb->query( 'ROLLBACK' );

			if ( $error instanceof \RuntimeException ) {
				throw $error;
			}

			throw new SubmissionProcessingException( 'Submission processing failed.' );
		}
	}

	/**
	 * Locks the submission and performs its conditional update and audit insert.
	 *
	 * @param string $submission_table Submission table name.
	 * @param int    $submission_id    Submission ID.
	 * @param int    $user_id          Current user ID.
	 * @return string Processing result.
	 */
	private function process_locked_submission( string $submission_table, int $submission_id, int $user_id ): string {
		$row = $this->lock_submission( $submission_table, $submission_id );
		$this->assert_processable( $row );

		if ( null !== $row['processed_by'] ) {
			return self::RESULT_ALREADY_PROCESSED;
		}

		$processed_at = current_time( 'mysql', true );
		$this->set_processing_marker( $submission_table, $submission_id, $user_id, $processed_at );

		$this->write_processing_audit( $user_id, $submission_id, (int) $row['form_id'], $processed_at );

		return self::RESULT_PROCESSED;
	}

	/**
	 * Writes the IP-free audit entry within the active transaction.
	 *
	 * @param int    $user_id       Current user ID.
	 * @param int    $submission_id Submission ID.
	 * @param int    $form_id       Form ID.
	 * @param string $processed_at  UTC processing timestamp.
	 * @return void
	 */
	private function write_processing_audit( int $user_id, int $submission_id, int $form_id, string $processed_at ): void {
		if ( ! $this->audit_logger->log_without_ip( $user_id, 'processed', $submission_id, $form_id, $processed_at ) ) {
			throw new SubmissionProcessingException( 'Could not write the submission processing audit entry.' );
		}
	}

	/**
	 * Loads and locks a submission row within the active transaction.
	 *
	 * @param string $table         Submission table name.
	 * @param int    $submission_id Submission ID.
	 * @return array<string, mixed> Locked submission metadata.
	 */
	private function lock_submission( string $table, int $submission_id ): array {
		global $wpdb;
		$forms_table = $wpdb->prefix . 'dsgvo_forms';

		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT s.id, s.form_id, s.is_restricted, s.deletion_pending, s.processed_by, s.processed_at, f.deletion_pending AS form_deletion_pending FROM `{$table}` AS s INNER JOIN `{$forms_table}` AS f ON f.id = s.form_id WHERE s.id = %d FOR UPDATE",
				$submission_id
			),
			ARRAY_A
		);

		if ( '' !== $wpdb->last_error || ! is_array( $row ) ) {
			throw new SubmissionProcessingException( 'Submission could not be locked or was not found.' );
		}

		return $row;
	}

	/**
	 * Rejects restricted or inconsistent processing state.
	 *
	 * @param array<string, mixed> $row Locked submission metadata.
	 * @return void
	 */
	private function assert_processable( array $row ): void {
		if ( 1 === (int) $row['deletion_pending'] || 1 === (int) $row['form_deletion_pending'] ) {
			throw new SubmissionProcessingException( 'Pending deletion submissions cannot be marked processed.' );
		}

		if ( 1 === (int) $row['is_restricted'] ) {
			throw new SubmissionProcessingException( 'Restricted submissions cannot be marked processed.' );
		}

		$has_processed_by = null !== $row['processed_by'];
		$has_processed_at = null !== $row['processed_at'];
		if ( $has_processed_by !== $has_processed_at || ( $has_processed_by && ( (int) $row['processed_by'] < 1 || '' === (string) $row['processed_at'] ) ) ) {
			throw new SubmissionProcessingException( 'Submission processing marker is inconsistent.' );
		}
	}

	/**
	 * Conditionally sets an empty processing marker; the row lock is held.
	 *
	 * @param string $table        Submission table name.
	 * @param int    $submission_id Submission ID.
	 * @param int    $user_id       Current user ID.
	 * @param string $processed_at  UTC processing timestamp.
	 * @return void
	 */
	private function set_processing_marker( string $table, int $submission_id, int $user_id, string $processed_at ): void {
		global $wpdb;

		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE `{$table}` SET processed_by = %d, processed_at = %s WHERE id = %d AND processed_by IS NULL AND processed_at IS NULL",
				$user_id,
				$processed_at,
				$submission_id
			)
		);

		if ( false === $updated || 1 !== (int) $updated ) {
			throw new SubmissionProcessingException( 'Could not set the submission processing marker.' );
		}
	}

	/**
	 * Fails closed unless the target table is confirmed to use InnoDB.
	 *
	 * @param string $table Trusted plugin table name.
	 * @return void
	 * @throws \RuntimeException If the table cannot be confirmed transactional.
	 */
	private function require_innodb( string $table ): void {
		global $wpdb;

		$engine = $wpdb->get_var(
			$wpdb->prepare(
				' SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s',
				$table
			)
		);

		if ( '' !== $wpdb->last_error || ! is_string( $engine ) || 0 !== strcasecmp( $engine, 'InnoDB' ) ) {
			throw new SubmissionProcessingException( 'Submission processing requires confirmed InnoDB tables.' );
		}
	}
}
