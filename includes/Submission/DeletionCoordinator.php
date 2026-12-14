<?php
/**
 * Coordinates retry-safe deletion of forms and submissions.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Submission;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Upload\FileHandler;

/**
 * Single deletion path for admin, bulk, privacy-erasure, and retention cleanup.
 *
 * File contents are removed before database references. A failed filesystem or
 * database operation leaves the records/keys in place with the pending marker
 * set, allowing a later call to retry safely (missing files count as complete).
 */
class DeletionCoordinator {

	private FileHandler $file_handler;
	private AuditLogger $audit_logger;
	private AccessControl $access_control;

	public function __construct( FileHandler $file_handler, AuditLogger $audit_logger, ?AccessControl $access_control = null ) {
		$this->file_handler   = $file_handler;
		$this->audit_logger   = $audit_logger;
		$this->access_control = $access_control ?? new AccessControl();
	}

	/**
	 * Creates a coordinator with the plugin's standard services.
	 */
	public static function create_default(): self {
		$key_manager = new KeyManager();
		$encryption  = new EncryptionService( $key_manager );

		return new self( new FileHandler( $encryption ), new AuditLogger() );
	}

	/**
	 * Deletes one submission as the current authenticated actor.
	 *
	 * @param int $submission_id Submission ID.
	 * @return bool True when the submission and metadata are deleted.
	 */
	public function delete_submission( int $submission_id ): bool {
		return $this->delete_submission_internal( $submission_id, false );
	}

	/**
	 * Deletes one form and its submissions, fields, and recipient assignments.
	 * Consent-version records and audit records are intentionally retained.
	 *
	 * @param int $form_id Form ID.
	 * @return bool True when all database records are deleted.
	 */
	public function delete_form( int $form_id ): bool {
		if ( $form_id < 1 || ! $this->access_control->is_admin( get_current_user_id() ) ) {
			return false;
		}

		global $wpdb;
		$forms_table       = Form::get_table_name();
		$submissions_table = Submission::get_table_name();
		$form_row          = $wpdb->get_row(
			$wpdb->prepare( "SELECT id, is_active, deletion_pending FROM `{$forms_table}` WHERE id = %d", $form_id ),
			ARRAY_A
		);

		if ( ! is_array( $form_row ) ) {
			return false;
		}

		// A form deletion never bypasses an Art. 18 restriction/erasure hold.
		$restricted_result = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM `{$submissions_table}` WHERE form_id = %d AND is_restricted = %d",
				$form_id,
				1
			)
		);
		if ( null === $restricted_result || (int) $restricted_result > 0 ) {
			return false;
		}

		$actor_id     = get_current_user_id();
		$audit_action = 1 === (int) $form_row['deletion_pending'] ? 'deletion_retry' : 'delete_intent';
		if ( ! $this->audit_logger->log( $actor_id, $audit_action, null, $form_id, 'Form deletion initiated.' ) ) {
			return false;
		}
		$required_tables = array(
			Submission::get_files_table_name(),
			Submission::get_table_name(),
			$wpdb->prefix . 'dsgvo_fields',
			$wpdb->prefix . 'dsgvo_form_recipients',
			$forms_table,
		);
		if ( ! $this->tables_are_transactional( $required_tables ) ) {
			return false;
		}

		// Taking the form-row lock serializes this transition with submission
		// transactions. A submitter must lock/check this same row before reserving
		// a submission ID; after this commit no new child may become visible.
		if ( ! $this->mark_form_pending_transactionally( $form_id ) ) {
			return false;
		}
		Form::invalidate_cache( $form_id );

		// Collect children only after the pending transition commits. This avoids
		// deleting from a stale pre-lock snapshot when a submit was already in flight.
		$submission_ids = $this->get_form_submission_ids( $form_id );
		if ( null === $submission_ids ) {
			return false;
		}
		$restricted_result = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM `{$submissions_table}` WHERE form_id = %d AND is_restricted = %d",
				$form_id,
				1
			)
		);
		if ( null === $restricted_result || (int) $restricted_result > 0 ) {
			return false;
		}
		$submission_ids = array_map( 'intval', $submission_ids );
		foreach ( $submission_ids as $submission_id ) {
			if ( ! $this->audit_logger->log( $actor_id, $audit_action, $submission_id, $form_id, 'Submission removed as part of form deletion.' ) ) {
				return false;
			}
		}

		if ( ! $this->set_submission_pending_for_form( $form_id ) ) {
			return false;
		}

		$file_rows = $this->get_form_file_rows( $submission_ids );
		if ( null === $file_rows || ! $this->delete_physical_files( $file_rows ) ) {
			return false;
		}

		return $this->delete_form_rows_transactionally( $form_id, $submission_ids, count( $file_rows ) );
	}

	/**
	 * Deletes a batch of expired, unrestricted submissions in internal system mode.
	 *
	 * There is deliberately no caller-controlled system-mode argument. Every
	 * candidate is rechecked for expiry and restriction immediately before work.
	 *
	 * @param int $limit Maximum number to examine, capped at 500.
	 * @return int Number of successfully deleted submissions.
	 */
	public function delete_expired( int $limit = 500 ): int {
		global $wpdb;
		$table       = Submission::get_table_name();
		$limit       = max( 1, min( 500, $limit ) );
		$forms_table = Form::get_table_name();
		$sql         = "SELECT id FROM `{$table}` WHERE expires_at IS NOT NULL AND expires_at < %s AND is_restricted = %d AND form_id IN (SELECT id FROM `{$forms_table}` WHERE deletion_pending = 0) ORDER BY expires_at ASC, id ASC LIMIT %d";
		$ids         = $wpdb->get_col(
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Hardcoded fragments and trusted table names, with parameterized values.
			$wpdb->prepare( $sql, current_time( 'mysql', true ), 0, $limit )
		);

		if ( ! is_array( $ids ) ) {
			return 0;
		}

		$deleted = 0;
		foreach ( array_map( 'intval', $ids ) as $submission_id ) {
			if ( $this->delete_submission_internal( $submission_id, true ) ) {
				++$deleted;
			}
		}

		return $deleted;
	}

	/**
	 * Locks the form row, rechecks holds, and commits the pending/deactivated state.
	 *
	 * Submission writers use this same InnoDB row lock before reserving a child
	 * row, so either the writer commits first or sees deletion_pending afterward.
	 */
	private function mark_form_pending_transactionally( int $form_id ): bool {
		global $wpdb;
		$forms_table       = Form::get_table_name();
		$submissions_table = Submission::get_table_name();
		if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
			return false;
		}

		$form = $wpdb->get_row(
			$wpdb->prepare( "SELECT id FROM `{$forms_table}` WHERE id = %d FOR UPDATE", $form_id ),
			ARRAY_A
		);
		if ( ! is_array( $form ) ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		$restricted_result = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM `{$submissions_table}` WHERE form_id = %d AND is_restricted = %d",
				$form_id,
				1
			)
		);
		if ( null === $restricted_result || 0 !== (int) $restricted_result ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		$marked = $wpdb->query(
			$wpdb->prepare(
				"UPDATE `{$forms_table}` SET deletion_pending = %d, is_active = %d WHERE id = %d",
				1,
				0,
				$form_id
			)
		);
		if ( false === $marked ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		$state = $wpdb->get_row(
			$wpdb->prepare( "SELECT deletion_pending, is_active FROM `{$forms_table}` WHERE id = %d", $form_id ),
			ARRAY_A
		);
		if ( ! is_array( $state ) || 1 !== (int) $state['deletion_pending'] || 0 !== (int) $state['is_active'] ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		if ( false === $wpdb->query( 'COMMIT' ) ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}
		return true;
	}

	/**
	 * Gets the full form child set after the pending transition has committed.
	 *
	 * @return int[]|null Null indicates a database error.
	 */
	private function get_form_submission_ids( int $form_id ): ?array {
		global $wpdb;
		$table = Submission::get_table_name();
		$ids   = $wpdb->get_col(
			$wpdb->prepare( "SELECT id FROM `{$table}` WHERE form_id = %d ORDER BY id ASC", $form_id )
		);
		if ( ! is_array( $ids ) ) {
			return null;
		}

		return array_map( 'intval', $ids );
	}

	/**
	 * Shared implementation. System mode can only be entered by delete_expired().
	 *
	 * @param int  $submission_id Submission ID.
	 * @param bool $system        True only for a revalidated expiry candidate.
	 * @return bool Success.
	 */
	private function delete_submission_internal( int $submission_id, bool $system ): bool {
		if ( $submission_id < 1 ) {
			return false;
		}

		global $wpdb;
		$submissions_table = Submission::get_table_name();
		$forms_table       = Form::get_table_name();
		$submission_row    = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT s.id, s.form_id, s.is_restricted, s.deletion_pending, s.expires_at, f.deletion_pending AS form_deletion_pending FROM `{$submissions_table}` s INNER JOIN `{$forms_table}` f ON f.id = s.form_id WHERE s.id = %d",
				$submission_id
			),
			ARRAY_A
		);
		if ( ! is_array( $submission_row ) ) {
			return false;
		}

		$form_id = (int) $submission_row['form_id'];
		if ( 1 === (int) $submission_row['is_restricted'] ) {
			return false;
		}

		if ( $system ) {
			if ( null === $submission_row['expires_at'] || '' === $submission_row['expires_at'] || $submission_row['expires_at'] >= current_time( 'mysql', true ) ) {
				return false;
			}
			$form_table   = Form::get_table_name();
			$form_pending = $wpdb->get_var(
				$wpdb->prepare( "SELECT deletion_pending FROM `{$form_table}` WHERE id = %d", $form_id )
			);
			if ( null === $form_pending || 1 === (int) $form_pending ) {
				return false;
			}
			if ( ! $this->log_system_delete( $form_id, $submission_id ) ) {
				return false;
			}
		} else {
			$actor_id           = get_current_user_id();
			$form_pending       = 1 === (int) $submission_row['form_deletion_pending'];
			$submission_pending = 1 === (int) $submission_row['deletion_pending'];
			$pending            = $form_pending || $submission_pending;
			if ( $form_pending ) {
				// Parent-pending rows are unreadable. Retry authorization is intent-only:
				// require the delete capability and this freshly loaded object, never view access.
				$authorized_object = $this->access_control->can_delete_submission( $actor_id );
			} elseif ( $submission_pending ) {
				$authorized_object = $this->access_control->can_retry_pending_deletion( $actor_id, $submission_id );
			} else {
				$authorized_object = $this->access_control->can_view_submission( $actor_id, $submission_id );
			}
			if ( ! $this->access_control->can_delete_submission( $actor_id )
				|| ! $authorized_object
				|| ! $this->audit_logger->log( $actor_id, $pending ? 'deletion_retry' : 'delete_intent', $submission_id, $form_id )
			) {
				return false;
			}
		}
		$transactional_tables = array( Submission::get_files_table_name(), $submissions_table );
		if ( $system ) {
			$transactional_tables[] = Form::get_table_name();
		}
		if ( ! $this->tables_are_transactional( $transactional_tables ) ) {
			return false;
		}

		if ( ! $this->set_submission_pending( $submission_id ) ) {
			return false;
		}

		$file_rows = $this->get_submission_file_rows( $submission_id );
		if ( null === $file_rows || ! $this->delete_physical_files( $file_rows ) ) {
			return false;
		}

		return $this->delete_submission_rows_transactionally( $submission_id, $system );
	}

	/**
	 * Marks one submission pending without clearing data or restriction state.
	 */
	private function set_submission_pending( int $submission_id ): bool {
		global $wpdb;
		$table  = Submission::get_table_name();
		$result = $wpdb->query(
			$wpdb->prepare(
				"UPDATE `{$table}` SET deletion_pending = %d WHERE id = %d AND is_restricted = %d",
				1,
				$submission_id,
				0
			)
		);
		if ( false === $result ) {
			return false;
		}

		$pending = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT deletion_pending FROM `{$table}` WHERE id = %d AND is_restricted = %d",
				$submission_id,
				0
			)
		);
		return '1' === (string) $pending;
	}

	/**
	 * Marks all unrestricted form submissions pending.
	 */
	private function set_submission_pending_for_form( int $form_id ): bool {
		global $wpdb;
		$table  = Submission::get_table_name();
		$result = $wpdb->query(
			$wpdb->prepare(
				"UPDATE `{$table}` SET deletion_pending = %d WHERE form_id = %d AND is_restricted = %d",
				1,
				$form_id,
				0
			)
		);
		if ( false === $result ) {
			return false;
		}

		$still_unmarked   = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM `{$table}` WHERE form_id = %d AND is_restricted = %d AND deletion_pending = %d",
				$form_id,
				0,
				0
			)
		);
		$restricted_count = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM `{$table}` WHERE form_id = %d AND is_restricted = %d",
				$form_id,
				1
			)
		);
		return null !== $still_unmarked
			&& null !== $restricted_count
			&& 0 === (int) $still_unmarked
			&& 0 === (int) $restricted_count;
	}

	/**
	 * Reads physical-file references for one submission; null signals a DB error.
	 *
	 * @return array<int, array<string, mixed>>|null
	 */
	private function get_submission_file_rows( int $submission_id ): ?array {
		global $wpdb;
		$table = Submission::get_files_table_name();
		$rows  = $wpdb->get_results(
			$wpdb->prepare( "SELECT id, file_path FROM `{$table}` WHERE submission_id = %d ORDER BY id ASC", $submission_id ),
			ARRAY_A
		);
		return is_array( $rows ) ? $rows : null;
	}

	/**
	 * Reads physical-file references for form submissions.
	 *
	 * @param int[] $submission_ids Submission IDs.
	 * @return array<int, array<string, mixed>>|null
	 */
	private function get_form_file_rows( array $submission_ids ): ?array {
		if ( empty( $submission_ids ) ) {
			return array();
		}

		global $wpdb;
		$table        = Submission::get_files_table_name();
		$placeholders = implode( ',', array_fill( 0, count( $submission_ids ), '%d' ) );
		$sql          = "SELECT id, file_path FROM `{$table}` WHERE submission_id IN ({$placeholders}) ORDER BY id ASC";
		$rows         = $wpdb->get_results(
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Hardcoded query fragments and integer-only IN placeholders.
			$wpdb->prepare( $sql, ...$submission_ids ),
			ARRAY_A
		);
		return is_array( $rows ) ? $rows : null;
	}

	/**
	 * Deletes files and verifies absence before any metadata row is removed.
	 *
	 * @param array<int, array<string, mixed>> $file_rows File metadata rows.
	 * @return bool Success.
	 */
	private function delete_physical_files( array $file_rows ): bool {
		foreach ( $file_rows as $file_row ) {
			$file_path = (string) ( $file_row['file_path'] ?? '' );
			try {
				if ( '' === $file_path || ! $this->file_handler->delete_file( $file_path ) ) {
					return false;
				}
			} catch ( \Throwable ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Removes file metadata and the submission in a checked DB transaction.
	 */
	private function delete_submission_rows_transactionally( int $submission_id, bool $system ): bool {
		global $wpdb;
		$files_table          = Submission::get_files_table_name();
		$submissions_table    = Submission::get_table_name();
		$transactional_tables = array( $files_table, $submissions_table );
		if ( $system ) {
			$transactional_tables[] = Form::get_table_name();
		}
		if ( ! $this->tables_are_transactional( $transactional_tables ) ) {
			return false;
		}
		if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
			return false;
		}
		$locked_submission = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT id, form_id, is_restricted, deletion_pending, expires_at FROM `{$submissions_table}` WHERE id = %d FOR UPDATE",
				$submission_id
			),
			ARRAY_A
		);
		if ( ! is_array( $locked_submission )
			|| 1 === (int) $locked_submission['is_restricted']
			|| 1 !== (int) $locked_submission['deletion_pending']
			|| ( $system && ( null === $locked_submission['expires_at'] || $locked_submission['expires_at'] >= current_time( 'mysql', true ) ) )
		) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}
		if ( $system ) {
			$forms_table  = Form::get_table_name();
			$form_pending = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT deletion_pending FROM `{$forms_table}` WHERE id = %d FOR UPDATE",
					(int) $locked_submission['form_id']
				)
			);
			if ( null === $form_pending || 0 !== (int) $form_pending ) {
				$wpdb->query( 'ROLLBACK' );
				return false;
			}
		}

		$files_deleted      = $wpdb->delete( $files_table, array( 'submission_id' => $submission_id ), array( '%d' ) );
		$submission_deleted = $wpdb->delete( $submissions_table, array( 'id' => $submission_id ), array( '%d' ) );
		if ( false === $files_deleted || 1 !== $submission_deleted ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		if ( false === $wpdb->query( 'COMMIT' ) ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}
		return true;
	}

	/**
	 * Removes form children explicitly, then deletes the form row last.
	 *
	 * @param int[] $expected_submission_ids Submission IDs collected after pending transition.
	 */
	private function delete_form_rows_transactionally( int $form_id, array $expected_submission_ids, int $expected_files ): bool {
		global $wpdb;
		$forms_table       = Form::get_table_name();
		$fields_table      = $wpdb->prefix . 'dsgvo_fields';
		$recipients_table  = $wpdb->prefix . 'dsgvo_form_recipients';
		$files_table       = Submission::get_files_table_name();
		$submissions_table = Submission::get_table_name();
		$tables            = array( $files_table, $submissions_table, $fields_table, $recipients_table, $forms_table );
		if ( ! $this->tables_are_transactional( $tables ) || false === $wpdb->query( 'START TRANSACTION' ) ) {
			return false;
		}

		$locked_ids = $wpdb->get_col(
			$wpdb->prepare( "SELECT id FROM `{$submissions_table}` WHERE form_id = %d ORDER BY id ASC FOR UPDATE", $form_id )
		);
		if ( ! is_array( $locked_ids ) || array_map( 'intval', $locked_ids ) !== $expected_submission_ids ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}
		$restricted_result = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM `{$submissions_table}` WHERE form_id = %d AND is_restricted = %d",
				$form_id,
				1
			)
		);
		if ( null === $restricted_result || 0 !== (int) $restricted_result ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		$locked_ids = array_map( 'intval', $locked_ids );
		if ( ! empty( $locked_ids ) ) {
			$id_placeholders = implode( ',', array_fill( 0, count( $locked_ids ), '%d' ) );
			$file_delete_sql = "DELETE FROM `{$files_table}` WHERE submission_id IN ({$id_placeholders})";
			$files_deleted   = $wpdb->query(
				// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Hardcoded query fragments and integer-only IN placeholders.
				$wpdb->prepare( $file_delete_sql, ...$locked_ids )
			);
		} else {
			$files_deleted = 0;
		}
		if ( false === $files_deleted || $files_deleted !== $expected_files ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		$submissions_deleted = $wpdb->delete( $submissions_table, array( 'form_id' => $form_id ), array( '%d' ) );
		if ( false === $submissions_deleted || count( $expected_submission_ids ) !== $submissions_deleted ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}
		// Child data not covered by a cascade.
		$fields_deleted     = $wpdb->delete( $fields_table, array( 'form_id' => $form_id ), array( '%d' ) );
		$recipients_deleted = $wpdb->delete( $recipients_table, array( 'form_id' => $form_id ), array( '%d' ) );
		$form_deleted       = $wpdb->delete( $forms_table, array( 'id' => $form_id ), array( '%d' ) );

		if ( false === $fields_deleted || false === $recipients_deleted || 1 !== $form_deleted ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}
		if ( false === $wpdb->query( 'COMMIT' ) ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}

		Form::invalidate_cache( $form_id );
		return true;
	}

	/**
	 * Confirms every table touched by a transaction uses InnoDB.
	 *
	 * @param string[] $tables Table names.
	 * @return bool Whether all tables are transactional.
	 */
	private function tables_are_transactional( array $tables ): bool {
		global $wpdb;
		foreach ( $tables as $table ) {
			$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS LIKE %s', $wpdb->esc_like( $table ) ), ARRAY_A );
			if ( ! is_array( $status ) || 'INNODB' !== strtoupper( (string) ( $status['Engine'] ?? '' ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Emits a system-retention audit event without an actor ID or IP address.
	 */
	private function log_system_delete( int $form_id, int $submission_id ): bool {
		return $this->audit_logger->log_system(
			'delete',
			$form_id,
			$submission_id,
			array( 'reason' => 'retention_expired' )
		);
	}
}
