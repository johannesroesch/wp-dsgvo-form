<?php
/**
 * Audit logging service.
 *
 * Logs all access to submissions for DSGVO accountability (Art. 5 Abs. 2).
 * Audit entries are tamper-resistant: no admin-facing delete method.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Audit;

use WpDsgvoForm\Security\IpResolver;

defined( 'ABSPATH' ) || exit;

/**
 * Writes and reads audit log entries for submission access.
 *
 * Every view, export, or delete action on a submission is recorded.
 * Supervisor access is always logged; admin access is logged for
 * destructive actions (export, delete).
 *
 * SEC-AUDIT-03: No public delete method — the audit log is NOT
 * deletable by any admin through the plugin UI.
 * Cleanup is handled exclusively via scheduled cron jobs.
 *
 * Security requirements: SEC-AUDIT-01 through SEC-AUDIT-05.
 */
class AuditLogger {

	/**
	 * Allowed action types for audit entries.
	 *
	 * @var string[]
	 */
	public const ALLOWED_ACTIONS = array(
		'view',
		'view_restricted',
		'data_subject_search',
		'export',
		'delete',
		'delete_intent',
		'deletion_retry',
		'privacy_export',
		'privacy_erase',
		'restrict',
		'privacy_notice_acknowledged',
		'kek_rotation',
		'kek_rotation_rehash',
		'crypto_header_migration',
		'capability_granted',
		'capability_revoked',
		'processed',
	);

	/**
	 * Days after which IP addresses are anonymized (SEC-AUDIT-04).
	 */
	private const IP_RETENTION_DAYS = 90;

	/**
	 * Days after which audit entries are deleted (SEC-AUDIT-03).
	 */
	private const ENTRY_RETENTION_DAYS = 365;

	/**
	 * IP address resolver (SEC-KANN-01: Trusted Proxy support).
	 *
	 * @var IpResolver
	 */
	private IpResolver $ip_resolver;

	/**
	 * @param IpResolver|null $ip_resolver Optional resolver; defaults to new instance.
	 */
	public function __construct( ?IpResolver $ip_resolver = null ) {
		$this->ip_resolver = $ip_resolver ?? new IpResolver();
	}

	/**
	 * Checks whether an audit action is registered for logging.
	 *
	 * @param string $action Action name.
	 * @return bool True when the action is allowed.
	 */
	public function is_action_allowed( string $action ): bool {
		return in_array( $action, self::ALLOWED_ACTIONS, true );
	}

	/**
	 * Logs an access event to the audit table.
	 *
	 * SEC-AUDIT-01: Records who accessed which submission and when.
	 * SEC-AUDIT-02: Stores user_id, action, submission_id, form_id,
	 * ip_address, details, and timestamp.
	 *
	 * @param int      $user_id       The WordPress user ID performing the action.
	 * @param string   $action        The action type (view|export|delete).
	 * @param int|null $submission_id The submission being accessed, if applicable.
	 * @param int|null $form_id       The form ID, if applicable.
	 * @param string|null $details    Optional additional details (JSON or text).
	 * @return bool True if the log entry was inserted successfully.
	 */
	public function log(
		int $user_id,
		string $action,
		?int $submission_id = null,
		?int $form_id = null,
		?string $details = null
	): bool {
		if ( ! $this->is_action_allowed( $action ) ) {
			return false;
		}

		global $wpdb;

		$table = $wpdb->prefix . 'dsgvo_audit_log';

		// SEC-AUDIT-02: Capture admin's IP address.
		$ip_address = $this->get_client_ip();

		// SEC-SQL-01: Prepared statement.
		$result = $wpdb->insert(
			$table,
			array(
				'user_id'       => $user_id,
				'action'        => $action,
				'submission_id' => $submission_id,
				'form_id'       => $form_id,
				'ip_address'    => $ip_address,
				'details'       => $details,
				'created_at'    => current_time( 'mysql', true ),
			),
			array(
				'%d',
				'%s',
				'%d',
				'%d',
				'%s',
				'%s',
				'%s',
			)
		);

		return false !== $result;
	}

	/**
	 * Records a required audit event or raises an exception.
	 *
	 * @param int         $user_id       The WordPress user ID performing the action.
	 * @param string      $action        The action type.
	 * @param int|null    $submission_id The affected submission ID.
	 * @param int|null    $form_id       The affected form ID.
	 * @param string|null $details       Optional non-sensitive details.
	 * @throws AuditException If the event cannot be recorded.
	 */
	public function require_log(
		int $user_id,
		string $action,
		?int $submission_id = null,
		?int $form_id = null,
		?string $details = null
	): void {
		try {
			$logged = $this->log( $user_id, $action, $submission_id, $form_id, $details );
		} catch ( \Throwable $error ) {
			throw new AuditException( 'Required audit event could not be recorded.', 0, $error );
		}

		if ( ! $logged ) {
			throw new AuditException( 'Required audit event could not be recorded.' );
		}
	}

	/**
	 * Records a trusted internal event with actor 0 and no client IP.
	 *
	 * This method is for trusted plugin-internal callers only. Client-provided
	 * actor IDs and IP addresses must never be passed through this API. Details
	 * must contain operational metadata only, never form values or email addresses.
	 *
	 * @param string               $action        The action type.
	 * @param int                  $form_id       The affected form ID.
	 * @param int                  $submission_id The affected submission ID.
	 * @param array<string, mixed> $details       Optional non-sensitive details.
	 * @return bool True if the event was inserted successfully.
	 */
	public function log_system( string $action, int $form_id, int $submission_id, array $details = array() ): bool {
		if ( ! $this->is_action_allowed( $action ) ) {
			return false;
		}

		$encoded_details = null;
		if ( ! empty( $details ) ) {
			$encoded_details = wp_json_encode( $details );
			if ( false === $encoded_details ) {
				return false;
			}
		}

		global $wpdb;
		$table  = $wpdb->prefix . 'dsgvo_audit_log';
		$result = $wpdb->insert(
			$table,
			array(
				'user_id'       => 0,
				'action'        => $action,
				'submission_id' => $submission_id,
				'form_id'       => $form_id,
				'ip_address'    => null,
				'details'       => $encoded_details,
				'created_at'    => current_time( 'mysql', true ),
			),
			array( '%d', '%s', '%d', '%d', '%s', '%s', '%s' )
		);

		return false !== $result;
	}

	/**
	 * Changes the Art. 18 restriction and its audit record atomically.
	 *
	 * The audit insert and submission update are kept in one database
	 * transaction. Any initialization, write, or commit failure returns false
	 * and attempts to roll back so no unaudited flag change is reported.
	 *
	 * @param int  $user_id       The authorized actor.
	 * @param int  $submission_id The affected submission ID.
	 * @param bool $restricted    Whether processing should be restricted.
	 * @return bool True only when the transaction committed successfully.
	 */
	public function set_submission_restricted( int $user_id, int $submission_id, bool $restricted ): bool {
		global $wpdb;
		$table       = $wpdb->prefix . 'dsgvo_submissions';
		$forms_table = $wpdb->prefix . 'dsgvo_forms';
		$audit_table = $wpdb->prefix . 'dsgvo_audit_log';

		try {
			if ( ! $this->is_innodb_table( $table ) || ! $this->is_innodb_table( $forms_table ) || ! $this->is_innodb_table( $audit_table ) ) {
				return false;
			}

			if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
				$this->rollback_transaction();
				return false;
			}
		} catch ( \Throwable $error ) {
			return false;
		}

		try {
			$row = $wpdb->get_row(
				$wpdb->prepare(
					"SELECT s.form_id, s.is_restricted, s.deletion_pending, f.deletion_pending AS form_deletion_pending FROM `{$table}` AS s INNER JOIN `{$forms_table}` AS f ON f.id = s.form_id WHERE s.id = %d FOR UPDATE",
					$submission_id
				),
				ARRAY_A
			);

			if (
				! is_array( $row )
				|| 1 === (int) $row['deletion_pending']
				|| 1 === (int) $row['form_deletion_pending']
			) {
				$this->rollback_transaction();
				return false;
			}

			$details = $restricted ? 'restricted' : 'unrestricted';
			if ( ! $this->log( $user_id, 'restrict', $submission_id, (int) $row['form_id'], $details ) ) {
				$this->rollback_transaction();
				return false;
			}

			if ( (int) $row['is_restricted'] !== (int) $restricted ) {
				$updated = $wpdb->update(
					$table,
					array( 'is_restricted' => (int) $restricted ),
					array( 'id' => $submission_id ),
					array( '%d' ),
					array( '%d' )
				);

				if ( false === $updated || 1 !== (int) $updated ) {
					$this->rollback_transaction();
					return false;
				}
			}

			if ( false === $wpdb->query( 'COMMIT' ) ) {
				$this->rollback_transaction();
				return false;
			}

			return true;
		} catch ( \Throwable $error ) {
			$this->rollback_transaction();
			return false;
		}
	}

	/**
	 * Best-effort rollback that never turns a failed transition into success.
	 */
	private function rollback_transaction(): void {
		global $wpdb;
		try {
			$wpdb->query( 'ROLLBACK' );
		} catch ( \Throwable $error ) {
			// The caller still returns failure; never claim the state transition succeeded.
			return;
		}
	}

	/**
	 * Verifies that a table participates in rollback-capable transactions.
	 *
	 * @param string $table Full table name derived from the trusted WP prefix.
	 * @return bool True only when the table engine is InnoDB.
	 */
	private function is_innodb_table( string $table ): bool {
		global $wpdb;

		$engine = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s',
				$table
			)
		);

		return is_string( $engine ) && 0 === strcasecmp( $engine, 'InnoDB' );
	}

	/**
	 * Logs an event without resolving or storing a client IP address.
	 *
	 * This explicit path is used for the submission processing marker. The
	 * ordinary log() method retains its existing IP-capture behavior.
	 *
	 * @param int    $user_id       The WordPress user ID performing the action.
	 * @param string $action        The action type.
	 * @param int    $submission_id The affected submission ID.
	 * @param int    $form_id       The affected form ID.
	 * @param string $created_at    UTC timestamp to store in the audit record.
	 * @return bool True if the log entry was inserted successfully.
	 */
	public function log_without_ip( int $user_id, string $action, int $submission_id, int $form_id, string $created_at ): bool {
		if ( ! in_array( $action, self::ALLOWED_ACTIONS, true ) ) {
			return false;
		}

		global $wpdb;
		$table = $wpdb->prefix . 'dsgvo_audit_log';

		$result = $wpdb->insert(
			$table,
			array(
				'user_id'       => $user_id,
				'action'        => $action,
				'submission_id' => $submission_id,
				'form_id'       => $form_id,
				'created_at'    => $created_at,
			),
			array( '%d', '%s', '%d', '%d', '%s' )
		);

		return false !== $result;
	}

	/**
	 * Retrieves audit log entries with optional filters.
	 *
	 * @param array<string, mixed> $filters {
	 *     Optional filters.
	 *     @type int    $user_id       Filter by user ID.
	 *     @type string $action        Filter by action type.
	 *     @type int    $submission_id Filter by submission ID.
	 *     @type int    $form_id       Filter by form ID.
	 * }
	 * @param int $limit  Maximum entries to return (default: 50).
	 * @param int $offset Pagination offset (default: 0).
	 * @return object[] Array of audit log entries.
	 */
	public function get_logs( array $filters = array(), int $limit = 50, int $offset = 0 ): array {
		global $wpdb;

		$table = $wpdb->prefix . 'dsgvo_audit_log';

		$where  = array();
		$values = array();

		if ( ! empty( $filters['user_id'] ) ) {
			$where[]  = '`user_id` = %d';
			$values[] = (int) $filters['user_id'];
		}

		if ( ! empty( $filters['action'] ) && in_array( $filters['action'], self::ALLOWED_ACTIONS, true ) ) {
			$where[]  = '`action` = %s';
			$values[] = $filters['action'];
		}

		if ( ! empty( $filters['submission_id'] ) ) {
			$where[]  = '`submission_id` = %d';
			$values[] = (int) $filters['submission_id'];
		}

		if ( ! empty( $filters['form_id'] ) ) {
			$where[]  = '`form_id` = %d';
			$values[] = (int) $filters['form_id'];
		}

		$where_clause = '';
		if ( ! empty( $where ) ) {
			$where_clause = 'WHERE ' . implode( ' AND ', $where );
		}

		$limit  = max( 1, min( $limit, 200 ) );
		$offset = max( 0, $offset );

		// SEC-SQL-01: Prepared statement.
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Hardcoded table name; $where_clause built from validated %d/%s placeholders matching $values by construction.
		$sql = "SELECT * FROM `{$table}` {$where_clause} ORDER BY `created_at` DESC LIMIT %d OFFSET %d";

		$values[] = $limit;
		$values[] = $offset;

		$results = $wpdb->get_results(
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $sql passed to prepare(); dynamic WHERE built from validated placeholders matching $values by construction.
			$wpdb->prepare( $sql, ...$values )
		);

		return is_array( $results ) ? $results : array();
	}

	/**
	 * Counts audit log entries matching the given filters.
	 *
	 * @param array<string, mixed> $filters Same filters as get_logs().
	 * @return int Total count of matching entries.
	 */
	public function count_logs( array $filters = array() ): int {
		global $wpdb;

		$table = $wpdb->prefix . 'dsgvo_audit_log';

		$where  = array();
		$values = array();

		if ( ! empty( $filters['user_id'] ) ) {
			$where[]  = '`user_id` = %d';
			$values[] = (int) $filters['user_id'];
		}

		if ( ! empty( $filters['action'] ) && in_array( $filters['action'], self::ALLOWED_ACTIONS, true ) ) {
			$where[]  = '`action` = %s';
			$values[] = $filters['action'];
		}

		if ( ! empty( $filters['submission_id'] ) ) {
			$where[]  = '`submission_id` = %d';
			$values[] = (int) $filters['submission_id'];
		}

		if ( ! empty( $filters['form_id'] ) ) {
			$where[]  = '`form_id` = %d';
			$values[] = (int) $filters['form_id'];
		}

		$where_clause = '';
		if ( ! empty( $where ) ) {
			$where_clause = 'WHERE ' . implode( ' AND ', $where );
		}

		// SEC-SQL-01: Always use prepared statement, even without filters.
		if ( empty( $values ) ) {
			$count = $wpdb->get_var(
				$wpdb->prepare( "SELECT COUNT(*) FROM `{$table}` WHERE 1 = %d", 1 )
			);
		} else {
			$count = $wpdb->get_var(
				// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $sql passed to prepare(); dynamic WHERE built from validated placeholders matching $values by construction.
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Hardcoded table name; $where_clause built from validated %d/%s placeholders matching $values by construction.
					"SELECT COUNT(*) FROM `{$table}` {$where_clause}",
					...$values
				)
			);
		}

		return (int) $count;
	}

	/**
	 * Anonymizes IP addresses older than 90 days (SEC-AUDIT-04).
	 *
	 * DSGVO: IP address is personal data. After 90 days, set to NULL.
	 * The rest of the audit entry (user_id, action, timestamp) remains
	 * until the 1-year retention period expires.
	 *
	 * Intended to be called by a WP-Cron job.
	 *
	 * @return int Number of rows updated.
	 */
	public function cleanup_ip_addresses(): int {
		global $wpdb;

		$table = $wpdb->prefix . 'dsgvo_audit_log';

		// SEC-SQL-01: Prepared statement.
		$wpdb->query(
			$wpdb->prepare(
				"UPDATE `{$table}` SET `ip_address` = NULL WHERE `ip_address` IS NOT NULL AND `created_at` < DATE_SUB(%s, INTERVAL %d DAY)",
				current_time( 'mysql', true ),
				self::IP_RETENTION_DAYS
			)
		);

		return (int) $wpdb->rows_affected;
	}

	/**
	 * Deletes audit entries older than 1 year (SEC-AUDIT-03).
	 *
	 * Retention period: 1 year. After that, entries are automatically
	 * purged. This is the ONLY deletion path — no admin UI method exists.
	 *
	 * PERF-SOLL-04: Uses batched DELETE (LIMIT 500) to avoid long-running
	 * locks on large tables.
	 *
	 * Intended to be called by a WP-Cron job.
	 *
	 * @return int Number of rows deleted.
	 */
	public function cleanup_old_entries(): int {
		global $wpdb;

		$table       = $wpdb->prefix . 'dsgvo_audit_log';
		$cutoff_date = current_time( 'mysql', true );
		$total       = 0;

		// PERF-SOLL-04: Batch-DELETE to prevent table locks on large datasets.
		do {
			// SEC-SQL-01: Prepared statement.
			$deleted = (int) $wpdb->query(
				$wpdb->prepare(
					"DELETE FROM `{$table}` WHERE `created_at` < DATE_SUB(%s, INTERVAL %d DAY) LIMIT 500",
					$cutoff_date,
					self::ENTRY_RETENTION_DAYS
				)
			);
			$total  += $deleted;
		} while ( $deleted > 0 );

		return $total;
	}

	/**
	 * Returns the client IP address, sanitized.
	 *
	 * Delegates to IpResolver which supports trusted proxy
	 * configuration (SEC-KANN-01). When no trusted proxies are
	 * configured, only REMOTE_ADDR is used (SEC-AUDIT-02).
	 *
	 * @return string|null The IP address, or null if unavailable.
	 */
	private function get_client_ip(): ?string {
		return $this->ip_resolver->resolve();
	}
}
