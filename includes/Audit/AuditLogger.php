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
		'export',
		'delete',
		'restrict',
		'privacy_notice_acknowledged',
		'kek_rotation',
		'kek_rotation_rehash',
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
		if ( ! in_array( $action, self::ALLOWED_ACTIONS, true ) ) {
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
