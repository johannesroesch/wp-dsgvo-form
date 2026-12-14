<?php
/**
 * Plugin activator.
 *
 * Creates database tables, custom roles/capabilities,
 * and schedules the DSGVO cleanup cron job.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm;

use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Auth\CapabilityManager;

defined( 'ABSPATH' ) || exit;

/**
 * Handles plugin activation.
 */
class Activator {

	/**
	 * Run on plugin activation.
	 *
	 * @return void
	 */
	public static function activate(): void {
		self::create_tables();
		self::create_roles();
		self::schedule_cron();
		self::set_default_options();
		flush_rewrite_rules();
	}

	/**
	 * Checks DB version and runs schema upgrades if needed.
	 *
	 * Called on admin_init to handle plugin updates without re-activation.
	 * dbDelta() safely applies only the differences to existing tables.
	 *
	 * @return void
	 */
	public static function maybe_upgrade(): void {
		// Process-marker schema is migrated independently of the plugin version.
		self::maybe_migrate_submission_processing_schema();
		self::maybe_migrate_deletion_schema();
		self::maybe_migrate_crypto_mac_schema();

		$stored_version = get_option( 'wpdsgvo_db_version', '0' );

		if ( WPDSGVO_VERSION === $stored_version ) {
			return;
		}

		self::create_tables();
		self::migrate_consent_locale_default();
		self::migrate_capabilities();

		// Remove deprecated CAPTCHA settings (Task #278 — now hardcoded as WPDSGVO_CAPTCHA_URL constant).
		delete_option( 'wpdsgvo_captcha_provider' );
		delete_option( 'wpdsgvo_captcha_base_url' );
		delete_option( 'wpdsgvo_captcha_sitekey' );
		delete_option( 'wpdsgvo_captcha_sri_hash' );

		update_option( 'wpdsgvo_db_version', WPDSGVO_VERSION );
	}

	/**
	 * Adds processing-marker columns to existing installations.
	 *
	 * The dedicated guard ensures this migration also runs when the plugin
	 * version did not change. Existing rows remain NULL/NULL and the migration
	 * can safely retry if the database reports an error.
	 *
	 * @return void
	 */
	public static function maybe_migrate_submission_processing_schema(): void {
		if ( '1' === get_option( 'wpdsgvo_processing_schema_version', '0' ) ) {
			return;
		}

		global $wpdb;
		$table = $wpdb->prefix . 'dsgvo_submissions';
		if ( ! self::submission_table_exists( $table ) ) {
			return;
		}

		self::migrate_processing_columns( $table );
	}

	/**
	 * Adds deletion and crypto-version markers to existing installations.
	 *
	 * The migration is idempotent, independent of the plugin version, and sets
	 * its guard only after all affected tables and columns have been verified.
	 *
	 * @return void
	 */
	public static function maybe_migrate_deletion_schema(): void {
		if ( '1' === get_option( 'wpdsgvo_deletion_schema_version', '0' ) ) {
			return;
		}

		global $wpdb;
		$columns_by_table = array(
			$wpdb->prefix . 'dsgvo_forms'            => array(
				'deletion_pending' => 'tinyint(1) NOT NULL DEFAULT 0',
				'crypto_version'   => 'tinyint(1) unsigned NOT NULL DEFAULT 0',
			),
			$wpdb->prefix . 'dsgvo_submissions'      => array(
				'deletion_pending' => 'tinyint(1) NOT NULL DEFAULT 0',
				'crypto_version'   => 'tinyint(1) unsigned NOT NULL DEFAULT 0',
			),
			$wpdb->prefix . 'dsgvo_submission_files' => array(
				'crypto_version' => 'tinyint(1) unsigned NOT NULL DEFAULT 0',
			),
		);

		foreach ( $columns_by_table as $table => $additions ) {
			if ( ! self::submission_table_exists( $table ) ) {
				return;
			}

			$columns = $wpdb->get_results( "SHOW COLUMNS FROM `{$table}`", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table name from the WordPress prefix.
			if ( ! is_array( $columns ) ) {
				return;
			}

			$existing = array_column( $columns, 'Field' );
			foreach ( $additions as $column => $definition ) {
				if ( in_array( $column, $existing, true ) ) {
					continue;
				}

				if ( false === $wpdb->query( "ALTER TABLE `{$table}` ADD COLUMN `{$column}` {$definition}" ) ) { // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table, column, and definition are constants/derived from a trusted local map.
					return;
				}
			}
		}

		foreach ( $columns_by_table as $table => $additions ) {
			$columns = $wpdb->get_results( "SHOW COLUMNS FROM `{$table}`", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table name from the WordPress prefix.
			if ( ! is_array( $columns ) ) {
				return;
			}

			$existing = array_column( $columns, 'Field' );
			if ( array_diff( array_keys( $additions ), $existing ) ) {
				return;
			}
		}

		update_option( 'wpdsgvo_deletion_schema_version', '1' );
	}

	/**
	 * Adds nullable crypto-authentication metadata without changing legacy data.
	 *
	 * Existing V0 rows remain unsigned (NULL) until the explicit signing
	 * migration is implemented by the crypto owner. This method only changes schema.
	 *
	 * @return void
	 */
	public static function maybe_migrate_crypto_mac_schema(): void {
		if ( '1' === get_option( 'wpdsgvo_crypto_mac_schema_version', '0' ) ) {
			return;
		}

		global $wpdb;
		$columns_by_table = array(
			$wpdb->prefix . 'dsgvo_forms'            => array( 'crypto_mac' => 'char(64) DEFAULT NULL' ),
			$wpdb->prefix . 'dsgvo_submissions'      => array( 'crypto_mac' => 'char(64) DEFAULT NULL' ),
			$wpdb->prefix . 'dsgvo_submission_files' => array(
				'crypto_mac'         => 'char(64) DEFAULT NULL',
				'crypto_cipher_hash' => 'char(64) DEFAULT NULL',
			),
		);

		foreach ( $columns_by_table as $table => $additions ) {
			if ( ! self::submission_table_exists( $table ) ) {
				return;
			}

			$columns = $wpdb->get_results( "SHOW COLUMNS FROM `{$table}`", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table name from the WordPress prefix.
			if ( ! is_array( $columns ) ) {
				return;
			}

			$existing = array_column( $columns, 'Field' );
			foreach ( $additions as $column => $definition ) {
				if ( in_array( $column, $existing, true ) ) {
					continue;
				}

				if ( false === $wpdb->query( "ALTER TABLE `{$table}` ADD COLUMN `{$column}` {$definition}" ) ) { // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table and column definitions from a hardcoded local map.
					return;
				}
			}
		}

		foreach ( $columns_by_table as $table => $additions ) {
			$columns = $wpdb->get_results( "SHOW COLUMNS FROM `{$table}`", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table name from the WordPress prefix.
			if ( ! is_array( $columns ) ) {
				return;
			}

			$existing = array_column( $columns, 'Field' );
			if ( array_diff( array_keys( $additions ), $existing ) ) {
				return;
			}
		}

		update_option( 'wpdsgvo_crypto_mac_schema_version', '1' );
	}

	/**
	 * Checks for the submission table without querying a possibly absent table.
	 *
	 * @param string $table Trusted submission table name.
	 * @return bool Whether the exact table exists.
	 */
	private static function submission_table_exists( string $table ): bool {
		global $wpdb;

		$query                    = $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) );
		$previous_suppress_errors = $wpdb->suppress_errors();
		try {
			$result = $wpdb->query( $query );
		} finally {
			$wpdb->suppress_errors( $previous_suppress_errors );
		}

		if ( false === $result ) {
			error_log( '[wp-dsgvo-form] Could not check for the submissions table during schema migration.' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Controlled diagnostic without database details or personal data.
			return false;
		}

		if ( 0 === $result ) {
			return false;
		}

		return $table === $wpdb->get_var();
	}

	/**
	 * Adds and verifies the processing marker columns before setting the guard.
	 *
	 * @param string $table Trusted submission table name.
	 * @return void
	 */
	private static function migrate_processing_columns( string $table ): void {
		global $wpdb;

		$columns = $wpdb->get_results( "SHOW COLUMNS FROM `{$table}`", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table name from the WordPress prefix.
		if ( ! is_array( $columns ) ) {
			return;
		}

		$column_names = array_column( $columns, 'Field' );
		$additions    = array();

		if ( ! in_array( 'processed_by', $column_names, true ) ) {
			$additions[] = 'ADD COLUMN processed_by bigint(20) unsigned NULL DEFAULT NULL AFTER is_restricted';
		}

		if ( ! in_array( 'processed_at', $column_names, true ) ) {
			$additions[] = 'ADD COLUMN processed_at datetime NULL DEFAULT NULL AFTER processed_by';
		}

		if ( ! empty( $additions ) && false === $wpdb->query( "ALTER TABLE `{$table}` " . implode( ', ', $additions ) ) ) { // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table and hardcoded column definitions.
			return;
		}

		$columns = $wpdb->get_results( "SHOW COLUMNS FROM `{$table}`", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Trusted table name from the WordPress prefix.
		if ( ! is_array( $columns ) ) {
			return;
		}

		$column_names = array_column( $columns, 'Field' );
		if ( in_array( 'processed_by', $column_names, true ) && in_array( 'processed_at', $column_names, true ) ) {
			update_option( 'wpdsgvo_processing_schema_version', '1' );
		}
	}

	/**
	 * Migrates existing empty consent_locale values to 'de_DE'.
	 *
	 * One-time data migration for DPO-FINDING-13: Submissions created
	 * before the DEFAULT change retain an empty consent_locale. This
	 * backfills them with the site default.
	 *
	 * @return void
	 */
	private static function migrate_consent_locale_default(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'dsgvo_submissions';

		$wpdb->query(
			$wpdb->prepare(
				"UPDATE `{$table}` SET consent_locale = %s WHERE consent_locale = ''",
				'de_DE'
			)
		);
	}

	/**
	 * Migrates role-based users to capability-based access.
	 *
	 * Separate version guard (wpdsgvo_cap_migration_version) to decouple
	 * capability migration from schema upgrades. Idempotent — safe to re-run.
	 *
	 * Phase 1: Register new capabilities (dsgvo_form_recipient on admin role).
	 * Phase 2: Map existing role users to user-level capabilities:
	 *   - wp_dsgvo_form_reader    → dsgvo_form_view_submissions + dsgvo_form_recipient
	 *   - wp_dsgvo_form_supervisor → view_submissions + view_all_submissions + export + recipient
	 *   - delete_submissions is NOT migrated (SEC-ARCH-03: admin-only)
	 *
	 * DPO-SOLL-F06: All grants are audit-logged via CapabilityManager.
	 *
	 * @return void
	 */
	private static function migrate_capabilities(): void {
		$cap_version = get_option( 'wpdsgvo_cap_migration_version', '0' );

		if ( version_compare( $cap_version, '1', '>=' ) ) {
			return;
		}

		// Phase 1: Ensure dsgvo_form_recipient cap exists on admin role.
		$admin_role = get_role( 'administrator' );
		if ( $admin_role ) {
			$admin_role->add_cap( 'dsgvo_form_recipient' );
		}

		// Phase 2: Migrate role-based users to user-level capabilities.
		$capability_manager = new CapabilityManager( new AuditLogger() );
		$granted_by         = get_current_user_id();

		// WP-CLI without --user flag returns 0 → fall back to first admin for audit attribution.
		if ( 0 === $granted_by ) {
			$admins = get_users(
				array(
					'role'    => 'administrator',
					'number'  => 1,
					'orderby' => 'ID',
					'order'   => 'ASC',
					'fields'  => 'ID',
				)
			);
			if ( ! empty( $admins ) ) {
				$granted_by = (int) $admins[0];
			}
		}

		$role_cap_map = array(
			'wp_dsgvo_form_reader'     => array(
				'dsgvo_form_view_submissions',
				'dsgvo_form_recipient',
			),
			'wp_dsgvo_form_supervisor' => array(
				'dsgvo_form_view_submissions',
				'dsgvo_form_view_all_submissions',
				'dsgvo_form_export',
				'dsgvo_form_recipient',
			),
		);

		foreach ( $role_cap_map as $role_slug => $caps ) {
			self::migrate_users_from_role( $role_slug, $caps, $capability_manager, $granted_by );
		}

		update_option( 'wpdsgvo_cap_migration_version', '1' );
	}

	/**
	 * Migrates all users of a given role to user-level capabilities.
	 *
	 * Processes in batches of 100 to avoid memory issues on large sites (PERF-SOLL).
	 * Uses CapabilityManager for audit-logged capability grants (DPO-SOLL-F06).
	 *
	 * @param string             $role_slug          Role to migrate from.
	 * @param string[]           $caps               Capabilities to grant to each user.
	 * @param CapabilityManager  $capability_manager Audited capability manager.
	 * @param int                $granted_by         User ID performing the migration.
	 * @return void
	 */
	private static function migrate_users_from_role(
		string $role_slug,
		array $caps,
		CapabilityManager $capability_manager,
		int $granted_by
	): void {
		$batch_size = 100;
		$offset     = 0;

		do {
			$users = get_users(
				array(
					'role'   => $role_slug,
					'number' => $batch_size,
					'offset' => $offset,
					'fields' => 'ID',
				)
			);

			foreach ( $users as $user_id ) {
				foreach ( $caps as $cap ) {
					$capability_manager->grant( (int) $user_id, $cap, $granted_by, 'migration' );
				}
			}

			$user_count = count( $users );
			$offset    += $batch_size;
		} while ( $user_count === $batch_size );
	}

	/**
	 * Create all custom database tables via dbDelta.
	 *
	 * Tables: dsgvo_forms, dsgvo_fields, dsgvo_submissions,
	 * dsgvo_submission_files, dsgvo_form_recipients, dsgvo_audit_log.
	 *
	 * @return void
	 */
	private static function create_tables(): void {
		global $wpdb;

		$charset_collate = $wpdb->get_charset_collate();
		$prefix          = $wpdb->prefix;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		// 1. Forms.
		dbDelta(
			"CREATE TABLE {$prefix}dsgvo_forms (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				title varchar(255) NOT NULL,
				slug varchar(255) NOT NULL,
				description text,
				success_message text,
				email_subject varchar(255),
				email_template text,
				is_active tinyint(1) NOT NULL DEFAULT 1,
				captcha_enabled tinyint(1) NOT NULL DEFAULT 1,
				locale_override varchar(10) DEFAULT NULL,
				retention_days int unsigned NOT NULL DEFAULT 90,
				legal_basis varchar(50) NOT NULL DEFAULT 'consent',
				purpose text,
				consent_text text,
				consent_version int unsigned NOT NULL DEFAULT 1,
				deletion_pending tinyint(1) NOT NULL DEFAULT 0,
				crypto_version tinyint(1) unsigned NOT NULL DEFAULT 0,
				crypto_mac char(64) DEFAULT NULL,
				encrypted_dek text NOT NULL,
				dek_iv varchar(48) NOT NULL,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				updated_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				UNIQUE KEY slug (slug),
				KEY is_active (is_active)
			) {$charset_collate};"
		);

		// 2. Fields.
		dbDelta(
			"CREATE TABLE {$prefix}dsgvo_fields (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				form_id bigint(20) unsigned NOT NULL,
				field_type varchar(50) NOT NULL,
				label varchar(255) NOT NULL,
				name varchar(100) NOT NULL,
				placeholder varchar(255),
				is_required tinyint(1) NOT NULL DEFAULT 0,
				options text,
				validation_rules text,
				static_content text,
				file_config text,
				css_class varchar(255),
				width varchar(10) NOT NULL DEFAULT 'full',
				sort_order int unsigned NOT NULL DEFAULT 0,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				KEY form_sort (form_id,sort_order)
			) {$charset_collate};"
		);

		// 3. Submissions (encrypted).
		dbDelta(
			"CREATE TABLE {$prefix}dsgvo_submissions (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				form_id bigint(20) unsigned NOT NULL,
				encrypted_data longtext NOT NULL,
				iv varchar(48) NOT NULL,
				auth_tag varchar(48) NOT NULL,
				email_lookup_hash varchar(64) DEFAULT NULL,
				is_read tinyint(1) NOT NULL DEFAULT 0,
				is_restricted tinyint(1) NOT NULL DEFAULT 0,
				deletion_pending tinyint(1) NOT NULL DEFAULT 0,
				crypto_version tinyint(1) unsigned NOT NULL DEFAULT 0,
				crypto_mac char(64) DEFAULT NULL,
				processed_by bigint(20) unsigned NULL DEFAULT NULL,
				processed_at datetime NULL DEFAULT NULL,
				consent_timestamp datetime DEFAULT NULL,
				consent_text_version int unsigned DEFAULT NULL,
				consent_locale varchar(10) NOT NULL DEFAULT 'de_DE',
				consent_version_id bigint(20) unsigned DEFAULT NULL,
				submitted_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				expires_at datetime DEFAULT NULL,
				PRIMARY KEY  (id),
				KEY form_submitted (form_id,submitted_at),
				KEY expires_at (expires_at),
				KEY is_read (is_read),
				KEY email_lookup_hash (email_lookup_hash),
				KEY is_restricted (is_restricted)
			) {$charset_collate};"
		);

		// 4. Submission files (encrypted).
		dbDelta(
			"CREATE TABLE {$prefix}dsgvo_submission_files (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				submission_id bigint(20) unsigned NOT NULL,
				field_id bigint(20) unsigned NOT NULL,
				file_path varchar(512) NOT NULL,
				original_name varchar(255) NOT NULL,
				mime_type varchar(100) NOT NULL,
				file_size bigint unsigned NOT NULL,
				encrypted_key text NOT NULL,
				crypto_version tinyint(1) unsigned NOT NULL DEFAULT 0,
				crypto_mac char(64) DEFAULT NULL,
				crypto_cipher_hash char(64) DEFAULT NULL,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				KEY submission_id (submission_id)
			) {$charset_collate};"
		);

		// 5. Form-recipient assignments.
		dbDelta(
			"CREATE TABLE {$prefix}dsgvo_form_recipients (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				form_id bigint(20) unsigned NOT NULL,
				user_id bigint(20) unsigned NOT NULL,
				notify_email tinyint(1) NOT NULL DEFAULT 1,
				access_level varchar(20) NOT NULL DEFAULT 'reader',
				role_justification text DEFAULT NULL,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				UNIQUE KEY form_user (form_id,user_id),
				KEY user_id (user_id)
			) {$charset_collate};"
		);

		// 6. Audit log (DSGVO compliance, SEC-AUDIT-01/02).
		dbDelta(
			"CREATE TABLE {$prefix}dsgvo_audit_log (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				user_id bigint(20) unsigned NOT NULL,
				action varchar(100) NOT NULL,
				submission_id bigint(20) unsigned DEFAULT NULL,
				form_id bigint(20) unsigned DEFAULT NULL,
				ip_address varchar(45) DEFAULT NULL,
				details text,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				KEY user_action (user_id,action),
				KEY submission_id (submission_id),
				KEY form_id (form_id),
				KEY created_at (created_at)
			) {$charset_collate};"
		);

		// 7. Consent versions — per-locale versioned consent texts (Art. 7 Abs. 1 DSGVO).
		dbDelta(
			"CREATE TABLE {$prefix}dsgvo_consent_versions (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				form_id bigint(20) unsigned NOT NULL,
				locale varchar(5) NOT NULL,
				version int unsigned NOT NULL,
				consent_text text NOT NULL,
				privacy_policy_url varchar(500) DEFAULT NULL,
				valid_from datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				UNIQUE KEY form_locale_version (form_id,locale,version),
				KEY form_id (form_id)
			) {$charset_collate};"
		);

		update_option( 'wpdsgvo_db_version', WPDSGVO_VERSION );
	}

	/**
	 * Create custom roles and capabilities.
	 *
	 * @return void
	 */
	private static function create_roles(): void {
		// Reader role for form recipients (SEC-AUTH-01).
		add_role(
			'wp_dsgvo_form_reader',
			__( 'DSGVO-Formular Empfaenger', 'wp-dsgvo-form' ),
			array(
				'read'                        => true,
				'dsgvo_form_view_submissions' => true,
			)
		);

		// Supervisor role for cross-form access (SEC-AUTH-01).
		add_role(
			'wp_dsgvo_form_supervisor',
			__( 'DSGVO-Formular Supervisor', 'wp-dsgvo-form' ),
			array(
				'read'                            => true,
				'dsgvo_form_view_submissions'     => true,
				'dsgvo_form_view_all_submissions' => true,
				'dsgvo_form_export'               => true,
			)
		);

		// Grant all DSGVO capabilities to administrators (SEC-AUTH-03).
		$admin_role = get_role( 'administrator' );
		if ( $admin_role ) {
			$admin_role->add_cap( 'dsgvo_form_manage' );
			$admin_role->add_cap( 'dsgvo_form_view_submissions' );
			$admin_role->add_cap( 'dsgvo_form_view_all_submissions' );
			$admin_role->add_cap( 'dsgvo_form_delete_submissions' );
			$admin_role->add_cap( 'dsgvo_form_export' );
		}
	}

	/**
	 * Schedule the hourly DSGVO cleanup cron job.
	 *
	 * @return void
	 */
	private static function schedule_cron(): void {
		if ( ! wp_next_scheduled( 'dsgvo_form_cleanup' ) ) {
			wp_schedule_event( time(), 'hourly', 'dsgvo_form_cleanup' );
		}
	}

	/**
	 * Store default plugin options.
	 *
	 * @return void
	 */
	private static function set_default_options(): void {
		add_option( 'wpdsgvo_version', WPDSGVO_VERSION );
	}
}
