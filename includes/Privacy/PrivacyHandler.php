<?php
/**
 * WordPress Privacy Data Exporter and Eraser (Art. 15 + 17 DSGVO).
 *
 * Integrates with the WordPress privacy tools (Tools → Export/Erase Personal Data)
 * to allow site admins to fulfill data subject requests.
 *
 * @package WpDsgvoForm
 * @privacy-relevant Art. 15 DSGVO — Auskunftsrecht (Exporter)
 * @privacy-relevant Art. 17 DSGVO — Recht auf Loeschung (Eraser)
 * @privacy-relevant Art. 18 DSGVO — Einschraenkung der Verarbeitung (Eraser guard)
 */

declare(strict_types=1);

namespace WpDsgvoForm\Privacy;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Api\SubmissionDeleter;
use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;

/**
 * Registers WordPress privacy data exporter and eraser for DSGVO form submissions.
 *
 * LEGAL-F01: Uses the HMAC-SHA256 email_lookup_hash (SEC-ENC-13/14) to find
 * submissions belonging to a data subject without exposing plaintext email
 * addresses in the database.
 *
 * Processing is batched (BATCH_SIZE = 20) to handle large datasets without
 * exceeding PHP memory/time limits.
 *
 * Security requirements: SEC-ENC-09, SEC-ENC-13, SEC-DSGVO-13.
 */
class PrivacyHandler {

	/**
	 * Number of submissions to process per batch.
	 */
	private const BATCH_SIZE = 20;

	/**
	 * Plugin display name for the privacy tools UI.
	 */
	private const PLUGIN_NAME = 'WP DSGVO Form';

	private EncryptionService $encryption;
	private SubmissionDeleter $deleter;
	private AuditLogger $audit_logger;

	public function __construct(
		EncryptionService $encryption,
		SubmissionDeleter $deleter,
		AuditLogger $audit_logger
	) {
		$this->encryption   = $encryption;
		$this->deleter      = $deleter;
		$this->audit_logger = $audit_logger;
	}

	/**
	 * Registers the exporter and eraser with WordPress privacy tools.
	 *
	 * Must be called outside is_admin() — these filters fire during
	 * WP-CLI and REST API contexts as well.
	 *
	 * @return void
	 */
	public function register(): void {
		add_filter( 'wp_privacy_personal_data_exporters', array( $this, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( $this, 'register_eraser' ) );
	}

	/**
	 * Adds the plugin's data exporter to the WordPress exporter list.
	 *
	 * @param array<string, mixed> $exporters Existing exporters.
	 * @return array<string, mixed> Modified exporters.
	 */
	public function register_exporter( array $exporters ): array {
		$exporters['wp-dsgvo-form'] = array(
			'exporter_friendly_name' => self::PLUGIN_NAME,
			'callback'               => array( $this, 'export_personal_data' ),
		);

		return $exporters;
	}

	/**
	 * Adds the plugin's data eraser to the WordPress eraser list.
	 *
	 * @param array<string, mixed> $erasers Existing erasers.
	 * @return array<string, mixed> Modified erasers.
	 */
	public function register_eraser( array $erasers ): array {
		$erasers['wp-dsgvo-form'] = array(
			'eraser_friendly_name' => self::PLUGIN_NAME,
			'callback'             => array( $this, 'erase_personal_data' ),
		);

		return $erasers;
	}

	/**
	 * Exports personal data for a given email address (Art. 15 DSGVO).
	 *
	 * Looks up submissions via HMAC-SHA256 email_lookup_hash (blind index),
	 * decrypts each submission, and returns field values in WordPress export format.
	 *
	 * On decryption failure, a placeholder text is returned instead of failing
	 * the entire export — partial data is better than no data for Art. 15.
	 *
	 * @param string $email_address The data subject's email address.
	 * @param int    $page          Batch page number (1-based).
	 * @return array{data: array<int, mixed>, done: bool} WordPress exporter response.
	 *
	 * @privacy-relevant Art. 15 DSGVO — Auskunftsrecht
	 * @security-critical SEC-ENC-09 — On-the-fly decryption
	 */
	public function export_personal_data( string $email_address, int $page = 1 ): array {
		$lookup_hash = $this->encryption->calculate_email_lookup_hash( $email_address );

		// PERF-SOLL-03: Paginated query instead of loading all into memory.
		$total  = Submission::count_by_email_lookup_hash( $lookup_hash );
		$offset = ( $page - 1 ) * self::BATCH_SIZE;
		$batch  = Submission::find_by_email_lookup_hash_paginated( $lookup_hash, self::BATCH_SIZE, $offset );
		if ( empty( $batch ) ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}

		$forms = $this->preflight_export_batch( $batch );
		if ( null === $forms ) {
			return $this->privacy_export_error( __( 'Der Export wurde nicht ausgeführt, weil mindestens eine Einsendung gesperrt, in Löschung oder nicht sicher prüfbar ist.', 'wp-dsgvo-form' ) );
		}

		if ( ! $this->audit_export_batch( $batch, get_current_user_id() ) ) {
			return $this->privacy_export_error( __( 'Der Export wurde abgebrochen, weil der Zugriff nicht vollständig protokolliert werden konnte.', 'wp-dsgvo-form' ) );
		}
		if ( ! $this->revalidate_export_batch( $batch ) ) {
			return $this->privacy_export_error( __( 'Der Export wurde abgebrochen, weil sich der Zugriffsschutz während der Prüfung geändert hat. Es wurden keine Formulardaten exportiert.', 'wp-dsgvo-form' ) );
		}

		$decrypted_batch = array();
		try {
			foreach ( $batch as $submission ) {
				$form = $forms[ $submission->id ];
				$decrypted_batch[ $submission->id ] = $this->encryption->decrypt_submission_versioned(
					$submission->encrypted_data,
					$submission->iv,
					$submission->auth_tag,
					$form->encrypted_dek,
					$form->dek_iv,
					$form->id,
					$submission->id,
					$form->crypto_version,
					$submission->crypto_version,
					(string) $form->crypto_mac,
					(string) $submission->crypto_mac,
					$submission->email_lookup_hash
				);
			}
		} catch ( \Throwable $error ) {
			return $this->privacy_export_error( __( 'Der Export wurde abgebrochen, weil die verschlüsselten Daten nicht sicher entschlüsselt werden konnten. Es wurden keine Formulardaten exportiert; die gespeicherten Daten wurden nicht verändert. Bitte führen Sie die freigegebene sichere Migration aus oder wenden Sie sich an die Administration.', 'wp-dsgvo-form' ) );
		}

		$export_items = array();

		foreach ( $batch as $submission ) {
			$form = $forms[ $submission->id ];

			$data = $decrypted_batch[ $submission->id ];

			$export_data = array();

			foreach ( $data as $field_name => $field_value ) {
				$export_data[] = array(
					'name'  => $field_name,
					'value' => is_string( $field_value ) ? $field_value : wp_json_encode( $field_value ),
				);
			}

			// Add metadata fields.
			$export_data[] = array(
				'name'  => __( 'Formular', 'wp-dsgvo-form' ),
				'value' => $form->title,
			);
			$export_data[] = array(
				'name'  => __( 'Eingereicht am', 'wp-dsgvo-form' ),
				'value' => $submission->submitted_at,
			);

			if ( null !== $submission->consent_timestamp ) {
				$export_data[] = array(
					'name'  => __( 'Einwilligung erteilt am', 'wp-dsgvo-form' ),
					'value' => $submission->consent_timestamp,
				);
			}

			// DPO-SOLL-F02: Include consent version and locale in export.
			if ( null !== $submission->consent_text_version ) {
				$export_data[] = array(
					'name'  => __( 'Einwilligungstext-Version', 'wp-dsgvo-form' ),
					'value' => $submission->consent_text_version,
				);
			}

			if ( null !== $submission->consent_locale ) {
				$export_data[] = array(
					'name'  => __( 'Einwilligungs-Sprache', 'wp-dsgvo-form' ),
					'value' => $submission->consent_locale,
				);
			}

			// Art. 15 DSGVO: Include file attachment metadata in export.
			$files = Submission::get_file_metadata( $submission->id );

			if ( ! empty( $files ) ) {
				foreach ( $files as $index => $file ) {
					$export_data[] = array(
						'name'  => sprintf(
							/* translators: %d: file number */
							__( 'Dateianhang #%d', 'wp-dsgvo-form' ),
							$index + 1
						),
						'value' => sprintf(
							/* translators: 1: file name, 2: MIME type, 3: file size */
							__( '%1$s (%2$s, %3$s)', 'wp-dsgvo-form' ),
							$file->original_name,
							$file->mime_type,
							size_format( (int) $file->file_size )
						),
					);
				}
			}

			$export_items[] = array(
				'group_id'          => 'wp-dsgvo-form-submissions',
				'group_label'       => __( 'Formulareinsendungen', 'wp-dsgvo-form' ),
				'group_description' => __( 'Ueber Kontaktformulare uebermittelte Daten.', 'wp-dsgvo-form' ),
				'item_id'           => 'submission-' . $submission->id,
				'data'              => $export_data,
			);
		}

		return array(
			'data' => $export_items,
			'done' => ( $offset + self::BATCH_SIZE ) >= $total,
		);
	}

	/**
	 * Preflights every export row before audit/decryption and loads form metadata.
	 *
	 * @param Submission[] $batch Submission rows.
	 * @return array<int, Form>|null Forms indexed by submission ID, or null on failure.
	 */
	private function preflight_export_batch( array $batch ): ?array {
		$access_control = new AccessControl();
		$forms          = array();

		foreach ( $batch as $submission ) {
			$state = $access_control->get_submission_access_state( $submission->id );
			if ( null === $state || $state['deletion_pending'] || $state['is_restricted'] || $submission->is_restricted ) {
				return null;
			}

			$form = Form::find( $state['form_id'] );
			if ( null === $form ) {
				return null;
			}
			$forms[ $submission->id ] = $form;
		}

		return $forms;
	}

	/**
	 * Writes audit events for every export row before any data is delivered.
	 *
	 * @param Submission[] $batch   Submission rows.
	 * @param int          $user_id Current user ID.
	 * @return bool Whether every audit event was recorded.
	 */
	private function audit_export_batch( array $batch, int $user_id ): bool {
		try {
			foreach ( $batch as $submission ) {
				$this->audit_logger->require_log( $user_id, 'privacy_export', $submission->id, $submission->form_id );
			}
		} catch ( AuditException $error ) {
			return false;
		}

		return true;
	}

	/**
	 * Rechecks all row and parent-form states after audit and before decryption.
	 *
	 * @param Submission[] $batch Submission rows.
	 * @return bool Whether every row remains unrestricted and available.
	 */
	private function revalidate_export_batch( array $batch ): bool {
		$access_control = new AccessControl();

		foreach ( $batch as $submission ) {
			$state = $access_control->get_submission_access_state( $submission->id );
			if (
				null === $state
				|| $state['deletion_pending']
				|| $state['is_restricted']
				|| $state['form_id'] !== $submission->form_id
				|| $submission->is_restricted
			) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Erases personal data for a given email address (Art. 17 DSGVO).
	 *
	 * Looks up submissions via HMAC-SHA256 email_lookup_hash, then deletes
	 * each submission using SubmissionDeleter (cascading file cleanup).
	 *
	 * Art. 18 guard: Restricted submissions (is_restricted = true) are
	 * NOT deleted — they are retained per SEC-DSGVO-13.
	 *
	 * Audit log entries are intentionally NOT deleted — they serve as
	 * proof of lawful processing (Art. 5 Abs. 2 DSGVO accountability).
	 *
	 * @param string $email_address The data subject's email address.
	 * @param int    $page          Batch page number (1-based).
	 * @return array{items_removed: int, items_retained: bool, messages: string[], done: bool}
	 *
	 * @privacy-relevant Art. 17 DSGVO — Recht auf Loeschung
	 * @privacy-relevant Art. 18 DSGVO — Einschraenkung der Verarbeitung (guard)
	 * @privacy-relevant Art. 5 Abs. 2 DSGVO — Audit-Logs bleiben erhalten
	 */
	public function erase_personal_data( string $email_address, int $page = 1 ): array {
		$lookup_hash = $this->encryption->calculate_email_lookup_hash( $email_address );

		// FIX: Always offset=0 — deleted rows shift the window, so incrementing
		// offset would skip submissions. WordPress increments $page automatically;
		// we fetch the next batch from position 0 each time until none remain.
		$batch = Submission::find_by_email_lookup_hash_paginated( $lookup_hash, self::BATCH_SIZE, 0 );

		$items_removed  = 0;
		$items_retained = false;
		$messages       = array();
		$erase_requests = array();
		$deletable      = array();
		$access_control = new AccessControl();
		$current_user   = get_current_user_id();

		foreach ( $batch as $submission ) {
			// Art. 18 DSGVO: Do not delete restricted submissions (SEC-DSGVO-13).
			$state = $access_control->get_submission_access_state( $submission->id );
			if ( null === $state ) {
				$items_retained   = true;
				$messages[]       = __( 'Eine Einsendung konnte nicht sicher geprüft werden und wurde nicht gelöscht.', 'wp-dsgvo-form' );
				$erase_requests[] = array(
					'id'      => $submission->id,
					'form_id' => null,
				);
				continue;
			}

			$erase_requests[] = array(
				'id'      => $submission->id,
				'form_id' => $state['form_id'],
			);

			if ( $submission->is_restricted || $state['is_restricted'] ) {
				$items_retained = true;
				$messages[]     = sprintf(
					/* translators: %d: submission ID */
					__( 'Einsendung #%d ist eingeschraenkt (Art. 18 DSGVO) und wurde nicht geloescht.', 'wp-dsgvo-form' ),
					$submission->id
				);
				continue;
			}

			$deletable[] = array(
				'id'      => $submission->id,
				'form_id' => $state['form_id'],
			);
		}

		// Record this erasure request for the complete batch, including held rows.
		// The coordinator separately records each actual deletion intent.
		try {
			foreach ( $erase_requests as $entry ) {
				$this->audit_logger->require_log(
					$current_user,
					'privacy_erase',
					$entry['id'],
					$entry['form_id']
				);
			}
		} catch ( AuditException $error ) {
			return array(
				'items_removed'  => 0,
				'items_retained' => true,
				'messages'       => array( __( 'Die Löschung wurde abgebrochen, weil sie nicht vollständig protokolliert werden konnte.', 'wp-dsgvo-form' ) ),
				'done'           => true,
			);
		}

		foreach ( $deletable as $entry ) {
			// Central deletion coordinator owns pending marking and physical/database cleanup.
			$deleted = $this->deleter->delete( $entry['id'] );

			if ( $deleted ) {
				++$items_removed;
			} else {
				$items_retained = true;
				$messages[]     = __( 'Eine Einsendung konnte nicht gelöscht werden.', 'wp-dsgvo-form' );
			}
		}

		// Done when: no submissions left OR nothing was deleted this batch
		// (all restricted/failed — re-fetching offset=0 would loop forever).
		return array(
			'items_removed'  => $items_removed,
			'items_retained' => $items_retained,
			'messages'       => $messages,
			'done'           => empty( $batch ) || 0 === $items_removed,
		);
	}

	/**
	 * Returns an explicit, non-empty WordPress privacy export error item.
	 *
	 * @param string $message Safe user-facing explanation without personal data.
	 * @return array{data: array<int, mixed>, done: bool}
	 */
	private function privacy_export_error( string $message ): array {
		return array(
			'data' => array(
				array(
					'group_id'          => 'wp-dsgvo-form-export-status',
					'group_label'       => self::PLUGIN_NAME,
					'group_description' => __( 'Status des Datenexports.', 'wp-dsgvo-form' ),
					'item_id'           => 'wp-dsgvo-form-export-error',
					'data'              => array(
						array(
							'name'  => __( 'Exportstatus', 'wp-dsgvo-form' ),
							'value' => $message,
						),
					),
				),
			),
			'done' => true,
		);
	}
}
