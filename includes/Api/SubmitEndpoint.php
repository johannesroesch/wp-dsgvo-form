<?php
/**
 * REST API endpoint for public form submissions.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Api;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Captcha\CaptchaVerifier;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Models\ConsentVersion;
use WpDsgvoForm\Models\Field;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Notification\NotificationService;
use WpDsgvoForm\Security\IpResolver;
use WpDsgvoForm\Upload\FileHandler;
use WpDsgvoForm\Validation\FieldValidator;

/**
 * REST API endpoint for public form submissions.
 *
 * Handles POST /wp-json/dsgvo-form/v1/submit with strict validation
 * following the security-mandated processing order (SEC-VAL-12):
 *
 *   1. Nonce (CSRF)
 *   2. Consent (before any external request)
 *   3. CAPTCHA (external verification)
 *   4. Honeypot (bot detection)
 *   5. Field validation
 *   6. Encryption (AES-256-GCM)
 *   7. Save to DB
 *   8. Email notification
 *
 * @security-critical SEC-VAL-12 — Validation order is non-negotiable.
 * @privacy-relevant  SEC-DSGVO-04 — Hard-block on missing consent.
 */
class SubmitEndpoint {

	private const NAMESPACE = 'dsgvo-form/v1';
	private const ROUTE     = '/submit';

	/**
	 * Honeypot field name — hidden field that must remain empty.
	 */
	private const HONEYPOT_FIELD = 'website_url';

	/**
	 * Maximum submissions per IP per window (SEC-SOLL-03).
	 */
	private const RATE_LIMIT_MAX = 5;

	/**
	 * Rate-limit window in seconds (SEC-SOLL-03).
	 */
	private const RATE_LIMIT_WINDOW = 300;

	private EncryptionService $encryption;
	private CaptchaVerifier $captcha;
	private FieldValidator $validator;
	private NotificationService $notification;
	private FileHandler $file_handler;
	private IpResolver $ip_resolver;

	public function __construct(
		EncryptionService $encryption,
		CaptchaVerifier $captcha,
		FieldValidator $validator,
		NotificationService $notification,
		FileHandler $file_handler,
		?IpResolver $ip_resolver = null
	) {
		$this->encryption   = $encryption;
		$this->captcha      = $captcha;
		$this->validator    = $validator;
		$this->notification = $notification;
		$this->file_handler = $file_handler;
		$this->ip_resolver  = $ip_resolver ?? new IpResolver();
	}

	/**
	 * Registers the REST API route.
	 */
	public function register(): void {
		register_rest_route(
			self::NAMESPACE,
			self::ROUTE,
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_submission' ),
				'permission_callback' => '__return_true', // Public endpoint.
			)
		);
	}

	/**
	 * Handles a form submission request.
	 *
	 * Processing order strictly follows SEC-VAL-12:
	 * Nonce → Consent → CAPTCHA → Honeypot → Fields → Encrypt → Save → Email
	 *
	 * @param \WP_REST_Request $request The incoming request.
	 * @return \WP_REST_Response|\WP_Error Response or error.
	 */
	public function handle_submission( \WP_REST_Request $request ) {
		// ----- 0. Pre-check: Encryption available ----- //
		if ( ! $this->encryption->is_available() ) {
			return new \WP_Error(
				'encryption_unavailable',
				__( 'Das Formular ist derzeit nicht verfuegbar. Bitte kontaktieren Sie den Administrator.', 'wp-dsgvo-form' ),
				array( 'status' => 503 )
			);
		}

		// Supports both JSON (text-only forms) and multipart/form-data (file uploads).
		// get_json_params() handles application/json, get_body_params() handles $_POST.
		$params = $request->get_json_params();
		if ( empty( $params ) ) {
			$params = $request->get_body_params();
		}
		$form_id = (int) ( $params['form_id'] ?? 0 );

		// ----- Load form configuration ----- //
		$form = Form::find( $form_id );

		// ----- 1. NONCE (CSRF protection, SEC-CSRF-01/02) ----- //
		$nonce = (string) ( $params['_wpnonce'] ?? '' );

		if ( ! wp_verify_nonce( $nonce, 'dsgvo_form_submit_' . $form_id ) ) {
			return new \WP_Error(
				'nonce_invalid',
				__( 'Sicherheitspruefung fehlgeschlagen. Bitte laden Sie die Seite neu.', 'wp-dsgvo-form' ),
				array( 'status' => 403 )
			);
		}

		if ( null === $form ) {
			return new \WP_Error(
				'form_not_found',
				__( 'Das Formular wurde nicht gefunden oder ist inaktiv.', 'wp-dsgvo-form' ),
				array( 'status' => 404 )
			);
		}

		// Brief row lock/recheck after nonce; always release before remote CAPTCHA.
		$preflight = $this->preflight_form_snapshot( $form, $params );

		if ( is_wp_error( $preflight ) ) {
			return $preflight;
		}
		$form               = $preflight['form'];
		$form_snapshot      = $preflight['snapshot'];
		$rate_limit_context = $preflight['rate_limit'];

		// ----- 3. CAPTCHA (external verification, SEC-CAP-01) ----- //
		if ( $form->captcha_enabled && 'off' !== get_option( 'dsgvo_form_captcha_mode', 'always' ) ) {
			$captcha_token = (string) ( $params['captcha_token'] ?? '' );

			if ( ! $this->captcha->verify( $captcha_token ) ) {
				return new \WP_Error(
					'captcha_failed',
					__( 'CAPTCHA-Verifizierung fehlgeschlagen. Bitte versuchen Sie es erneut.', 'wp-dsgvo-form' ),
					array( 'status' => 422 )
				);
			}
		}

		// ----- 4. HONEYPOT (bot detection) ----- //
		$honeypot_value = (string) ( $params[ self::HONEYPOT_FIELD ] ?? '' );

		if ( '' !== $honeypot_value ) {
			// Silently reject — bots filled the hidden field.
			// Return success to not reveal the honeypot mechanism.
			return new \WP_REST_Response(
				array(
					'success' => true,
					'message' => $form->success_message ? $form->success_message : __( 'Ihre Einsendung wurde erfolgreich uebermittelt.', 'wp-dsgvo-form' ),
				),
				201
			);
		}

		// ----- 5. FIELD VALIDATION (SEC-VAL-01 to SEC-VAL-09) ----- //
		$fields         = Field::find_by_form_id( $form_id );
		$submitted_data = (array) ( $params['fields'] ?? array() );
		$validation     = $this->validator->validate( $submitted_data, $fields );

		if ( ! empty( $validation['errors'] ) ) {
			return new \WP_Error(
				'validation_failed',
				__( 'Bitte korrigieren Sie die markierten Felder.', 'wp-dsgvo-form' ),
				array(
					'status' => 422,
					'errors' => $validation['errors'],
				)
			);
		}

		$sanitized_data = $validation['sanitized'];

		// ----- 6. RESERVE ID, ENCRYPT, UPLOAD AND SAVE ATOMICALLY ----- //
		$submission = $this->create_submission( $request, $form, $fields, $sanitized_data, $params, $form_snapshot, $rate_limit_context );

		if ( is_wp_error( $submission ) ) {
			return $submission;
		}

		// ----- 8. EMAIL NOTIFICATION (SEC-MAIL-01 to SEC-MAIL-05) ----- //
		$this->notification->notify( $form_id, $submission->id, $form->title );

		// ----- SUCCESS ----- //
		$success_message = $form->success_message;

		if ( '' === $success_message ) {
			$success_message = __( 'Ihre Einsendung wurde erfolgreich uebermittelt.', 'wp-dsgvo-form' );
		}

		return new \WP_REST_Response(
			array(
				'success' => true,
				'message' => $success_message,
			),
			201
		);
	}

	/**
	 * Takes a short locked form/consent snapshot before any IP or CAPTCHA work.
	 *
	 * The transaction is committed before handle_submission can perform the remote
	 * CAPTCHA request. Submission creation later locks and compares this snapshot.
	 *
	 * @param Form                 $cached_form Initially loaded form.
	 * @param array<string, mixed> $params      Submitted fields and consent values.
	 * @return array{form: Form, snapshot: array<string, mixed>, rate_limit: array{key: string, count: int}|null}|\WP_Error
	 */
	private function preflight_form_snapshot( Form $cached_form, array $params ): array|\WP_Error {
		global $wpdb;
		$transaction_started = false;

		try {
			$this->assert_transactional_submission_tables();
			if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
				throw new \RuntimeException( 'Could not start form preflight transaction.' );
			}
			$transaction_started = true;

			$row = $this->lock_form_for_submission( $cached_form->id );
			if ( is_wp_error( $row ) ) {
				$wpdb->query( 'ROLLBACK' );
				$transaction_started = false;
				return $row;
			}

			if ( 1 !== (int) $row['is_active'] || 0 !== (int) $row['deletion_pending'] ) {
				$wpdb->query( 'ROLLBACK' );
				$transaction_started = false;
				return new \WP_Error(
					'form_not_found',
					__( 'Das Formular wurde nicht gefunden oder ist inaktiv.', 'wp-dsgvo-form' ),
					array( 'status' => 404 )
				);
			}

			$form = clone $cached_form;
			$this->populate_locked_form( $form, $row );
			$consent = $this->verify_consent( $form, $params );
			if ( is_wp_error( $consent ) ) {
				$wpdb->query( 'ROLLBACK' );
				$transaction_started = false;
				return $consent;
			}

			// Contract-basis submissions never resolve an IP or touch rate state.
			$rate_limit_context = null;
			if ( 'consent' === $form->legal_basis ) {
				$rate_limit_context = $this->check_rate_limit( $form->id );
				if ( is_wp_error( $rate_limit_context ) ) {
					$wpdb->query( 'ROLLBACK' );
					$transaction_started = false;
					return $rate_limit_context;
				}
			}

			if ( false === $wpdb->query( 'COMMIT' ) ) {
				throw new \RuntimeException( 'Could not commit form preflight transaction.' );
			}
			$transaction_started = false;

			return array(
				'form'       => $form,
				'rate_limit' => $rate_limit_context,
				'snapshot'   => array(
					'form'    => $this->form_snapshot( $form ),
					'consent' => $this->consent_snapshot( $consent ),
				),
			);
		} catch ( \Throwable ) {
			if ( $transaction_started ) {
				$wpdb->query( 'ROLLBACK' );
			}

			return new \WP_Error(
				'form_preflight_failed',
				__( 'Das Formular ist derzeit nicht verfuegbar. Bitte versuchen Sie es spaeter erneut.', 'wp-dsgvo-form' ),
				array( 'status' => 503 )
			);
		}
	}

	/**
	 * Copies current locked-row values needed for validation and crypto into a clone.
	 *
	 * @param Form                   $form Form object to refresh.
	 * @param array<string, mixed>   $row  Locked database row.
	 */
	private function populate_locked_form( Form $form, array $row ): void {
		$form->is_active        = 1 === (int) $row['is_active'];
		$form->deletion_pending = 0 !== (int) $row['deletion_pending'];
		$form->captcha_enabled  = 1 === (int) $row['captcha_enabled'];
		$form->legal_basis      = (string) $row['legal_basis'];
		$form->crypto_version   = (int) $row['crypto_version'];
		$form->crypto_mac       = isset( $row['crypto_mac'] ) ? (string) $row['crypto_mac'] : null;
		$form->encrypted_dek    = (string) $row['encrypted_dek'];
		$form->dek_iv           = (string) $row['dek_iv'];
		$form->retention_days   = (int) $row['retention_days'];
		$form->title            = (string) $row['title'];
		$form->success_message  = (string) $row['success_message'];
	}

	/**
	 * Captures the security-relevant form snapshot for the later storage lock.
	 *
	 * @param Form $form Fresh form object from the row lock.
	 * @return array<string, bool|int|string|null> Snapshot values.
	 */
	private function form_snapshot( Form $form ): array {
		return array(
			'id'               => $form->id,
			'is_active'        => $form->is_active,
			'deletion_pending' => $form->deletion_pending,
			'captcha_enabled'  => $form->captcha_enabled,
			'legal_basis'      => $form->legal_basis,
			'crypto_version'   => $form->crypto_version,
			'crypto_mac'       => $form->crypto_mac,
			'encrypted_dek'    => $form->encrypted_dek,
			'dek_iv'           => $form->dek_iv,
			'retention_days'   => $form->retention_days,
			'title'            => $form->title,
			'success_message'  => $form->success_message,
		);
	}

	/**
	 * Compares the newly locked form row with the post-nonce snapshot.
	 *
	 * @param array<string, mixed> $row      Current form database row.
	 * @param array<string, mixed> $snapshot Previously validated form snapshot.
	 * @return bool True only when all captured security-relevant values match.
	 */
	private function matches_form_snapshot( array $row, array $snapshot ): bool {
		$current = array(
			'id'               => (int) $row['id'],
			'is_active'        => 1 === (int) $row['is_active'],
			'deletion_pending' => 0 !== (int) $row['deletion_pending'],
			'captcha_enabled'  => 1 === (int) $row['captcha_enabled'],
			'legal_basis'      => (string) $row['legal_basis'],
			'crypto_version'   => (int) $row['crypto_version'],
			'crypto_mac'       => isset( $row['crypto_mac'] ) ? (string) $row['crypto_mac'] : null,
			'encrypted_dek'    => (string) $row['encrypted_dek'],
			'dek_iv'           => (string) $row['dek_iv'],
			'retention_days'   => (int) $row['retention_days'],
			'title'            => (string) $row['title'],
			'success_message'  => (string) $row['success_message'],
		);

		return $current === $snapshot;
	}

	/**
	 * Captures the consent proof components which must remain unchanged to storage.
	 *
	 * @param array<string, mixed> $consent Verified consent result.
	 * @return array<string, int|string|null> Consent snapshot.
	 */
	private function consent_snapshot( array $consent ): array {
		return array(
			'consent_version_id'   => isset( $consent['consent_version_id'] ) ? (int) $consent['consent_version_id'] : null,
			'consent_text_version' => isset( $consent['consent_text_version'] ) ? (int) $consent['consent_text_version'] : null,
			'consent_locale'       => isset( $consent['consent_locale'] ) ? (string) $consent['consent_locale'] : null,
		);
	}

	/**
	 * Reserves, encrypts and stores a submission and associated files atomically.
	 *
	 * @param \WP_REST_Request       $request        Incoming request.
	 * @param Form                   $form           Form configuration.
	 * @param Field[]                $fields         Form fields.
	 * @param array<string, mixed>   $sanitized_data Validated and sanitized values.
	 * @param array<string, mixed>   $params         Original submitted request parameters.
	 * @param array<string, mixed>   $snapshot       Form and consent snapshot from the post-nonce preflight.
	 * @param array{key: string, count: mixed}|null $rate_limit_context Preflight rate context for consent-basis forms only.
	 * @return Submission|\WP_Error Persisted submission or storage error.
	 */
	private function create_submission(
		\WP_REST_Request $request,
		Form $form,
		array $fields,
		array $sanitized_data,
		array $params,
		array $snapshot,
		?array $rate_limit_context
	): Submission|\WP_Error {
		global $wpdb;
		$file_results        = array();
		$transaction_started = false;
		$rate_limit_key      = is_array( $rate_limit_context ) ? $rate_limit_context['key'] : null;
		$rate_limit_count    = is_array( $rate_limit_context ) ? $rate_limit_context['count'] : null;

		try {
			$this->assert_transactional_submission_tables();
			if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
				throw new \RuntimeException( 'Could not start submission transaction.' );
			}
			$transaction_started = true;

			$locked_form = $this->lock_form_for_submission( $form->id );
			if ( is_wp_error( $locked_form ) || ! $this->matches_form_snapshot( $locked_form, $snapshot['form'] ) ) {
				$wpdb->query( 'ROLLBACK' );
				$transaction_started = false;
				return new \WP_Error(
					'form_changed',
					__( 'Das Formular wurde waehrend der Uebermittlung geaendert. Bitte laden Sie die Seite neu.', 'wp-dsgvo-form' ),
					array( 'status' => 409 )
				);
			}

			$form = clone $form;
			$this->populate_locked_form( $form, $locked_form );
			$consent_result = $this->verify_consent( $form, $params );
			if ( is_wp_error( $consent_result ) || $this->consent_snapshot( $consent_result ) !== $snapshot['consent'] ) {
				$wpdb->query( 'ROLLBACK' );
				$transaction_started = false;
				return new \WP_Error(
					'form_changed',
					__( 'Rechtsgrundlage oder Einwilligungsversion hat sich geaendert. Bitte laden Sie die Seite neu.', 'wp-dsgvo-form' ),
					array( 'status' => 409 )
				);
			}

			$submission_id = $this->reserve_submission_id( $form->id );

			$submission                 = $this->build_submission(
				$form,
				array(
					'encrypted_data' => '',
					'iv'             => '',
					'auth_tag'       => '',
				),
				$consent_result,
				$sanitized_data
			);
			$submission->id             = $submission_id;
			$submission->crypto_version = 1;

			$encrypted = $this->encryption->encrypt_submission_versioned(
				$sanitized_data,
				$form->encrypted_dek,
				$form->dek_iv,
				$form->id,
				$submission_id,
				$form->crypto_version,
				(string) $form->crypto_mac,
				$submission->email_lookup_hash
			);

			$submission->encrypted_data = $encrypted['encrypted_data'];
			$submission->iv             = $encrypted['iv'];
			$submission->auth_tag       = $encrypted['auth_tag'];
			$submission->crypto_mac     = $encrypted['crypto_mac'];

			$file_results = $this->process_file_uploads( $request, $form, $fields, $submission_id );
			if ( is_wp_error( $file_results ) ) {
				$wpdb->query( 'ROLLBACK' );
				$transaction_started = false;
				return $file_results;
			}

			$submission_data = $this->submission_to_db_array( $submission );
			$updated         = $wpdb->update(
				Submission::get_table_name(),
				$submission_data,
				array( 'id' => $submission_id ),
				$this->submission_to_db_formats( $submission_data ),
				array( '%d' )
			);
			if ( false === $updated || 0 === $updated ) {
				throw new \RuntimeException( 'Failed to finalize encrypted submission row.' );
			}

			$this->save_file_records( $submission_id, $file_results );
			if ( false === $wpdb->query( 'COMMIT' ) ) {
				throw new \RuntimeException( 'Could not commit submission transaction.' );
			}
			$transaction_started = false;
		} catch ( \Throwable ) {
			if ( $transaction_started ) {
				$wpdb->query( 'ROLLBACK' );
			}
			$this->cleanup_uploaded_files( $file_results );

			return new \WP_Error(
				'save_failed',
				__( 'Ein interner Fehler ist aufgetreten. Bitte versuchen Sie es spaeter erneut.', 'wp-dsgvo-form' ),
				array( 'status' => 500 )
			);
		}

		// Best-effort counter write only after committed storage; use the observed count without rereading.
		if ( null !== $rate_limit_key && is_int( $rate_limit_count ) ) {
			if ( ! $this->record_successful_submission( $rate_limit_key, $rate_limit_count ) ) {
				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- A committed submission cannot be rolled back when the rate-counter backend fails.
				error_log( 'wp-dsgvo-form: failed to persist a successful submission rate-limit counter.' );
			}
		}

		return $submission;
	}

	/**
	 * Verifies consent based on the form's legal basis.
	 *
	 * SEC-DSGVO-04: Hard-block if consent is required but not given.
	 * Must run BEFORE CAPTCHA (SEC-VAL-12 step 2) to avoid external
	 * requests without legal basis.
	 *
	 * DPO-FINDING-14: Uses the client-provided consent_version_id
	 * (from the hidden input rendered at page load time) instead of
	 * looking up the latest version at submit time. This ensures the
	 * recorded version matches what the user actually saw (Art. 7 Abs. 1).
	 *
	 * @param Form                 $form   The form configuration.
	 * @param array<string, mixed> $params The submitted parameters.
	 * @return array<string, mixed>|\WP_Error Consent metadata on success, WP_Error on failure.
	 *
	 * @privacy-relevant SEC-DSGVO-04, SEC-DSGVO-06, DPO-FINDING-13, DPO-FINDING-14
	 */
	private function verify_consent( Form $form, array $params ) {
		// SEC-DSGVO-14: Only require consent checkbox for legal_basis = 'consent'.
		// ARCH-v104-03: Consent parameters (consent_version_id, consent_locale, consent_given)
		// are explicitly ignored for non-consent legal bases. No consent data is stored.
		if ( 'consent' !== $form->legal_basis ) {
			return array(
				'consent_text_version' => null,
				'consent_version_id'   => null,
				'consent_timestamp'    => null,
				'consent_locale'       => null,
			);
		}

		$consent_given = (bool) ( $params['consent_given'] ?? false );

		if ( ! $consent_given ) {
			// SEC-DSGVO-04: Hard-block — no data stored, no external requests.
			return new \WP_Error(
				'consent_missing',
				__( 'Sie muessen der Datenverarbeitung zustimmen, um das Formular absenden zu koennen.', 'wp-dsgvo-form' ),
				array( 'status' => 422 )
			);
		}

		// DPO-FINDING-13: consent_locale is required — fail-closed.
		$consent_locale = (string) ( $params['consent_locale'] ?? '' );

		if ( '' === $consent_locale ) {
			return new \WP_Error(
				'consent_locale_missing',
				__( 'Die Sprache der Einwilligungserklaerung konnte nicht ermittelt werden.', 'wp-dsgvo-form' ),
				array( 'status' => 422 )
			);
		}

		// Validate locale format (e.g. de_DE, en_US).
		if ( ! preg_match( '/^[a-z]{2}_[A-Z]{2}$/', $consent_locale ) ) {
			return new \WP_Error(
				'consent_locale_invalid',
				__( 'Ungueltiges Locale-Format.', 'wp-dsgvo-form' ),
				array( 'status' => 422 )
			);
		}

		// ARCH-v104-02 / DECISION-LOCALE-01: Validate against supported locales whitelist.
		$supported_locales = apply_filters( 'wpdsgvo_supported_locales', ConsentVersion::SUPPORTED_LOCALES );

		if ( ! array_key_exists( $consent_locale, $supported_locales ) ) {
			return new \WP_Error(
				'consent_locale_unsupported',
				__( 'Die angegebene Sprache wird nicht unterstuetzt.', 'wp-dsgvo-form' ),
				array( 'status' => 422 )
			);
		}

		// DPO-FINDING-14: Use client-provided consent_version_id (rendered at page load).
		// This ensures we record the version the user actually saw, not the latest at submit time.
		$client_version_id = (int) ( $params['consent_version_id'] ?? 0 );

		if ( $client_version_id < 1 ) {
			// Fail-closed: client did not send a consent version.
			return new \WP_Error(
				'consent_version_missing',
				__( 'Die Einwilligungsversion konnte nicht ermittelt werden. Bitte laden Sie die Seite neu.', 'wp-dsgvo-form' ),
				array( 'status' => 422 )
			);
		}

		// Validate: consent version must exist and belong to this form + locale.
		$consent_version = ConsentVersion::find( $client_version_id );

		if ( null === $consent_version ) {
			return new \WP_Error(
				'consent_version_invalid',
				__( 'Die angegebene Einwilligungsversion existiert nicht. Bitte laden Sie die Seite neu.', 'wp-dsgvo-form' ),
				array( 'status' => 409 )
			);
		}

		if ( $consent_version->form_id !== $form->id ) {
			return new \WP_Error(
				'consent_version_invalid',
				__( 'Die angegebene Einwilligungsversion gehoert nicht zu diesem Formular.', 'wp-dsgvo-form' ),
				array( 'status' => 422 )
			);
		}

		if ( $consent_version->locale !== $consent_locale ) {
			// DPO-FINDING-15: Locale-spoofing mitigated — version implies locale.
			return new \WP_Error(
				'consent_locale_mismatch',
				__( 'Die Sprache der Einwilligungserklaerung stimmt nicht mit der Version ueberein.', 'wp-dsgvo-form' ),
				array( 'status' => 422 )
			);
		}

		return array(
			'consent_text_version' => $consent_version->version,
			'consent_version_id'   => $consent_version->id,
			'consent_timestamp'    => current_time( 'mysql', true ),
			'consent_locale'       => $consent_locale,
		);
	}

	/**
	 * Ensures form, submission, and file tables support the required transaction.
	 *
	 * @throws \RuntimeException If a table is missing or is not InnoDB.
	 */
	private function assert_transactional_submission_tables(): void {
		global $wpdb;

		$tables = array(
			Form::get_table_name(),
			Submission::get_table_name(),
			Submission::get_files_table_name(),
		);

		foreach ( $tables as $table ) {
			$status = $wpdb->get_row(
				$wpdb->prepare( 'SHOW TABLE STATUS WHERE Name = %s', $table ),
				ARRAY_A
			);

			if ( ! is_array( $status ) || 'INNODB' !== strtoupper( (string) ( $status['Engine'] ?? '' ) ) ) {
				throw new \RuntimeException( 'Form and submission storage tables must use InnoDB.' );
			}
		}
	}

	/**
	 * Locks and reads the current form row inside an InnoDB transaction.
	 *
	 * @param int $form_id Form primary key.
	 * @return array<string, mixed>|\WP_Error Locked row values or missing-form error.
	 */
	private function lock_form_for_submission( int $form_id ): array|\WP_Error {
		global $wpdb;
		$table = Form::get_table_name();

		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT id, is_active, deletion_pending, captcha_enabled, crypto_version, crypto_mac, encrypted_dek, dek_iv, retention_days, legal_basis, title, success_message FROM `{$table}` WHERE id = %d FOR UPDATE",
				$form_id
			),
			ARRAY_A
		);

		if ( ! is_array( $row ) ) {
			return new \WP_Error(
				'form_not_found',
				__( 'Das Formular wurde nicht gefunden oder ist inaktiv.', 'wp-dsgvo-form' ),
				array( 'status' => 404 )
			);
		}

		return $row;
	}

	/**
	 * Reserves a submission ID inside the open transaction.
	 *
	 * The row contains only empty encrypted columns until encryption and file
	 * storage complete. It must never be committed in this placeholder state.
	 *
	 * @param int $form_id Form primary key.
	 * @return int Reserved submission primary key.
	 * @throws \RuntimeException If the placeholder cannot be inserted.
	 */
	private function reserve_submission_id( int $form_id ): int {
		global $wpdb;

		$inserted = $wpdb->insert(
			Submission::get_table_name(),
			array(
				'form_id'        => $form_id,
				'encrypted_data' => '',
				'iv'             => '',
				'auth_tag'       => '',
				'crypto_version' => 1,
			),
			array( '%d', '%s', '%s', '%s', '%d' )
		);

		if ( false === $inserted || (int) $wpdb->insert_id < 1 ) {
			throw new \RuntimeException( 'Failed to reserve submission ID.' );
		}

		return (int) $wpdb->insert_id;
	}

	/**
	 * Reserves a file-row ID inside the submission transaction before encryption.
	 *
	 * @param int $submission_id Reserved submission primary key.
	 * @param int $field_id       File field primary key.
	 * @return int Reserved file-row primary key.
	 * @throws \RuntimeException If the placeholder row cannot be inserted.
	 */
	private function reserve_file_id( int $submission_id, int $field_id ): int {
		global $wpdb;

		$inserted = $wpdb->insert(
			Submission::get_files_table_name(),
			array(
				'submission_id'  => $submission_id,
				'field_id'       => $field_id,
				'file_path'      => '',
				'original_name'  => '',
				'mime_type'      => '',
				'file_size'      => 0,
				'encrypted_key'  => '',
				'crypto_version' => 1,
			),
			array( '%d', '%d', '%s', '%s', '%s', '%d', '%s', '%d' )
		);

		if ( false === $inserted || (int) $wpdb->insert_id < 1 ) {
			throw new \RuntimeException( 'Failed to reserve file ID.' );
		}

		return (int) $wpdb->insert_id;
	}

	/**
	 * Converts a completed submission into DB columns for the reserved row.
	 *
	 * @param Submission $submission Completed encrypted submission.
	 * @return array<string, int|string> Persisted column values.
	 */
	private function submission_to_db_array( Submission $submission ): array {
		$data = array(
			'form_id'        => $submission->form_id,
			'encrypted_data' => $submission->encrypted_data,
			'iv'             => $submission->iv,
			'auth_tag'       => $submission->auth_tag,
			'is_read'        => (int) $submission->is_read,
			'is_restricted'  => (int) $submission->is_restricted,
			'crypto_version' => $submission->crypto_version,
			'crypto_mac'     => (string) $submission->crypto_mac,
		);

		if ( null !== $submission->expires_at ) {
			$data['expires_at'] = $submission->expires_at;
		}

		if ( null !== $submission->email_lookup_hash ) {
			$data['email_lookup_hash'] = $submission->email_lookup_hash;
		}

		if ( null !== $submission->consent_text_version ) {
			$data['consent_text_version'] = $submission->consent_text_version;
			$data['consent_version_id']   = (int) $submission->consent_version_id;
			$data['consent_timestamp']    = (string) $submission->consent_timestamp;
			$data['consent_locale']       = (string) $submission->consent_locale;
		}

		return $data;
	}

	/**
	 * Returns wpdb formats corresponding to submission_to_db_array().
	 *
	 * @param array<string, int|string> $data Column values.
	 * @return string[] Database format specifiers.
	 */
	private function submission_to_db_formats( array $data ): array {
		$formats = array();
		foreach ( $data as $value ) {
			$formats[] = is_int( $value ) ? '%d' : '%s';
		}

		return $formats;
	}

	/**
	 * Removes any completed encrypted uploads whose DB transaction failed.
	 *
	 * @param array<int, array<string, mixed>> $file_results Successful file results.
	 */
	private function cleanup_uploaded_files( array $file_results ): void {
		foreach ( $file_results as $file ) {
			if ( isset( $file['file_path'] ) && is_string( $file['file_path'] ) && '' !== $file['file_path'] ) {
				$this->file_handler->delete_file( $file['file_path'] );
			}
		}
	}

	/**
	 * Processes file uploads for file-type fields.
	 *
	 * @param \WP_REST_Request $request The incoming request.
	 * @param Form             $form    The form configuration.
	 * @param Field[]          $fields  The field definitions.
	 * @param int              $submission_id Reserved submission ID for AAD.
	 * @return array<int, array<string, mixed>>|\WP_Error Array of file results or WP_Error.
	 */
	private function process_file_uploads( \WP_REST_Request $request, Form $form, array $fields, int $submission_id ): array|\WP_Error {
		$file_results = array();
		$files        = $request->get_file_params();

		foreach ( $fields as $field ) {
			if ( 'file' !== $field->field_type ) {
				continue;
			}

			if ( ! isset( $files[ $field->name ] ) || UPLOAD_ERR_NO_FILE === $files[ $field->name ]['error'] ) {
				if ( $field->is_required ) {
					$this->cleanup_uploaded_files( $file_results );
					return new \WP_Error(
						'file_required',
						sprintf(
							/* translators: %s: field label */
							__( 'Bitte laden Sie eine Datei fuer "%s" hoch.', 'wp-dsgvo-form' ),
							$field->label
						),
						array( 'status' => 422 )
					);
				}
				continue;
			}

			$result = $this->process_single_file_upload( $files[ $field->name ], $form, $field, $submission_id );

			if ( is_wp_error( $result ) ) {
				$this->cleanup_uploaded_files( $file_results );
				return $result;
			}

			$file_results[] = $result;
		}

		return $file_results;
	}

	/**
	 * Validates and stores one uploaded file with row-bound crypto context.
	 *
	 * @param array<string, mixed> $file          Uploaded file data.
	 * @param Form                 $form          Form configuration.
	 * @param Field                $field         File field definition.
	 * @param int                  $submission_id Reserved submission ID.
	 * @return array<string, mixed>|\WP_Error Stored file metadata or error.
	 */
	private function process_single_file_upload( array $file, Form $form, Field $field, int $submission_id ): array|\WP_Error {
		$file_config   = $field->get_file_config();
		$allowed_mimes = $this->parse_allowed_mimes( $file_config );
		$max_size      = (int) ( $file_config['max_size_mb'] ?? 0 ) * 1024 * 1024;
		$file_id       = $this->reserve_file_id( $submission_id, $field->id );

		try {
			$result = $this->file_handler->handle_upload(
				$file,
				$form->id,
				$form->encrypted_dek,
				$form->dek_iv,
				$allowed_mimes,
				$max_size,
				array(
					'form_id'             => $form->id,
					'submission_id'       => $submission_id,
					'file_id'             => $file_id,
					'field_id'            => $field->id,
					'form_crypto_version' => $form->crypto_version,
					'form_crypto_mac'     => (string) $form->crypto_mac,
				)
			);
		} catch ( \RuntimeException ) {
			return new \WP_Error(
				'file_upload_failed',
				sprintf(
					/* translators: %s: field label */
					__( 'Fehler beim Hochladen der Datei fuer "%s".', 'wp-dsgvo-form' ),
					$field->label
				),
				array( 'status' => 422 )
			);
		}

		if ( 1 !== $result['crypto_version']
			|| 1 !== preg_match( '/^[a-f0-9]{64}$/D', $result['crypto_mac'] )
			|| 1 !== preg_match( '/^[a-f0-9]{64}$/D', $result['crypto_cipher_hash'] )
		) {
			$this->file_handler->delete_file( $result['file_path'] );
			return new \WP_Error(
				'file_crypto_version_invalid',
				__( 'Die Datei konnte nicht sicher verschluesselt werden.', 'wp-dsgvo-form' ),
				array( 'status' => 500 )
			);
		}

		$result['field_id'] = $field->id;
		$result['file_id']  = $file_id;

		return $result;
	}

	/**
	 * Parses allowed MIME types from field configuration.
	 *
	 * @param array<string, mixed> $file_config The field's file configuration.
	 * @return array<string, string> Map of extension => MIME type.
	 */
	private function parse_allowed_mimes( array $file_config ): array {
		if ( empty( $file_config['allowed_types'] ) ) {
			return array(); // FileHandler will use defaults.
		}

		$mime_map = array(
			'pdf'  => 'application/pdf',
			'jpg'  => 'image/jpeg',
			'jpeg' => 'image/jpeg',
			'png'  => 'image/png',
			'doc'  => 'application/msword',
			'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
		);

		$allowed = array();

		foreach ( (array) $file_config['allowed_types'] as $type ) {
			$type = strtolower( trim( $type ) );

			if ( isset( $mime_map[ $type ] ) ) {
				$allowed[ $type ] = $mime_map[ $type ];
			}
		}

		return $allowed;
	}

	/**
	 * Builds a Submission model from validated and encrypted data.
	 *
	 * @param Form                 $form            The form configuration.
	 * @param array<string, mixed> $encrypted       Encrypted data components.
	 * @param array<string, mixed> $consent_result  Consent metadata from verify_consent().
	 * @param array<string, mixed> $sanitized_data  Sanitized field values (for lookup hash).
	 * @return Submission Populated submission model (not yet saved).
	 *
	 * @privacy-relevant SEC-ENC-13/14 — Lookup hash for data subject requests.
	 *                   SEC-DSGVO-06 — Consent metadata stored unencrypted.
	 */
	private function build_submission(
		Form $form,
		array $encrypted,
		array $consent_result,
		array $sanitized_data
	): Submission {
		$submission                 = new Submission();
		$submission->form_id        = $form->id;
		$submission->encrypted_data = $encrypted['encrypted_data'];
		$submission->iv             = $encrypted['iv'];
		$submission->auth_tag       = $encrypted['auth_tag'];
		$submission->crypto_version = 1;
		$submission->is_read        = false;
		$submission->is_restricted  = false;

		// SEC-DSGVO-06: Consent data stored unencrypted for compliance proof (SEC-ENC-11).
		// ARCH-v104-03: Defense-in-depth — only store consent metadata when legal_basis is 'consent'.
		// verify_consent() already returns nulls for non-consent bases, but this guard ensures
		// no consent data leaks into the DB even if the upstream return value changes.
		if ( 'consent' === $form->legal_basis ) {
			$submission->consent_text_version = $consent_result['consent_text_version'];
			$submission->consent_version_id   = $consent_result['consent_version_id'] ?? null;
			$submission->consent_timestamp    = $consent_result['consent_timestamp'];
			$submission->consent_locale       = $consent_result['consent_locale'];
		}

		// SEC-DSGVO-08: Fail closed on invalid retention and calculate expiry.
		if ( $form->retention_days < 1 || $form->retention_days > 3650 ) {
			throw new \RuntimeException( 'Form retention period is outside the permitted range.' );
		}

		$expiry = new \DateTime( 'now', new \DateTimeZone( 'UTC' ) );
		$expiry->modify( '+' . $form->retention_days . ' days' );
		$submission->expires_at = $expiry->format( 'Y-m-d H:i:s' );

		// SEC-ENC-13/14: Lookup hash for DSGVO data subject requests (Art. 15, 17, 20).
		$email_value = $this->find_email_in_data( $sanitized_data );

		if ( null !== $email_value ) {
			$submission->email_lookup_hash = $this->encryption->calculate_email_lookup_hash( $email_value );
		}

		return $submission;
	}

	/**
	 * Saves file records associated with a submission.
	 *
	 * @param int                                   $submission_id The saved submission ID.
	 * @param array<int, array<string, mixed>> $file_results  Array of file upload results from process_file_uploads().
	 */
	private function save_file_records( int $submission_id, array $file_results ): void {
		if ( empty( $file_results ) ) {
			return;
		}

		global $wpdb;
		$table = Submission::get_files_table_name();

		foreach ( $file_results as $file ) {
			$updated = $wpdb->update(
				$table,
				array(
					'file_path'          => $file['file_path'],
					'original_name'      => $file['original_name'],
					'mime_type'          => $file['mime_type'],
					'file_size'          => $file['file_size'],
					'encrypted_key'      => $file['encrypted_key'],
					'crypto_version'     => $file['crypto_version'],
					'crypto_mac'         => $file['crypto_mac'],
					'crypto_cipher_hash' => $file['crypto_cipher_hash'],
				),
				array(
					'id'            => $file['file_id'],
					'submission_id' => $submission_id,
					'field_id'      => $file['field_id'],
				),
				array( '%s', '%s', '%s', '%d', '%s', '%d', '%s', '%s' ),
				array( '%d', '%d', '%d' )
			);

			if ( false === $updated || 0 === $updated ) {
				throw new \RuntimeException(
					sprintf( 'Failed to finalize file record for submission %d: %s', $submission_id, esc_html( $wpdb->last_error ) ) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
				);
			}
		}
	}

	/**
	 * Searches sanitized data for an email field value.
	 *
	 * Used for generating the HMAC-SHA256 lookup hash (SEC-ENC-13).
	 *
	 * @param array<string, mixed> $data Sanitized field values.
	 * @return string|null The first email address found, or null.
	 */
	private function find_email_in_data( array $data ): ?string {
		foreach ( $data as $value ) {
			if ( is_string( $value ) && is_email( $value ) ) {
				return $value;
			}
		}

		return null;
	}

	/**
	 * Checks the consent-basis rate limit while the preflight form lock is held.
	 *
	 * Uses a purpose-separated HMAC key derived from the KEK, so raw IP addresses
	 * are never retained in transient keys or values.
	 *
	 * @param int $form_id The form ID.
	 * @return array{key: string, count: int}|\WP_Error HMAC key and observed count or fail-closed error.
	 */
	private function check_rate_limit( int $form_id ): array|\WP_Error {
		$ip = $this->get_client_ip();

		if ( '' === $ip ) {
			return new \WP_Error(
				'rate_limit_unavailable',
				__( 'Das Formular ist derzeit nicht verfuegbar. Bitte versuchen Sie es spaeter erneut.', 'wp-dsgvo-form' ),
				array( 'status' => 503 )
			);
		}

		try {
			$ip_hash = $this->encryption->get_key_manager()->calculate_rate_limit_hash( $form_id, $ip );
		} catch ( \RuntimeException ) {
			return new \WP_Error(
				'rate_limit_unavailable',
				__( 'Das Formular ist derzeit nicht verfuegbar. Bitte versuchen Sie es spaeter erneut.', 'wp-dsgvo-form' ),
				array( 'status' => 503 )
			);
		}

		$transient_key = 'dsgvo_rate_' . $ip_hash;

		$stored_count = get_transient( $transient_key );
		if ( false === $stored_count ) {
			$current = 0;
		} elseif ( is_int( $stored_count ) ) {
			$current = $stored_count;
		} elseif ( is_string( $stored_count ) && ctype_digit( $stored_count ) ) {
			$current = (int) $stored_count;
		} else {
			return new \WP_Error(
				'rate_limit_unavailable',
				__( 'Das Formular ist derzeit nicht verfuegbar. Bitte versuchen Sie es spaeter erneut.', 'wp-dsgvo-form' ),
				array( 'status' => 503 )
			);
		}

		if ( $current < 0 ) {
			return new \WP_Error(
				'rate_limit_unavailable',
				__( 'Das Formular ist derzeit nicht verfuegbar. Bitte versuchen Sie es spaeter erneut.', 'wp-dsgvo-form' ),
				array( 'status' => 503 )
			);
		}

		if ( $current >= self::RATE_LIMIT_MAX ) {
			return $this->rate_limited_error();
		}

		return array(
			'key'   => $transient_key,
			'count' => $current,
		);
	}

	/**
	 * Records one successful submission against its previously checked key.
	 *
	 * @param string $transient_key HMAC-derived transient key.
	 * @param int    $observed_count Count read after valid consent in the preflight lock.
	 * @return bool True if the transient write succeeded.
	 */
	private function record_successful_submission( string $transient_key, int $observed_count ): bool {
		return set_transient( $transient_key, $observed_count + 1, self::RATE_LIMIT_WINDOW );
	}

	/**
	 * Creates the public rate-limit response.
	 *
	 * @return \WP_Error Rate-limited response.
	 */
	private function rate_limited_error(): \WP_Error {
		return new \WP_Error(
			'rate_limited',
			__( 'Zu viele Einsendungen. Bitte versuchen Sie es in einigen Minuten erneut.', 'wp-dsgvo-form' ),
			array( 'status' => 429 )
		);
	}

	/**
	 * Returns the client IP address (SEC-KANN-01: Trusted Proxy support).
	 *
	 * @return string IP address or empty string if undetermined.
	 */
	private function get_client_ip(): string {
		return $this->ip_resolver->resolve() ?? '';
	}
}
