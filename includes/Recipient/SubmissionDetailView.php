<?php
/**
 * Recipient-facing submission detail view.
 *
 * Displays a single decrypted submission with field data,
 * consent metadata, and DSGVO action buttons.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Recipient;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Models\ConsentVersion;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Field;
use WpDsgvoForm\Models\Submission;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Submission\SubmissionProcessingService;
use WpDsgvoForm\Submission\SubmissionProcessingMetadataRenderer;

/**
 * Renders a single submission detail for the recipient area.
 *
 * Features:
 * - SEC-AUTH-14: IDOR protection via AccessControl::can_view_submission().
 * - SEC-AUDIT-01: Every view is audit-logged.
 * - Art. 18 DSGVO: Restrict/unrestrict processing.
 * - Decryption via EncryptionService + KeyManager.
 *
 * UX-Concept §2.3: Detail view with field data, metadata sidebar, DSGVO actions.
 */
class SubmissionDetailView {

	private AccessControl $access_control;
	private EncryptionService $encryption;
	private AuditLogger $audit_logger;
	private SubmissionProcessingService $processing_service;
	private SubmissionProcessingMetadataRenderer $processing_metadata_renderer;
	private bool $action_performed = false;
	private string $action_type    = '';

	public function __construct( AccessControl $access_control, EncryptionService $encryption, AuditLogger $audit_logger ) {
		$this->access_control               = $access_control;
		$this->encryption                   = $encryption;
		$this->audit_logger                 = $audit_logger;
		$this->processing_service           = new SubmissionProcessingService( $audit_logger, $access_control );
		$this->processing_metadata_renderer = new SubmissionProcessingMetadataRenderer();
	}

	/**
	 * Renders the submission detail view.
	 *
	 * @param int $user_id       Current user ID.
	 * @param int $submission_id Submission to display.
	 */
	public function render( int $user_id, int $submission_id ): void {
		if ( 0 === $submission_id ) {
			$this->render_error( __( 'Keine Einsendung angegeben.', 'wp-dsgvo-form' ) );
			return;
		}

		// SEC-AUTH-14: IDOR protection.
		if ( ! $this->access_control->can_view_submission( $user_id, $submission_id ) ) {
			$this->render_error( __( 'Sie haben keine Berechtigung, diese Einsendung anzuzeigen.', 'wp-dsgvo-form' ) );
			return;
		}

		$is_privileged = $this->access_control->is_supervisor( $user_id ) || $this->access_control->is_admin( $user_id );

		// Handle restrict/unrestrict actions (after IDOR check).
		$this->handle_actions( $user_id, $submission_id );
		$this->handle_process_action( $user_id, $submission_id );

		$submission = Submission::find( $submission_id );

		if ( null === $submission ) {
			$this->render_error( __( 'Einsendung nicht gefunden.', 'wp-dsgvo-form' ) );
			return;
		}
		if ( $submission->deletion_pending ) {
			$this->render_error( __( 'Diese Einsendung wird gelöscht und kann nicht angezeigt werden.', 'wp-dsgvo-form' ) );
			return;
		}
		if ( ! $this->access_control->can_view_submission( $user_id, $submission_id ) ) {
			$this->render_error( __( 'Sie haben keine Berechtigung, diese Einsendung anzuzeigen.', 'wp-dsgvo-form' ) );
			return;
		}

		// SEC-AUDIT-01: Fail closed before read-state mutation, decryption, or output.
		try {
			$this->audit_logger->require_log(
				$user_id,
				$submission->is_restricted ? 'view_restricted' : 'view',
				$submission_id,
				$submission->form_id
			);
		} catch ( AuditException $error ) {
			$this->render_error( __( 'Der Zugriff konnte nicht protokolliert werden. Die Einsendung wird daher nicht angezeigt.', 'wp-dsgvo-form' ) );
			return;
		}
		if ( ! $this->access_control->can_view_submission( $user_id, $submission_id ) ) {
			$this->render_error( __( 'Sie haben keine Berechtigung, diese Einsendung anzuzeigen.', 'wp-dsgvo-form' ) );
			return;
		}

		$form = Form::find( $submission->form_id );

		if ( null === $form ) {
			$this->render_error( __( 'Zugehoeriges Formular nicht gefunden.', 'wp-dsgvo-form' ) );
			return;
		}
		if ( $this->access_control->is_submission_deletion_pending( $submission_id ) || ! $this->access_control->can_view_submission( $user_id, $submission_id ) ) {
			$this->render_error( __( 'Diese Einsendung wird gelöscht und kann nicht angezeigt werden.', 'wp-dsgvo-form' ) );
			return;
		}

		$fields    = array();
		$decrypted = null;
		if ( ! ( $submission->is_restricted && ! $is_privileged ) ) {
			$fields    = Field::find_by_form_id( $form->id );
			$decrypted = $this->decrypt_submission( $submission, $form );
			if ( null === $decrypted ) {
				$this->render_error( __( 'Die Einsendung kann derzeit nicht sicher entschlüsselt werden. Die gespeicherten Daten wurden nicht verändert; bitte führen Sie die freigegebene sichere Migration aus oder wenden Sie sich an die Administration.', 'wp-dsgvo-form' ) );
				return;
			}

			// Do not mutate read state unless authenticated decryption succeeded.
			if ( ! $submission->is_read ) {
				Submission::mark_as_read( $submission_id );
				$submission->is_read = true;
			}
		}

		$this->render_navigation();
		$this->render_status_notices( $submission );

		// DPO-BEDINGUNG-1 (Art. 18 DSGVO): Restricted submissions must NOT be
		// decrypted for readers. Decryption = processing. Restricted = storage only.
		// Supervisors/admins may still decrypt for oversight purposes.
		if ( $submission->is_restricted && ! $is_privileged ) {
			$this->render_restricted_notice( $submission_id );
			$this->render_metadata( $submission, $form );
			return;
		}

		$this->render_field_data( $decrypted, $fields, $submission_id );
		$this->render_metadata( $submission, $form );
		$this->render_dsgvo_actions( $submission );
	}

	/**
	 * Handles restrict/unrestrict actions via GET with nonce verification.
	 *
	 * @param int  $user_id       Current user ID.
	 * @param int  $submission_id Submission ID.
	 */
	private function handle_actions( int $user_id, int $submission_id ): void {
		$action = sanitize_text_field( wp_unslash( $_GET['do'] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		if ( '' === $action ) {
			return;
		}

		// Nonce verification for state-changing actions.
		if ( ! isset( $_GET['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ), 'dsgvo_recipient_action_' . $submission_id ) ) {
			wp_die( esc_html__( 'Ungueltige Sicherheitspruefung.', 'wp-dsgvo-form' ), esc_html__( 'Zugriff verweigert', 'wp-dsgvo-form' ), array( 'response' => 403 ) );
		}

		if ( 'restrict' !== $action && 'unrestrict' !== $action ) {
			return;
		}

		if ( ! current_user_can( 'dsgvo_form_manage' ) ) {
			wp_die( esc_html__( 'Sie haben keine Berechtigung, den Verarbeitungsstatus zu aendern.', 'wp-dsgvo-form' ), 403 );
		}

		$restricted = 'restrict' === $action;
		if ( ! $this->audit_logger->set_submission_restricted( $user_id, $submission_id, $restricted ) ) {
			$this->action_performed = true;
			$this->action_type      = 'restriction_failed';
			return;
		}

		if ( $restricted ) {
			$this->action_performed = true;
			$this->action_type      = 'restrict';
		} else {
			$this->action_performed = true;
			$this->action_type      = 'unrestrict';
		}
	}

	/**
	 * Decrypts submission data with error handling.
	 *
	 * @param Submission $submission The submission.
	 * @param Form       $form      The parent form.
	 * @return array<string, mixed>|null Decrypted data or null on failure.
	 */
	private function decrypt_submission( Submission $submission, Form $form ): ?array {
		if ( ! defined( 'DSGVO_FORM_ENCRYPTION_KEY' ) || '' === DSGVO_FORM_ENCRYPTION_KEY ) {
			return null;
		}

		try {
			return $this->encryption->decrypt_submission_versioned(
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
		} catch ( \Throwable $e ) {
			return null;
		}
	}

	/**
	 * Renders the back navigation link.
	 */
	private function render_navigation(): void {
		?>
		<div style="margin-bottom:1.5rem;">
			<a href="<?php echo esc_url( RecipientPage::get_base_url() ); ?>"
				style="color:#2271b1;text-decoration:none;">
				&laquo; <?php esc_html_e( 'Zurueck zur Uebersicht', 'wp-dsgvo-form' ); ?>
			</a>
		</div>
		<?php
	}

	/**
	 * Renders status notices (restriction warning, action success).
	 *
	 * @param Submission $submission The submission.
	 */
	private function render_status_notices( Submission $submission ): void {
		if ( $this->action_performed && 'restrict' === $this->action_type ) {
			?>
			<div style="padding:0.75rem 1rem;background:#fff3cd;border:1px solid #ffc107;border-radius:4px;margin-bottom:1rem;">
				<?php esc_html_e( 'Gesperrt (Art. 18 DSGVO).', 'wp-dsgvo-form' ); ?>
			</div>
			<?php
		} elseif ( $this->action_performed && 'unrestrict' === $this->action_type ) {
			?>
			<div style="padding:0.75rem 1rem;background:#d4edda;border:1px solid #28a745;border-radius:4px;margin-bottom:1rem;">
				<?php esc_html_e( 'Sperre aufgehoben.', 'wp-dsgvo-form' ); ?>
			</div>
			<?php
		} elseif ( $this->action_performed && 'processed' === $this->action_type ) {
			?>
			<div style="padding:0.75rem 1rem;background:#d4edda;border:1px solid #28a745;border-radius:4px;margin-bottom:1rem;">
				<?php esc_html_e( 'Einsendung wurde als bearbeitet markiert.', 'wp-dsgvo-form' ); ?>
			</div>
			<?php
		} elseif ( $this->action_performed && 'already_processed' === $this->action_type ) {
			?>
			<div style="padding:0.75rem 1rem;background:#f0f6fc;border:1px solid #72aee6;border-radius:4px;margin-bottom:1rem;">
				<?php esc_html_e( 'Einsendung ist bereits als bearbeitet markiert.', 'wp-dsgvo-form' ); ?>
			</div>
			<?php
		} elseif ( $this->action_performed && 'processing_failed' === $this->action_type ) {
			?>
			<div style="padding:0.75rem 1rem;background:#f8d7da;border:1px solid #dc3545;border-radius:4px;margin-bottom:1rem;">
				<?php esc_html_e( 'Die Einsendung konnte nicht als bearbeitet markiert werden. Bitte versuchen Sie es erneut oder wenden Sie sich an die Administration.', 'wp-dsgvo-form' ); ?>
			</div>
			<?php
		} elseif ( $this->action_performed && 'restriction_failed' === $this->action_type ) {
			?>
			<div style="padding:0.75rem 1rem;background:#f8d7da;border:1px solid #dc3545;border-radius:4px;margin-bottom:1rem;">
				<?php esc_html_e( 'Die Sperre konnte nicht sicher protokolliert und geaendert werden.', 'wp-dsgvo-form' ); ?>
			</div>
			<?php
		}

		if ( $submission->is_restricted ) {
			?>
			<div style="padding:0.75rem 1rem;background:#fff3cd;border:1px solid #ffc107;border-radius:4px;margin-bottom:1rem;">
				<strong><?php esc_html_e( 'Gesperrt (Art. 18 DSGVO)', 'wp-dsgvo-form' ); ?></strong>
				&mdash;
				<?php esc_html_e( 'Diese Einsendung ist gesperrt (Art. 18 DSGVO).', 'wp-dsgvo-form' ); ?>
			</div>
			<?php
		}
	}

	/**
	 * Renders the decrypted field data.
	 *
	 * @param array<string, mixed>|null $data          Decrypted data.
	 * @param Field[]                   $fields        Form field definitions.
	 * @param int                       $submission_id Submission ID for the heading.
	 */
	private function render_field_data( ?array $data, array $fields, int $submission_id ): void {
		?>
		<div style="background:#fff;border:1px solid #ddd;border-radius:4px;margin-bottom:1.5rem;">
			<div style="padding:1rem;border-bottom:1px solid #ddd;font-weight:600;font-size:1.1rem;">
				<?php
				printf(
					/* translators: %d: submission ID */
					esc_html__( 'Einsendung #%d', 'wp-dsgvo-form' ),
					(int) $submission_id
				);
				?>
			</div>
			<div style="padding:1rem;">
				<?php if ( null === $data ) : ?>
					<div style="padding:0.75rem 1rem;background:#f8d7da;border:1px solid #dc3545;border-radius:4px;color:#721c24;">
						<?php esc_html_e( 'Entschluesselung fehlgeschlagen. Pruefen Sie den Encryption Key.', 'wp-dsgvo-form' ); ?>
					</div>
				<?php else : ?>
					<table style="width:100%;border-collapse:collapse;">
						<tbody>
							<?php foreach ( $fields as $field ) : ?>
								<?php
								if ( 'static' === $field->field_type ) {
									continue;
								}
								?>
								<tr style="border-bottom:1px solid #eee;">
									<th style="padding:0.75rem 1rem;text-align:left;width:30%;color:#555;font-weight:600;vertical-align:top;">
										<?php echo esc_html( $field->label ); ?>
									</th>
									<td style="padding:0.75rem 1rem;">
										<?php
										$value = $data[ $field->name ] ?? '';

										if ( 'file' === $field->field_type ) {
											esc_html_e( '[Datei — Download ueber Dateiliste]', 'wp-dsgvo-form' );
										} elseif ( is_array( $value ) ) {
											echo esc_html( implode( ', ', $value ) );
										} elseif ( 'checkbox' === $field->field_type ) {
											echo $value
												? esc_html__( 'Ja', 'wp-dsgvo-form' )
												: esc_html__( 'Nein', 'wp-dsgvo-form' );
										} else {
											echo nl2br( esc_html( (string) $value ) );
										}
										?>
									</td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders the metadata section (form, timestamps, consent info).
	 *
	 * @param Submission $submission The submission.
	 * @param Form       $form      The parent form.
	 */
	private function render_metadata( Submission $submission, Form $form ): void {
		?>
		<div style="background:#fff;border:1px solid #ddd;border-radius:4px;margin-bottom:1.5rem;">
			<div style="padding:1rem;border-bottom:1px solid #ddd;font-weight:600;">
				<?php esc_html_e( 'Metadaten', 'wp-dsgvo-form' ); ?>
			</div>
			<div style="padding:1rem;">
				<table style="width:100%;border-collapse:collapse;">
					<tbody>
						<tr style="border-bottom:1px solid #eee;">
							<th style="padding:0.5rem 1rem;text-align:left;width:30%;color:#555;">
								<?php esc_html_e( 'Formular', 'wp-dsgvo-form' ); ?>
							</th>
							<td style="padding:0.5rem 1rem;">
								<?php echo esc_html( $form->title ); ?>
							</td>
						</tr>
						<?php $this->processing_metadata_renderer->render_recipient_row( $submission ); ?>
						<tr style="border-bottom:1px solid #eee;">
							<th style="padding:0.5rem 1rem;text-align:left;color:#555;">
								<?php esc_html_e( 'Eingegangen', 'wp-dsgvo-form' ); ?>
							</th>
							<td style="padding:0.5rem 1rem;">
								<?php
								echo esc_html(
									wp_date(
										get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
										strtotime( $submission->submitted_at )
									)
								);
								?>
							</td>
						</tr>
						<?php if ( $submission->expires_at ) : ?>
							<tr style="border-bottom:1px solid #eee;">
								<th style="padding:0.5rem 1rem;text-align:left;color:#555;">
									<?php esc_html_e( 'Ablaufdatum', 'wp-dsgvo-form' ); ?>
								</th>
								<td style="padding:0.5rem 1rem;">
									<?php
									echo esc_html(
										wp_date(
											get_option( 'date_format' ),
											strtotime( $submission->expires_at )
										)
									);
									?>
								</td>
							</tr>
						<?php endif; ?>
						<?php if ( $submission->consent_timestamp ) : ?>
							<tr style="border-bottom:1px solid #eee;">
								<th style="padding:0.5rem 1rem;text-align:left;color:#555;">
									<?php esc_html_e( 'Einwilligung', 'wp-dsgvo-form' ); ?>
								</th>
								<td style="padding:0.5rem 1rem;">
									<?php
									echo esc_html(
										wp_date(
											get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
											strtotime( $submission->consent_timestamp )
										)
									);
									?>
									<?php if ( $submission->consent_text_version ) : ?>
										<br>
										<?php
										printf(
											/* translators: %d: consent version number */
											esc_html__( 'Version %d', 'wp-dsgvo-form' ),
											(int) $submission->consent_text_version
										);
										?>
									<?php endif; ?>
									<?php if ( $submission->consent_locale ) : ?>
										<br>
										<?php echo esc_html( $submission->consent_locale ); ?>
									<?php endif; ?>
								</td>
							</tr>
							<?php
							// Art. 7 DSGVO: Display exact consent text from versioned record.
							$consent_version_record = null;
							if ( $submission->consent_version_id ) {
								$consent_version_record = ConsentVersion::find( $submission->consent_version_id );
							}
							?>
							<?php if ( null !== $consent_version_record ) : ?>
								<tr style="border-bottom:1px solid #eee;">
									<th style="padding:0.5rem 1rem;text-align:left;color:#555;vertical-align:top;">
										<?php esc_html_e( 'Einwilligungstext', 'wp-dsgvo-form' ); ?>
									</th>
									<td style="padding:0.5rem 1rem;">
										<details>
											<summary style="cursor:pointer;color:#2271b1;"><?php esc_html_e( 'Text anzeigen', 'wp-dsgvo-form' ); ?></summary>
											<div style="margin-top:0.5rem;padding:0.75rem;background:#f9f9f9;border:1px solid #eee;border-radius:3px;">
												<?php echo wp_kses_post( $consent_version_record->consent_text ); ?>
											</div>
										</details>
										<?php if ( $consent_version_record->privacy_policy_url ) : ?>
											<div style="margin-top:0.5rem;">
												<a href="<?php echo esc_url( $consent_version_record->privacy_policy_url ); ?>" target="_blank" rel="noopener noreferrer">
													<?php esc_html_e( 'Datenschutzerklaerung', 'wp-dsgvo-form' ); ?>
												</a>
											</div>
										<?php endif; ?>
									</td>
								</tr>
							<?php endif; ?>
						<?php endif; ?>
						<tr>
							<th style="padding:0.5rem 1rem;text-align:left;color:#555;">
								<?php esc_html_e( 'Rechtsgrundlage', 'wp-dsgvo-form' ); ?>
							</th>
							<td style="padding:0.5rem 1rem;">
								<?php echo esc_html( $form->legal_basis ); ?>
							</td>
						</tr>
					</tbody>
				</table>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders DSGVO action buttons.
	 *
	 * - Restrict/unrestrict: Only users with dsgvo_form_manage.
	 * - Delete: Reserved for admins with dsgvo_form_delete_submissions capability.
	 *
	 * @param Submission $submission The submission.
	 */
	private function render_dsgvo_actions( Submission $submission ): void {
		?>
		<div style="background:#fff;border:1px solid #ddd;border-radius:4px;">
			<div style="padding:1rem;border-bottom:1px solid #ddd;font-weight:600;">
				<?php esc_html_e( 'DSGVO-Aktionen', 'wp-dsgvo-form' ); ?>
			</div>
			<div style="padding:1rem;">
				<?php if ( ! $submission->is_restricted && null === $submission->processed_by && null === $submission->processed_at ) : ?>
					<form method="post" action="<?php echo esc_url( RecipientPage::get_view_url( $submission->id ) ); ?>" style="margin-bottom:1rem;">
						<?php wp_nonce_field( 'dsgvo_recipient_process_' . $submission->id ); ?>
						<input type="hidden" name="dsgvo_mark_processed" value="1">
						<p style="margin:0 0 0.75rem;color:#555;">
							<?php esc_html_e( 'Diese Markierung ist dauerhaft und kann nicht rueckgaengig gemacht werden.', 'wp-dsgvo-form' ); ?>
						</p>
						<button type="submit" style="display:inline-block;padding:0.5rem 1rem;background:#2271b1;border:1px solid #2271b1;border-radius:4px;text-decoration:none;color:#fff;cursor:pointer;">
							<?php esc_html_e( 'Als bearbeitet markieren', 'wp-dsgvo-form' ); ?>
						</button>
					</form>
				<?php endif; ?>

				<?php if ( $submission->is_restricted && current_user_can( 'dsgvo_form_manage' ) ) : ?>
					<?php
					$unrestrict_url = wp_nonce_url(
						RecipientPage::get_view_url( $submission->id ) . '?do=unrestrict',
						'dsgvo_recipient_action_' . $submission->id
					);
					?>
					<a href="<?php echo esc_url( $unrestrict_url ); ?>"
						style="display:inline-block;padding:0.5rem 1rem;background:#f0f0f0;border:1px solid #ccc;border-radius:4px;text-decoration:none;color:#333;">
						<?php esc_html_e( 'Sperre aufheben', 'wp-dsgvo-form' ); ?>
					</a>
				<?php elseif ( ! $submission->is_restricted && current_user_can( 'dsgvo_form_manage' ) ) : ?>
					<?php
					$restrict_url = wp_nonce_url(
						RecipientPage::get_view_url( $submission->id ) . '?do=restrict',
						'dsgvo_recipient_action_' . $submission->id
					);
					?>
					<a href="<?php echo esc_url( $restrict_url ); ?>"
						style="display:inline-block;padding:0.5rem 1rem;background:#f0f0f0;border:1px solid #ccc;border-radius:4px;text-decoration:none;color:#333;">
						<?php esc_html_e( 'Sperren (Art. 18 DSGVO)', 'wp-dsgvo-form' ); ?>
					</a>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	/**
	 * Handles the irreversible processing marker POST action.
	 *
	 * @param int $user_id       Current user ID.
	 * @param int $submission_id Submission ID.
	 * @return void
	 */
	private function handle_process_action( int $user_id, int $submission_id ): void {
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || ! isset( $_POST['dsgvo_mark_processed'] ) ) {
			return;
		}

		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'dsgvo_recipient_process_' . $submission_id ) ) {
			wp_die(
				esc_html__( 'Ungueltige Sicherheitspruefung.', 'wp-dsgvo-form' ),
				esc_html__( 'Zugriff verweigert', 'wp-dsgvo-form' ),
				array( 'response' => 403 )
			);
		}

		try {
			$result                 = $this->processing_service->mark_processed( $submission_id, $user_id );
			$this->action_performed = true;
			$this->action_type      = $result;
		} catch ( \RuntimeException $error ) {
			$this->action_performed = true;
			$this->action_type      = 'processing_failed';
		}
	}

	/**
	 * Renders a notice for readers viewing restricted submissions.
	 *
	 * DPO-BEDINGUNG-1: Restricted submissions must not be decrypted for readers.
	 * Only metadata (form, date, status) is shown — no field data.
	 *
	 * @param int $submission_id The submission ID.
	 */
	private function render_restricted_notice( int $submission_id ): void {
		?>
		<div style="background:#fff;border:1px solid #ddd;border-radius:4px;margin-bottom:1.5rem;">
			<div style="padding:1rem;border-bottom:1px solid #ddd;font-weight:600;font-size:1.1rem;">
				<?php
				printf(
					/* translators: %d: submission ID */
					esc_html__( 'Einsendung #%d', 'wp-dsgvo-form' ),
					(int) $submission_id
				);
				?>
			</div>
			<div style="padding:2rem;text-align:center;color:#666;">
				<p style="font-size:1.1rem;margin-bottom:0.5rem;">
					<strong><?php esc_html_e( 'Gesperrt (Art. 18 DSGVO)', 'wp-dsgvo-form' ); ?></strong>
				</p>
				<p>
					<?php esc_html_e( 'Diese Einsendung ist gesperrt (Art. 18 DSGVO). Die Formulardaten koennen nicht angezeigt werden.', 'wp-dsgvo-form' ); ?>
				</p>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders an error message.
	 *
	 * @param string $message The error message.
	 */
	private function render_error( string $message ): void {
		?>
		<div style="padding:1rem;background:#f8d7da;border:1px solid #dc3545;border-radius:4px;color:#721c24;">
			<?php echo esc_html( $message ); ?>
		</div>
		<div style="margin-top:1rem;">
			<a href="<?php echo esc_url( RecipientPage::get_base_url() ); ?>"
				style="color:#2271b1;text-decoration:none;">
				&laquo; <?php esc_html_e( 'Zurueck zur Uebersicht', 'wp-dsgvo-form' ); ?>
			</a>
		</div>
		<?php
	}
}
