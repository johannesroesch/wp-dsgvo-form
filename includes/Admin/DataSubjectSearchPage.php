<?php
/**
 * Data subject search page (Art. 15/17 DSGVO).
 *
 * Allows administrators to search for all submissions belonging to
 * a data subject by email address. Uses the HMAC-SHA256 email_lookup_hash
 * (blind index) to find submissions without storing plaintext emails.
 *
 * @package WpDsgvoForm
 * @privacy-relevant Art. 15 DSGVO — Auskunftsrecht
 * @privacy-relevant Art. 17 DSGVO — Recht auf Loeschung
 */

declare(strict_types=1);

namespace WpDsgvoForm\Admin;

defined( 'ABSPATH' ) || exit;

use WpDsgvoForm\Audit\AuditLogger;
use WpDsgvoForm\Audit\AuditException;
use WpDsgvoForm\Auth\AccessControl;
use WpDsgvoForm\Encryption\EncryptionService;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Models\Submission;

/**
 * Renders the data subject search admin page.
 *
 * Hidden admin page (no menu entry) — accessible via link in the
 * submission list page header. Restricted to administrators with
 * dsgvo_form_manage capability.
 *
 * LEGAL-RIGHTS-02: Every search is audit-logged to ensure accountability.
 */
class DataSubjectSearchPage {

	/**
	 * Admin page slug.
	 */
	public const PAGE_SLUG = 'dsgvo-form-subject-search';

	/**
	 * Nonce action for the search form.
	 */
	private const NONCE_ACTION = 'wpdsgvo_subject_search';

	private EncryptionService $encryption;
	private AuditLogger $audit_logger;

	public function __construct( EncryptionService $encryption, AuditLogger $audit_logger ) {
		$this->encryption   = $encryption;
		$this->audit_logger = $audit_logger;
	}

	/**
	 * Renders the data subject search page.
	 *
	 * @return void
	 */
	public function render(): void {
		if ( ! current_user_can( 'dsgvo_form_manage' ) ) {
			wp_die(
				esc_html__( 'Sie haben keine Berechtigung fuer diese Seite.', 'wp-dsgvo-form' ),
				esc_html__( 'Zugriff verweigert', 'wp-dsgvo-form' ),
				array( 'response' => 403 )
			);
		}

		$email           = '';
		$submissions     = null;
		$searched        = false;
		$search_error    = '';
		$pending_omitted = false;

		if (
			isset( $_POST['_wpdsgvo_nonce'] )
			&& wp_verify_nonce(
				sanitize_text_field( wp_unslash( $_POST['_wpdsgvo_nonce'] ) ),
				self::NONCE_ACTION
			)
		) {
			$email = isset( $_POST['subject_email'] )
				? sanitize_email( wp_unslash( $_POST['subject_email'] ) )
				: '';

			if ( '' !== $email && is_email( $email ) ) {
				try {
					// No email, hash, or result details enter the audit record.
					$this->audit_logger->require_log( get_current_user_id(), 'data_subject_search' );
				} catch ( AuditException $error ) {
					$email        = '';
					$search_error = __( 'Die Suche wurde abgebrochen, weil sie nicht sicher protokolliert werden konnte.', 'wp-dsgvo-form' );
				}

				if ( '' === $search_error ) {
					$lookup_hash = $this->encryption->calculate_email_lookup_hash( $email );
					$searched    = true;
					$submissions = Submission::find_by_email_lookup_hash( $lookup_hash );
					$prepared    = $this->prepare_search_results( $submissions, get_current_user_id() );
					if ( null === $prepared ) {
						$email        = '';
						$searched     = false;
						$submissions  = null;
						$search_error = __( 'Die Suchergebnisse konnten nicht sicher geprüft und protokolliert werden.', 'wp-dsgvo-form' );
					} else {
						$submissions     = $prepared['submissions'];
						$pending_omitted = $prepared['pending_omitted'];
					}
				}
			}
		}

		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Betroffenen-Suche (Art. 15/17 DSGVO)', 'wp-dsgvo-form' ); ?></h1>

			<p class="description">
				<?php esc_html_e( 'Suchen Sie nach allen Einsendungen eines Betroffenen anhand seiner E-Mail-Adresse. Jede Suche wird im Audit-Log protokolliert.', 'wp-dsgvo-form' ); ?>
			</p>

			<form method="post" style="margin-top:1.5rem;">
				<?php wp_nonce_field( self::NONCE_ACTION, '_wpdsgvo_nonce' ); ?>

				<table class="form-table" role="presentation">
					<tr>
						<th scope="row">
							<label for="subject_email">
								<?php esc_html_e( 'E-Mail-Adresse', 'wp-dsgvo-form' ); ?>
							</label>
						</th>
						<td>
							<input type="email"
								name="subject_email"
								id="subject_email"
								value="<?php echo esc_attr( $email ); // nosemgrep: echoed-request — sanitize_email() + esc_attr() escapen den Wert ?>"
								class="regular-text"
								required>
						</td>
					</tr>
				</table>

				<?php submit_button( __( 'Suchen', 'wp-dsgvo-form' ), 'primary', 'submit', true ); ?>
			</form>

			<?php if ( '' !== $search_error ) : ?>
				<div class="notice notice-error inline" style="margin-top:1rem;">
					<p><?php echo esc_html( $search_error ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( $searched ) : ?>
				<hr>

				<?php if ( empty( $submissions ) ) : ?>
					<div class="notice notice-info inline" style="margin-top:1rem;">
						<p>
							<?php if ( $pending_omitted ) : ?>
								<?php esc_html_e( 'Keine Einsendungen verfügbar. Löschungen in Bearbeitung werden nicht angezeigt.', 'wp-dsgvo-form' ); ?>
							<?php else : ?>
								<?php esc_html_e( 'Keine Einsendungen fuer diese E-Mail-Adresse gefunden.', 'wp-dsgvo-form' ); ?>
							<?php endif; ?>
						</p>
					</div>
				<?php else : ?>
					<?php if ( $pending_omitted ) : ?>
						<div class="notice notice-info inline" style="margin-top:1rem;">
							<p><?php esc_html_e( 'Löschungen in Bearbeitung werden nicht angezeigt.', 'wp-dsgvo-form' ); ?></p>
						</div>
					<?php endif; ?>
					<h2>
						<?php
						printf(
							/* translators: %d: number of submissions */
							esc_html( _n( '%d Einsendung gefunden', '%d Einsendungen gefunden', count( $submissions ), 'wp-dsgvo-form' ) ),
							count( $submissions )
						);
						?>
					</h2>

					<table class="widefat striped" style="margin-top:1rem;">
						<thead>
							<tr>
								<th><?php esc_html_e( 'ID', 'wp-dsgvo-form' ); ?></th>
								<th><?php esc_html_e( 'Formular', 'wp-dsgvo-form' ); ?></th>
								<th><?php esc_html_e( 'Eingereicht am', 'wp-dsgvo-form' ); ?></th>
								<th><?php esc_html_e( 'Status', 'wp-dsgvo-form' ); ?></th>
								<th><?php esc_html_e( 'Aktionen', 'wp-dsgvo-form' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $submissions as $submission ) : ?>
								<?php $form = Form::find( $submission->form_id ); ?>
								<tr>
									<td><?php echo esc_html( (string) $submission->id ); ?></td>
									<td><?php echo esc_html( $form ? $form->title : __( '(Formular geloescht)', 'wp-dsgvo-form' ) ); ?></td>
									<td>
										<?php
										echo esc_html(
											wp_date(
												get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
												strtotime( $submission->submitted_at )
											)
										);
										?>
									</td>
									<td>
										<?php if ( $submission->is_restricted ) : ?>
											<span style="color:#dc3232;">
												<?php esc_html_e( 'Gesperrt (Art. 18)', 'wp-dsgvo-form' ); ?>
											</span>
										<?php elseif ( $submission->is_read ) : ?>
											<?php esc_html_e( 'Gelesen', 'wp-dsgvo-form' ); ?>
										<?php else : ?>
											<strong><?php esc_html_e( 'Ungelesen', 'wp-dsgvo-form' ); ?></strong>
										<?php endif; ?>
									</td>
									<td>
										<a href="<?php echo esc_url( admin_url( sprintf( 'admin.php?page=%s-submissions&action=view&submission_id=%d', AdminMenu::MENU_SLUG, $submission->id ) ) ); // nosemgrep: php.lang.security.injection.echoed-request.echoed-request ?>">
											<?php esc_html_e( 'Anzeigen', 'wp-dsgvo-form' ); ?>
										</a>
									</td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>

					<p class="description" style="margin-top:1rem;">
						<?php esc_html_e( 'Hinweis: Nutzen Sie die WordPress-Werkzeuge unter Werkzeuge → Personenbezogene Daten exportieren/loeschen fuer formelle Art. 15/17 Anfragen.', 'wp-dsgvo-form' ); ?>
					</p>
				<?php endif; ?>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Hides pending rows and audit-logs every result before it is displayed.
	 *
	 * @param Submission[] $submissions Search results.
	 * @param int          $user_id     Current user ID.
	 * @return array{submissions: Submission[], pending_omitted: bool}|null
	 */
	private function prepare_search_results( array $submissions, int $user_id ): ?array {
		$access_control  = new AccessControl();
		$visible         = array();
		$events          = array();
		$pending_omitted = false;

		foreach ( $submissions as $submission ) {
			$state = $access_control->get_submission_access_state( $submission->id );
			if ( null === $state ) {
				return null;
			}
			if ( $state['deletion_pending'] || $submission->deletion_pending ) {
				$pending_omitted = true;
				continue;
			}

			$submission->is_restricted    = $state['is_restricted'];
			$submission->deletion_pending = false;
			$visible[]                    = $submission;
			$events[]                     = array(
				'action'        => $state['is_restricted'] ? 'view_restricted' : 'view',
				'submission_id' => $submission->id,
				'form_id'       => $state['form_id'],
				'is_restricted' => $state['is_restricted'],
			);
		}

		try {
			foreach ( $events as $event ) {
				$this->audit_logger->require_log( $user_id, $event['action'], $event['submission_id'], $event['form_id'] );
			}
		} catch ( AuditException $error ) {
			return null;
		}

		foreach ( $events as $event ) {
			$state = $access_control->get_submission_access_state( $event['submission_id'] );
			if (
				null === $state
				|| $state['deletion_pending']
				|| $state['form_id'] !== $event['form_id']
				|| $state['is_restricted'] !== $event['is_restricted']
				|| ! current_user_can( 'dsgvo_form_manage' )
			) {
				return null;
			}
		}

		return array(
			'submissions'     => $visible,
			'pending_omitted' => $pending_omitted,
		);
	}

	/**
	 * Returns the URL to the data subject search page.
	 *
	 * @return string Admin URL.
	 */
	public static function get_url(): string {
		return admin_url( 'admin.php?page=' . self::PAGE_SLUG );
	}
}
