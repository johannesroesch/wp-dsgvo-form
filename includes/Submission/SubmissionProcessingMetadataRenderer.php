<?php
/**
 * Renders safe processing metadata for submission details.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Submission;

use WpDsgvoForm\Models\Submission;

defined( 'ABSPATH' ) || exit;

/**
 * Stateless renderer shared by the admin and recipient submission details.
 */
class SubmissionProcessingMetadataRenderer {

	/**
	 * Renders the processing row in the admin detail table.
	 *
	 * @param Submission $submission The submission.
	 * @return void
	 */
	public function render_admin_row( Submission $submission ): void {
		$this->render_row( $submission, false );
	}

	/**
	 * Renders the processing row in the recipient detail table.
	 *
	 * @param Submission $submission The submission.
	 * @return void
	 */
	public function render_recipient_row( Submission $submission ): void {
		$this->render_row( $submission, true );
	}

	/**
	 * Renders a complete context-specific table row with escaped values.
	 *
	 * @param Submission $submission      The submission.
	 * @param bool       $recipient_view Whether to preserve recipient table styles.
	 * @return void
	 */
	private function render_row( Submission $submission, bool $recipient_view ): void {
		if (
			null === $submission->processed_by
			|| null === $submission->processed_at
			|| $submission->processed_by < 1
			|| '' === $submission->processed_at
		) {
			return;
		}

		$processor    = get_userdata( $submission->processed_by );
		$display_name = $processor && '' !== $processor->display_name
			? $processor->display_name
			: sprintf(
				/* translators: %d: WordPress user ID */
				__( 'Benutzer #%d', 'wp-dsgvo-form' ),
				$submission->processed_by
			);
		$label        = __( 'Bearbeitet', 'wp-dsgvo-form' );
		$processed_at = get_date_from_gmt(
			$submission->processed_at,
			get_option( 'date_format' ) . ' ' . get_option( 'time_format' )
		);

		if ( $recipient_view ) {
			printf(
				'<tr style="border-bottom:1px solid #eee;"><th scope="row" style="padding:0.5rem 1rem;text-align:left;color:#555;">%s</th><td style="padding:0.5rem 1rem;">%s<br>%s</td></tr>',
				esc_html( $label ),
				esc_html( $display_name ),
				esc_html( $processed_at )
			);
			return;
		}

		printf(
			'<tr><th scope="row">%s</th><td>%s<br>%s</td></tr>',
			esc_html( $label ),
			esc_html( $display_name ),
			esc_html( $processed_at )
		);
	}
}
